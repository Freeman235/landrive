//go:build windows

package upload

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"landrive/client/internal/applog"
)

type Status string

const (
	StatusRunning   Status = "running"
	StatusCompleted Status = "completed"
	StatusFailed    Status = "failed"
	StatusCanceled  Status = "canceled"
)

type Task struct {
	ID            string `json:"id"`
	FileName      string `json:"file_name"`
	TargetDrive   string `json:"target_drive"`
	TargetSubDir  string `json:"target_sub_dir"`
	TargetFull    string `json:"target_full"`
	TotalBytes    int64  `json:"total_bytes"`
	UploadedBytes int64  `json:"uploaded_bytes"`
	SpeedBps      int64  `json:"speed_bps"`
	Status        Status `json:"status"`
	Error         string `json:"error,omitempty"`
	StartedAt     string `json:"started_at"`
	FinishedAt    string `json:"finished_at,omitempty"`

	cancel context.CancelFunc
}

type Manager struct {
	mu       sync.RWMutex
	tasks    []*Task
	byID     map[string]*Task
	seq      atomic.Uint64
	OnChange func()
}

func NewManager() *Manager {
	return &Manager{
		tasks: make([]*Task, 0, 32),
		byID:  make(map[string]*Task),
	}
}

func (m *Manager) notify() {
	if m.OnChange != nil {
		go m.OnChange()
	}
}

func (m *Manager) List() []Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Task, 0, len(m.tasks))
	for i := len(m.tasks) - 1; i >= 0; i-- {
		t := *m.tasks[i]
		t.cancel = nil
		out = append(out, t)
	}
	return out
}

func (m *Manager) Cancel(id string) {
	m.mu.Lock()
	t, ok := m.byID[id]
	if ok && t.cancel != nil && t.Status == StatusRunning {
		t.cancel()
	}
	m.mu.Unlock()
}

func (m *Manager) ClearCompleted() {
	m.mu.Lock()
	kept := make([]*Task, 0, len(m.tasks))
	newMap := make(map[string]*Task)
	for _, t := range m.tasks {
		if t.Status == StatusRunning {
			kept = append(kept, t)
			newMap[t.ID] = t
		}
	}
	m.tasks = kept
	m.byID = newMap
	m.mu.Unlock()
	m.notify()
}

// StreamUpload writes a streamed upload directly to a mounted virtual drive target path with live progress & speed tracking.
func (m *Manager) StreamUpload(ctx context.Context, driveLetter, subDir, relFileName string, totalSize int64, src io.Reader) (*Task, error) {
	drive := strings.ToUpper(strings.TrimSpace(driveLetter))
	if len(drive) < 2 || drive[1] != ':' {
		return nil, fmt.Errorf("无效的目标盘符: %s", driveLetter)
	}
	cleanSub := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(subDir), "/", `\`), `\`)
	cleanRel := strings.TrimLeft(strings.ReplaceAll(strings.TrimSpace(relFileName), "/", `\`), `\`)
	if cleanRel == "" {
		return nil, fmt.Errorf("文件名不能为空")
	}
	if strings.Contains(cleanSub, "..") || strings.Contains(cleanRel, "..") {
		return nil, fmt.Errorf("非法目标路径")
	}

	targetPath := filepath.Join(drive+`\`, cleanSub, cleanRel)
	if err := os.MkdirAll(filepath.Dir(targetPath), 0755); err != nil {
		return nil, fmt.Errorf("创建目标目录失败: %w", err)
	}

	taskCtx, cancel := context.WithCancel(ctx)
	id := fmt.Sprintf("up-%d", m.seq.Add(1))
	t := &Task{
		ID:           id,
		FileName:     filepath.Base(cleanRel),
		TargetDrive:  drive,
		TargetSubDir: cleanSub,
		TargetFull:   targetPath,
		TotalBytes:   totalSize,
		Status:       StatusRunning,
		StartedAt:    time.Now().Format("15:04:05"),
		cancel:       cancel,
	}

	m.mu.Lock()
	m.tasks = append(m.tasks, t)
	m.byID[id] = t
	if len(m.tasks) > 200 {
		old := m.tasks[0]
		m.tasks = m.tasks[1:]
		delete(m.byID, old.ID)
	}
	m.mu.Unlock()
	m.notify()

	applog.Info("UPLOAD", "", "开始上传「%s」至 %s", t.FileName, targetPath)

	dst, err := os.Create(targetPath)
	if err != nil {
		m.finish(t, StatusFailed, "创建目标文件失败: "+err.Error())
		return t, err
	}

	buf := make([]byte, 256*1024)
	var written int64
	lastTick := time.Now()
	var lastBytes int64

	for {
		select {
		case <-taskCtx.Done():
			_ = dst.Close()
			_ = os.Remove(targetPath)
			m.finish(t, StatusCanceled, "用户已取消上传")
			return t, context.Canceled
		default:
		}

		nr, rErr := src.Read(buf)
		if nr > 0 {
			nw, wErr := dst.Write(buf[:nr])
			if nw > 0 {
				written += int64(nw)
			}
			if wErr != nil {
				_ = dst.Close()
				m.finish(t, StatusFailed, "写入失败: "+wErr.Error())
				return t, wErr
			}
			if nr != nw {
				_ = dst.Close()
				m.finish(t, StatusFailed, "写入字节不完整")
				return t, io.ErrShortWrite
			}
			now := time.Now()
			if dt := now.Sub(lastTick); dt >= 250*time.Millisecond {
				bps := int64(float64(written-lastBytes) / dt.Seconds())
				m.mu.Lock()
				t.UploadedBytes = written
				if t.TotalBytes < written {
					t.TotalBytes = written
				}
				t.SpeedBps = bps
				m.mu.Unlock()
				lastTick = now
				lastBytes = written
				m.notify()
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				break
			}
			_ = dst.Close()
			m.finish(t, StatusFailed, "读取数据失败: "+rErr.Error())
			return t, rErr
		}
	}

	if err := dst.Close(); err != nil {
		m.finish(t, StatusFailed, "关闭文件落盘失败: "+err.Error())
		return t, err
	}

	m.mu.Lock()
	t.UploadedBytes = written
	t.TotalBytes = written
	t.SpeedBps = 0
	t.Status = StatusCompleted
	t.FinishedAt = time.Now().Format("15:04:05")
	m.mu.Unlock()
	applog.Info("UPLOAD", "", "上传完成「%s」(%d 字节) -> %s", t.FileName, written, targetPath)
	m.notify()
	return t, nil
}

func (m *Manager) finish(t *Task, st Status, errMsg string) {
	m.mu.Lock()
	t.Status = st
	t.SpeedBps = 0
	t.Error = errMsg
	t.FinishedAt = time.Now().Format("15:04:05")
	m.mu.Unlock()
	if st == StatusFailed {
		applog.Error("UPLOAD", "", "上传失败「%s」: %s", t.FileName, errMsg)
	} else {
		applog.Warn("UPLOAD", "", "上传已取消「%s」", t.FileName)
	}
	m.notify()
}
