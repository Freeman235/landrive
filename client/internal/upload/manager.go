//go:build windows

package upload

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"landrive/client/internal/applog"
)

type Status string

const (
	StatusQueued    Status = "queued"
	StatusRunning   Status = "running"
	StatusCompleted Status = "completed"
	StatusFailed    Status = "failed"
	StatusCanceled  Status = "canceled"

	SourcePanel    = "panel"
	SourceExplorer = "explorer"

	maxConcurrentUploads = 2
)

// Task describes an active or historical upload visible in the client Upload module.
type Task struct {
	ID            string `json:"id"`
	Source        string `json:"source"` // "explorer" | "panel"
	DriveID       string `json:"drive_id,omitempty"`
	RelPath       string `json:"rel_path,omitempty"`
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
	CanRetry      bool   `json:"can_retry,omitempty"`

	ctx                context.Context
	cancel             context.CancelFunc
	stagePath          string
	uploadFn           StagedUploadFunc
	onDone             func(relPath string, success bool)
	normRel            string
	requeueAfterCancel bool
	deferStartUntil    time.Time
	doneCh             chan struct{}
}

// PendingFile represents a locally staged file currently queued or actively uploading to remote storage.
// Filesystem implementations consult this overlay so Explorer immediately sees accurate file size/data.
type PendingFile struct {
	TaskID    string
	DriveID   string
	NormRel   string
	Name      string
	StagePath string
	Size      int64
	ModTime   time.Time
}

// StagedUploadFunc streams the local stagePath to remote relPath, invoking onProgress with cumulative uploaded bytes.
// relPath is passed dynamically so atomic temp-file renames (e.g. Files App .rfpart -> final name) upload directly to the final path.
type StagedUploadFunc func(ctx context.Context, relPath, stagePath string, onProgress func(written int64)) error

// StagedUploadReq encapsulates a background write-back upload submitted by any virtual filesystem.
type StagedUploadReq struct {
	DriveID     string
	DriveLetter string
	RelPath     string
	StagePath   string
	TotalBytes  int64
	ModTime     time.Time
	UploadFn    StagedUploadFunc
	OnDone      func(relPath string, success bool)
}

type Manager struct {
	mu           sync.RWMutex
	tasks        []*Task
	byID         map[string]*Task
	pending      map[string]*PendingFile // key: driveID + "|" + normRel
	panelTargets map[string]int          // key: UPPER_DRIVE + "|" + normRel
	seq          atomic.Uint64
	queueCh      chan *Task
	OnChange     func()
}

func StageDir() string {
	if custom := os.Getenv("LANDRIVE_DATA_DIR"); custom != "" {
		return filepath.Join(custom, "UploadStage")
	}
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "LanDrive", "UploadStage")
}

func NewManager() *Manager {
	cleanupOrphanStages()
	m := &Manager{
		tasks:        make([]*Task, 0, 64),
		byID:         make(map[string]*Task),
		pending:      make(map[string]*PendingFile),
		panelTargets: make(map[string]int),
		queueCh:      make(chan *Task, 512),
	}
	for i := 0; i < maxConcurrentUploads; i++ {
		go m.uploadWorker()
	}
	return m
}

func removeStageEventually(stagePath string) {
	if stagePath == "" {
		return
	}
	if err := os.Remove(stagePath); err == nil || os.IsNotExist(err) {
		return
	}
	// On Windows, a concurrent read-only handle opened by Explorer/Files App/Defender may briefly lock the stage file.
	go func(p string) {
		for _, delay := range []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second} {
			time.Sleep(delay)
			if err := os.Remove(p); err == nil || os.IsNotExist(err) {
				return
			}
		}
	}(stagePath)
}
func cleanupOrphanStages() {
	dir := StageDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

func normalizeRel(rel string) string {
	clean := strings.ReplaceAll(strings.TrimSpace(rel), `\`, "/")
	clean = path.Clean("/" + clean)
	return strings.ToLower(clean)
}

func pendingKey(driveID, rel string) string {
	return driveID + "|" + normalizeRel(rel)
}

func panelTargetKey(driveLetter, rel string) string {
	return strings.ToUpper(strings.TrimSpace(driveLetter)) + "|" + normalizeRel(rel)
}

// IsPanelUploading returns true if the given (driveLetter, relPath) is currently being written
// by the Upload UI panel's StreamUpload so the VFS layer avoids creating a duplicate background task.
func (m *Manager) IsPanelUploading(driveLetter, rel string) bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	cnt := m.panelTargets[panelTargetKey(driveLetter, rel)]
	m.mu.RUnlock()
	return cnt > 0
}

func (m *Manager) notify() {
	if m.OnChange != nil {
		go m.OnChange()
	}
}

func (m *Manager) ActiveCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for _, t := range m.tasks {
		if t.Status == StatusRunning || t.Status == StatusQueued {
			n++
		}
	}
	return n
}

func (m *Manager) List() []Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Task, 0, len(m.tasks))
	for i := len(m.tasks) - 1; i >= 0; i-- {
		t := *m.tasks[i]
		t.cancel = nil
		t.stagePath = ""
		t.uploadFn = nil
		t.onDone = nil
		out = append(out, t)
	}
	return out
}

// LookupPending returns the active staged file overlay for (driveID, relPath) if one is queued/uploading.
func (m *Manager) LookupPending(driveID, relPath string) (PendingFile, bool) {
	if m == nil {
		return PendingFile{}, false
	}
	key := pendingKey(driveID, relPath)
	m.mu.RLock()
	p, ok := m.pending[key]
	m.mu.RUnlock()
	if !ok || p == nil {
		return PendingFile{}, false
	}
	return *p, true
}

// UpdatePendingModTime records a caller-requested modification timestamp (e.g. from CopyFileEx SetFileTime)
// on a pending background upload so Getattr/Readdir immediately reflect it and remote upload preserves it.
func (m *Manager) UpdatePendingModTime(driveID, relPath string, mtime time.Time) bool {
	if m == nil || mtime.IsZero() {
		return false
	}
	key := pendingKey(driveID, relPath)
	m.mu.Lock()
	p, ok := m.pending[key]
	if ok && p != nil {
		p.ModTime = mtime
	}
	m.mu.Unlock()
	return ok && p != nil
}

// ListPendingInDir returns all queued/uploading files whose immediate parent directory is dirPath.
func (m *Manager) ListPendingInDir(driveID, dirPath string) []PendingFile {
	if m == nil {
		return nil
	}
	normDir := normalizeRel(dirPath)
	m.mu.RLock()
	var out []PendingFile
	for _, p := range m.pending {
		if p.DriveID != driveID {
			continue
		}
		parent := path.Dir(p.NormRel)
		if parent == normDir {
			out = append(out, *p)
		}
	}
	m.mu.RUnlock()
	return out
}

// RenamePending updates a queued or actively running background upload when a file manager
// (such as Files App writing .<name>.rfpart then renaming to <name>) renames the staged file.
// Returns (found, wasRunning).
func (m *Manager) RenamePending(driveID, oldRel, newRel, driveLetter string) (bool, bool) {
	if m == nil {
		return false, false
	}
	oldNorm := normalizeRel(oldRel)
	newNorm := normalizeRel(newRel)
	if oldNorm == newNorm {
		return false, false
	}
	oldKey := driveID + "|" + oldNorm
	newKey := driveID + "|" + newNorm

	cleanRelWin := strings.TrimLeft(strings.ReplaceAll(newRel, "/", `\`), `\`)
	drive := strings.ToUpper(strings.TrimSpace(driveLetter))
	targetFull := filepath.Join(drive+`\`, cleanRelWin)
	fileName := filepath.Base(cleanRelWin)
	subDir := filepath.Dir(cleanRelWin)
	if subDir == "." {
		subDir = ""
	}

	m.mu.Lock()
	p, ok := m.pending[oldKey]
	if !ok || p == nil {
		m.mu.Unlock()
		return false, false
	}
	t := m.byID[p.TaskID]

	// If another pending upload already occupied newKey, cancel it cleanly.
	if existing, dup := m.pending[newKey]; dup && existing != nil && existing.TaskID != p.TaskID {
		delete(m.pending, newKey)
		if oldT := m.byID[existing.TaskID]; oldT != nil && oldT.cancel != nil && (oldT.Status == StatusRunning || oldT.Status == StatusQueued) {
			oldT.cancel()
		}
	}

	delete(m.pending, oldKey)
	p.NormRel = newNorm
	p.Name = fileName
	m.pending[newKey] = p

	wasRunning := false
	if t != nil {
		t.RelPath = newRel
		t.normRel = newNorm
		t.FileName = fileName
		t.TargetSubDir = subDir
		t.TargetFull = targetFull
		t.deferStartUntil = time.Time{}
		if t.Status == StatusRunning {
			wasRunning = true
			t.requeueAfterCancel = true
			if t.cancel != nil {
				t.cancel()
			}
		}
	}
	m.mu.Unlock()

	applog.Info("UPLOAD", driveID, "后台上传目标已联动改名「%s」-> %s", fileName, targetFull)
	m.notify()
	return true, wasRunning
}

func isAtomicTempUploadName(relPath string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(relPath, `\`, "/")))
	if strings.HasPrefix(base, ".") {
		return true
	}
	ext := strings.ToLower(filepath.Ext(base))
	return ext == ".rfpart" || ext == ".filepart" || ext == ".download" || ext == ".tmp"
}

// CancelByPath cancels any pending/running background upload for (driveID, relPath) or any child path
// under relPath when relPath is a directory. For already-running tasks, it waits briefly for their
// upload goroutine to finish releasing remote handles before returning so Rmdir/Unlink won't race.
func (m *Manager) CancelByPath(driveID, relPath string) bool {
	if m == nil {
		return false
	}
	normTarget := normalizeRel(relPath)
	prefix := normTarget
	if !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	m.mu.Lock()
	var matched bool
	var stagesToRemove []string
	var waitChs []chan struct{}
	for k, p := range m.pending {
		if p == nil || p.DriveID != driveID {
			continue
		}
		if p.NormRel != normTarget && !strings.HasPrefix(p.NormRel, prefix) {
			continue
		}
		matched = true
		delete(m.pending, k)
		task := m.byID[p.TaskID]
		if task != nil && task.cancel != nil && (task.Status == StatusRunning || task.Status == StatusQueued) {
			task.cancel()
			if task.Status == StatusQueued {
				task.Status = StatusCanceled
				task.Error = "文件已被删除，取消上传"
				task.FinishedAt = time.Now().Format("15:04:05")
				task.CanRetry = false
				if p.StagePath != "" {
					stagesToRemove = append(stagesToRemove, p.StagePath)
				}
			} else if task.Status == StatusRunning && task.doneCh != nil {
				waitChs = append(waitChs, task.doneCh)
			}
		} else if p.StagePath != "" {
			stagesToRemove = append(stagesToRemove, p.StagePath)
		}
	}
	m.mu.Unlock()

	for _, sp := range stagesToRemove {
		removeStageEventually(sp)
	}
	if len(waitChs) > 0 {
		timer := time.NewTimer(3 * time.Second)
		defer timer.Stop()
		for _, ch := range waitChs {
			select {
			case <-ch:
			case <-timer.C:
				break
			}
		}
	}
	if matched {
		m.notify()
	}
	return matched
}

// CancelAllForDrive cancels queued/running background uploads belonging to a drive being disconnected.
func (m *Manager) CancelAllForDrive(driveID string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	var stagesToRemove []string
	for k, p := range m.pending {
		if p.DriveID != driveID {
			continue
		}
		delete(m.pending, k)
		if t, ok := m.byID[p.TaskID]; ok && t != nil {
			if t.cancel != nil && (t.Status == StatusRunning || t.Status == StatusQueued) {
				t.cancel()
			}
			if t.Status == StatusQueued {
				t.Status = StatusCanceled
				t.Error = "磁盘已断开，上传取消"
				t.FinishedAt = time.Now().Format("15:04:05")
				t.CanRetry = false
				stagesToRemove = append(stagesToRemove, p.StagePath)
			}
		}
	}
	m.mu.Unlock()
	for _, sp := range stagesToRemove {
		removeStageEventually(sp)
	}
	m.notify()
}

// EnqueueStagedUpload registers a locally staged file for background upload so Explorer finishes immediately
// while the Upload module displays live byte progress and transfer speed.
func (m *Manager) EnqueueStagedUpload(req StagedUploadReq) (*Task, error) {
	if m == nil {
		return nil, fmt.Errorf("upload manager unavailable")
	}
	normRel := normalizeRel(req.RelPath)
	key := req.DriveID + "|" + normRel

	// If an earlier background upload for the exact same path is still queued/running, cancel it cleanly.
	m.CancelByPath(req.DriveID, req.RelPath)

	cleanRelWin := strings.TrimLeft(strings.ReplaceAll(req.RelPath, "/", `\`), `\`)
	drive := strings.ToUpper(strings.TrimSpace(req.DriveLetter))
	targetFull := filepath.Join(drive+`\`, cleanRelWin)
	fileName := filepath.Base(cleanRelWin)
	subDir := filepath.Dir(cleanRelWin)
	if subDir == "." {
		subDir = ""
	}
	if req.ModTime.IsZero() {
		req.ModTime = time.Now()
	}

	taskCtx, cancel := context.WithCancel(context.Background())
	id := fmt.Sprintf("bg-%d", m.seq.Add(1))
	var deferUntil time.Time
	if isAtomicTempUploadName(req.RelPath) {
		// Brief grace window so atomic-copy tools (e.g. Files App .rfpart -> Rename within ~1-5 ms)
		// rename the queued task cleanly to the final filename before a single remote byte is sent.
		deferUntil = time.Now().Add(250 * time.Millisecond)
	}
	t := &Task{
		ID:              id,
		Source:          SourceExplorer,
		DriveID:         req.DriveID,
		RelPath:         req.RelPath,
		FileName:        fileName,
		TargetDrive:     drive,
		TargetSubDir:    subDir,
		TargetFull:      targetFull,
		TotalBytes:      req.TotalBytes,
		Status:          StatusQueued,
		StartedAt:       time.Now().Format("15:04:05"),
		ctx:             taskCtx,
		cancel:          cancel,
		stagePath:       req.StagePath,
		uploadFn:        req.UploadFn,
		onDone:          req.OnDone,
		normRel:         normRel,
		deferStartUntil: deferUntil,
	}

	m.mu.Lock()
	m.tasks = append(m.tasks, t)
	m.byID[id] = t
	m.pending[key] = &PendingFile{
		TaskID:    id,
		DriveID:   req.DriveID,
		NormRel:   normRel,
		Name:      fileName,
		StagePath: req.StagePath,
		Size:      req.TotalBytes,
		ModTime:   req.ModTime,
	}
	if len(m.tasks) > 200 {
		for idx, old := range m.tasks {
			if old.Status != StatusRunning && old.Status != StatusQueued {
				m.tasks = append(m.tasks[:idx], m.tasks[idx+1:]...)
				delete(m.byID, old.ID)
				break
			}
		}
	}
	m.mu.Unlock()

	applog.Info("UPLOAD", req.DriveID, "文件「%s」(%d 字节) 已进入后台上传队列 -> %s", fileName, req.TotalBytes, targetFull)
	m.notify()

	select {
	case m.queueCh <- t:
	default:
		go func() { m.queueCh <- t }()
	}
	return t, nil
}

// Retry re-queues a failed staged upload whose local stage file is still intact.
func (m *Manager) Retry(id string) error {
	m.mu.Lock()
	t, ok := m.byID[id]
	if !ok || t == nil {
		m.mu.Unlock()
		return fmt.Errorf("未找到上传任务")
	}
	if t.Status != StatusFailed || t.stagePath == "" || t.uploadFn == nil {
		m.mu.Unlock()
		return fmt.Errorf("该任务不支持重试")
	}
	if _, err := os.Stat(t.stagePath); err != nil {
		t.CanRetry = false
		m.mu.Unlock()
		m.notify()
		return fmt.Errorf("本地缓存文件已不存在，无法重试")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.ctx = ctx
	t.cancel = cancel
	t.Status = StatusQueued
	t.UploadedBytes = 0
	t.SpeedBps = 0
	t.Error = ""
	t.FinishedAt = ""
	t.StartedAt = time.Now().Format("15:04:05")
	t.CanRetry = false
	key := t.DriveID + "|" + t.normRel
	m.pending[key] = &PendingFile{
		TaskID:    t.ID,
		DriveID:   t.DriveID,
		NormRel:   t.normRel,
		Name:      t.FileName,
		StagePath: t.stagePath,
		Size:      t.TotalBytes,
		ModTime:   time.Now(),
	}
	m.mu.Unlock()

	applog.Info("UPLOAD", t.DriveID, "正在重试后台上传「%s」-> %s", t.FileName, t.TargetFull)
	m.notify()
	m.queueCh <- t
	return nil
}

func (m *Manager) uploadWorker() {
	for t := range m.queueCh {
		m.runStagedTask(t)
	}
}

func (m *Manager) runStagedTask(t *Task) {
	m.mu.Lock()
	deferUntil := t.deferStartUntil
	waitCtx := t.ctx
	m.mu.Unlock()
	if !deferUntil.IsZero() {
		if wait := time.Until(deferUntil); wait > 0 {
			timer := time.NewTimer(wait)
			if waitCtx != nil {
				select {
				case <-timer.C:
				case <-waitCtx.Done():
					timer.Stop()
				}
			} else {
				<-timer.C
			}
		}
	}

	m.mu.Lock()
	if t.Status != StatusQueued {
		m.mu.Unlock()
		return
	}
	t.Status = StatusRunning
	t.requeueAfterCancel = false
	runDone := make(chan struct{})
	t.doneCh = runDone
	defer func() {
		m.mu.Lock()
		if t.doneCh == runDone {
			t.doneCh = nil
		}
		m.mu.Unlock()
		close(runDone)
	}()
	taskCtx := t.ctx
	if taskCtx == nil {
		taskCtx = context.Background()
	}
	relPath := t.RelPath
	stagePath := t.stagePath
	uploadFn := t.uploadFn
	onDone := t.onDone
	key := t.DriveID + "|" + t.normRel
	m.mu.Unlock()
	m.notify()

	lastTick := time.Now()
	var lastBytes int64
	var progMu sync.Mutex

	onProgress := func(written int64) {
		progMu.Lock()
		now := time.Now()
		dt := now.Sub(lastTick)
		if dt >= 200*time.Millisecond || written >= t.TotalBytes {
			var bps int64
			if dt > 0 {
				bps = int64(float64(written-lastBytes) / dt.Seconds())
			}
			m.mu.Lock()
			t.UploadedBytes = written
			if t.TotalBytes < written {
				t.TotalBytes = written
			}
			t.SpeedBps = bps
			m.mu.Unlock()
			lastTick = now
			lastBytes = written
			progMu.Unlock()
			m.notify()
			return
		}
		progMu.Unlock()
	}

	err := uploadFn(taskCtx, relPath, stagePath, onProgress)

	m.mu.Lock()
	// If the file was renamed mid-upload, re-queue cleanly to upload to the updated target RelPath.
	if t.requeueAfterCancel {
		t.requeueAfterCancel = false
		newCtx, newCancel := context.WithCancel(context.Background())
		t.ctx = newCtx
		t.cancel = newCancel
		t.Status = StatusQueued
		t.UploadedBytes = 0
		t.SpeedBps = 0
		t.Error = ""
		m.mu.Unlock()
		m.notify()
		select {
		case m.queueCh <- t:
		default:
			go func() { m.queueCh <- t }()
		}
		return
	}

	curKey := t.DriveID + "|" + t.normRel
	if cur, exists := m.pending[curKey]; exists && cur.TaskID == t.ID {
		delete(m.pending, curKey)
	}
	if curKey != key {
		if cur, exists := m.pending[key]; exists && cur.TaskID == t.ID {
			delete(m.pending, key)
		}
	}
	finalRel := t.RelPath
	if err == nil {
		t.UploadedBytes = t.TotalBytes
		t.SpeedBps = 0
		t.Status = StatusCompleted
		t.FinishedAt = time.Now().Format("15:04:05")
		t.CanRetry = false
		t.stagePath = ""
		m.mu.Unlock()
		removeStageEventually(stagePath)
		if onDone != nil {
			onDone(finalRel, true)
		}
		applog.Info("UPLOAD", t.DriveID, "后台上传完成「%s」(%d 字节) -> %s", t.FileName, t.TotalBytes, t.TargetFull)
		m.notify()
		return
	}

	if err == context.Canceled || strings.Contains(strings.ToLower(err.Error()), "canceled") {
		t.Status = StatusCanceled
		t.SpeedBps = 0
		t.Error = "上传已取消"
		t.FinishedAt = time.Now().Format("15:04:05")
		t.CanRetry = false
		t.stagePath = ""
		m.mu.Unlock()
		removeStageEventually(stagePath)
		if onDone != nil {
			onDone(finalRel, false)
		}
		applog.Warn("UPLOAD", t.DriveID, "后台上传已取消「%s」", t.FileName)
		m.notify()
		return
	}

	// Keep local stage file on transient network failure so user can click "Retry" without losing data.
	t.Status = StatusFailed
	t.SpeedBps = 0
	t.Error = err.Error()
	t.FinishedAt = time.Now().Format("15:04:05")
	t.CanRetry = stagePath != ""
	m.mu.Unlock()
	if onDone != nil {
		onDone(finalRel, false)
	}
	applog.Error("UPLOAD", t.DriveID, "后台上传失败「%s」: %v（本地缓存已保留，可在上传页点击重试）", t.FileName, err)
	m.notify()
}

func (m *Manager) Cancel(id string) {
	m.mu.Lock()
	t, ok := m.byID[id]
	var stageToDelete string
	if ok && t != nil {
		if t.cancel != nil && (t.Status == StatusRunning || t.Status == StatusQueued) {
			t.cancel()
		}
		if t.Status == StatusQueued {
			t.Status = StatusCanceled
			t.Error = "用户已取消上传"
			t.FinishedAt = time.Now().Format("15:04:05")
			t.CanRetry = false
			key := t.DriveID + "|" + t.normRel
			if cur, exists := m.pending[key]; exists && cur.TaskID == t.ID {
				delete(m.pending, key)
			}
			stageToDelete = t.stagePath
			t.stagePath = ""
		}
	}
	m.mu.Unlock()
	if stageToDelete != "" {
		_ = os.Remove(stageToDelete)
	}
	m.notify()
}

func (m *Manager) ClearCompleted() {
	m.mu.Lock()
	kept := make([]*Task, 0, len(m.tasks))
	newMap := make(map[string]*Task)
	var stagesToDelete []string
	for _, t := range m.tasks {
		if t.Status == StatusRunning || t.Status == StatusQueued {
			kept = append(kept, t)
			newMap[t.ID] = t
		} else if t.stagePath != "" {
			stagesToDelete = append(stagesToDelete, t.stagePath)
		}
	}
	m.tasks = kept
	m.byID = newMap
	m.mu.Unlock()
	for _, sp := range stagesToDelete {
		_ = os.Remove(sp)
	}
	m.notify()
}

// StreamUpload writes a streamed upload directly from the Upload UI panel to a mounted virtual drive target path.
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

	relForKey := filepath.Join(cleanSub, cleanRel)
	pKey := panelTargetKey(drive, relForKey)
	m.mu.Lock()
	m.panelTargets[pKey]++
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		if m.panelTargets[pKey] <= 1 {
			delete(m.panelTargets, pKey)
		} else {
			m.panelTargets[pKey]--
		}
		m.mu.Unlock()
	}()

	taskCtx, cancel := context.WithCancel(ctx)
	id := fmt.Sprintf("up-%d", m.seq.Add(1))
	t := &Task{
		ID:           id,
		Source:       SourcePanel,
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
		for idx, old := range m.tasks {
			if old.Status != StatusRunning && old.Status != StatusQueued {
				m.tasks = append(m.tasks[:idx], m.tasks[idx+1:]...)
				delete(m.byID, old.ID)
				break
			}
		}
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
