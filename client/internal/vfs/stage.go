//go:build windows

package vfs

import (
	"context"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"landrive/client/internal/upload"
)

const (
	// Files larger than 256 KB created/overwritten via File Explorer are staged locally on SSD so Explorer
	// finishes almost instantaneously while the client Upload module streams them in the background with live progress.
	AsyncUploadThresholdBytes = 256 * 1024
)

// IsSyncOnlyFileName returns true for Office/WPS/system temporary and lock files that should always flush synchronously
// to preserve atomic save-and-rename semantics and immediate lock visibility.
func IsSyncOnlyFileName(relPath string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(relPath, `\`, "/")))
	if base == "" || base == "." || base == "/" {
		return true
	}
	if strings.HasPrefix(base, "~$") || strings.HasPrefix(base, "~wrl") || strings.HasPrefix(base, "~df") || strings.HasPrefix(base, ".~") {
		return true
	}
	if base == "desktop.ini" || base == "thumbs.db" {
		return true
	}
	ext := strings.ToLower(filepath.Ext(base))
	switch ext {
	case ".tmp", ".temp", ".part", ".crdownload", ".partial", ".lock", ".lck", ".bak":
		return true
	}
	return false
}

// CreateStageFile allocates a high-speed local SSD staging file under %LocalAppData%\LanDrive\UploadStage\.
func CreateStageFile(prefix string) (*os.File, string, error) {
	dir := upload.StageDir()
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, "", err
	}
	f, err := os.CreateTemp(dir, prefix+"-*.stage")
	if err != nil {
		return nil, "", err
	}
	return f, f.Name(), nil
}

// progressReader wraps an io.Reader to report cumulative bytes read while honoring context cancellation.
type progressReader struct {
	ctx        context.Context
	r          io.Reader
	totalRead  int64
	onProgress func(written int64)
}

func (pr *progressReader) Read(p []byte) (int, error) {
	if pr.ctx != nil {
		select {
		case <-pr.ctx.Done():
			return 0, pr.ctx.Err()
		default:
		}
	}
	n, err := pr.r.Read(p)
	if n > 0 {
		pr.totalRead += int64(n)
		if pr.onProgress != nil {
			pr.onProgress(pr.totalRead)
		}
	}
	return n, err
}

// copyWithProgress copies from src to dst in 256 KB chunks with context cancellation and live byte progress callbacks.
func copyWithProgress(ctx context.Context, dst io.Writer, src io.Reader, onProgress func(written int64)) error {
	buf := make([]byte, 256*1024)
	var total int64
	for {
		if ctx != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
		}
		nr, rErr := src.Read(buf)
		if nr > 0 {
			off := 0
			for off < nr {
				nw, wErr := dst.Write(buf[off:nr])
				if nw > 0 {
					off += nw
					total += int64(nw)
					if onProgress != nil {
						onProgress(total)
					}
				}
				if wErr != nil {
					return wErr
				}
				if nw == 0 {
					return io.ErrShortWrite
				}
			}
		}
		if rErr != nil {
			if rErr == io.EOF {
				return nil
			}
			return rErr
		}
	}
}
