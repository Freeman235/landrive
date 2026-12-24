//go:build windows

package vfs

import (
	"path"
	"strings"
)

// resolveRealCasePath resolves each path segment of reqPath to its true filesystem case
// via listDir(parentPath) -> ([]string, bool).
// If any directory lookup fails or a segment is absent (e.g. newly staged file), it falls
// back gracefully to the incoming segment so Getpath never fails or blocks Open/Create.
func resolveRealCasePath(reqPath string, listDir func(parentPath string) ([]string, bool)) string {
	cleaned := path.Clean("/" + strings.ReplaceAll(strings.TrimSpace(reqPath), `\`, "/"))
	if cleaned == "" || cleaned == "/" || cleaned == "." {
		return "/"
	}
	trimmed := strings.TrimPrefix(cleaned, "/")
	if trimmed == "" {
		return "/"
	}
	parts := strings.Split(trimmed, "/")
	curParent := "/"
	resolved := make([]string, 0, len(parts))

	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		matched := seg
		if listDir != nil {
			if names, ok := listDir(curParent); ok {
				for _, name := range names {
					if strings.EqualFold(name, seg) {
						matched = name
						break
					}
				}
			}
		}
		resolved = append(resolved, matched)
		if curParent == "/" {
			curParent = "/" + matched
		} else {
			curParent = curParent + "/" + matched
		}
	}
	if len(resolved) == 0 {
		return "/"
	}
	return "/" + strings.Join(resolved, "/")
}
