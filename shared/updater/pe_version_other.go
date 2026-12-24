//go:build !windows

package updater

import "errors"

func readPEFileVersion(_ string) (string, error) {
	return "", errors.New("PE version inspection only supported on Windows")
}
