//go:build !unix

package mailpgp

import (
	"errors"
	"os"
)

func dirIdentity(path string) (uint64, uint64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	if !info.IsDir() {
		return 0, 0, errors.New("workspace is not a directory")
	}
	return 0, 0, nil
}
