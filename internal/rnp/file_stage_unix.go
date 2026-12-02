//go:build unix

package rnp

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

func openStageDirectory(path string) (*os.File, FileID, error) {
	return openDirectory(path)
}

// createStaged creates an exclusive file inside the already-open directory.
func createStaged(dir *os.File) (*os.File, string, error) {
	if dir == nil {
		return nil, "", errors.New("missing directory handle")
	}
	var rnd [8]byte
	for range 32 {
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", err
		}
		leaf := ".rnparmor-" + hex.EncodeToString(rnd[:])
		fd, err := unix.Openat(int(dir.Fd()), leaf, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o600)
		if err == unix.EEXIST || err == unix.ELOOP {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return os.NewFile(uintptr(fd), leaf), leaf, nil
	}
	return nil, "", errors.New("could not create a decrypt temp file")
}
