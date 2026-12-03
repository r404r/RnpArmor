//go:build !unix && !windows

package rnp

import (
	"fmt"
	"os"
)

func openStageDirectory(path string) (*os.File, FileID, error) {
	return nil, FileID{}, fmt.Errorf("%w", ErrAtomicUnsupported)
}

func createStaged(dir *os.File) (*os.File, string, error) {
	if dir != nil {
		return nil, "", fmt.Errorf("%w", ErrAtomicUnsupported)
	}
	return nil, "", fmt.Errorf("%w", ErrAtomicUnsupported)
}

func publishStaged(dir, held *os.File, leaf, destLeaf string) error {
	return fmt.Errorf("%w", ErrAtomicUnsupported)
}
