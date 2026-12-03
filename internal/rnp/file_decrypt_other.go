//go:build !linux && !darwin && !windows

package rnp

import "fmt"

// publishDecrypt refuses to copy the output into place. The non-atomic
// publish used by other features is not used for studio decrypt.
func publishDecrypt(tmp, dst string) error {
	return fmt.Errorf("%w", ErrAtomicUnsupported)
}
