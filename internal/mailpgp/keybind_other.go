//go:build !unix && !windows

package mailpgp

import "errors"

func dirIdentity(string) (uint64, uint64, error) {
	return 0, 0, errors.ErrUnsupported
}
