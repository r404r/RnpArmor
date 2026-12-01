//go:build unix

package mailpgp

import "golang.org/x/sys/unix"

func dirIdentity(path string) (uint64, uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, 0, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return 0, 0, unix.ENOTDIR
	}
	return uint64(st.Dev), uint64(st.Ino), nil
}
