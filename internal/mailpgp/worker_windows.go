//go:build windows

package mailpgp

import (
	"os/exec"
	"syscall"
)

// hideWorkerWindow keeps the mail worker off an extra console.
// CREATE_NO_WINDOW is 0x08000000. CREATE_NEW_CONSOLE is not set.
func hideWorkerWindow(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000,
	}
}
