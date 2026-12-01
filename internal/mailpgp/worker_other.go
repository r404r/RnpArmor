//go:build !windows

package mailpgp

import "os/exec"

// hideWorkerWindow is a no-op where the process has no console to hide.
func hideWorkerWindow(cmd *exec.Cmd) {}
