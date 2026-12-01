//go:build !windows

package mailpgp

import (
	"os/exec"
	"testing"
)

func TestWorkerDoesNotOpenConsole(t *testing.T) {
	cmd := &exec.Cmd{}
	hideWorkerWindow(cmd)
	if cmd.SysProcAttr != nil {
		t.Fatal("worker set process attributes")
	}
}
