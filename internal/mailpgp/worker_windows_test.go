//go:build windows

package mailpgp

import (
	"os/exec"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWorkerDoesNotOpenConsole(t *testing.T) {
	cmd := &exec.Cmd{}
	hideWorkerWindow(cmd)
	attr := cmd.SysProcAttr
	if attr == nil || !attr.HideWindow || attr.CreationFlags&windows.CREATE_NO_WINDOW == 0 || attr.CreationFlags&windows.CREATE_NEW_CONSOLE != 0 {
		t.Fatalf("worker must run without a console: %+v", attr)
	}
}
