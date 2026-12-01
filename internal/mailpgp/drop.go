package mailpgp

import "strings"

type DropPhase string

const (
	DropHover  DropPhase = "hover"
	DropReject DropPhase = "reject"
	DropChoose DropPhase = "choose"
)

// DropPhaseFor is the kernel stand-in for a file drop. It does not draw a widget.
// layers is the number of separately processable messages already known.
// Zero means the file has not been opened yet, so a mail name only hovers.
func DropPhaseFor(name string, layers int) DropPhase {
	if !mailExt(name) {
		return DropReject
	}
	if layers > 1 {
		return DropChoose
	}
	return DropHover
}

func mailExt(name string) bool {
	n := strings.ToLower(name)
	n = strings.ReplaceAll(n, "\\", "/")
	if i := strings.LastIndex(n, "/"); i >= 0 {
		n = n[i+1:]
	}
	return strings.HasSuffix(n, ".eml") || strings.HasSuffix(n, ".msg")
}
