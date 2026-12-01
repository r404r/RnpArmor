//go:build linux && !android && (amd64 || arm64)

package main

import "testing"

func TestMailXDSUsesOnlyTheLocalNegotiatedDestination(t *testing.T) {
	tests := map[string]string{
		"file:///tmp/selected%20folder/report.txt": "/tmp/selected folder/report.txt",
		"file://localhost/tmp/report.txt":          "/tmp/report.txt",
		"report.txt":                               "",
		"https://example.invalid/report.txt":       "",
		"file://remote.invalid/tmp/report.txt":     "",
		"file:///tmp/../other/report.txt":          "",
		"file:///tmp/report.txt?name=other":        "",
		"file:///tmp/report.txt%00":                "",
		"file:///tmp/other.txt":                    "",
	}
	for destination, want := range tests {
		if got := localMailXDSPath(destination, "report.txt"); got != want {
			t.Errorf("%q -> %q, want %q", destination, got, want)
		}
	}
}
