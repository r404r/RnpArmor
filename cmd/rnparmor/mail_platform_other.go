//go:build (!linux && !windows && !darwin) || android || (!amd64 && !arm64)

package main

import "github.com/egoist/mygo"

func newMailPlatform(_ *mygo.Window) mailPlatform { return nil }
