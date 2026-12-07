//go:build linux && !android && (amd64 || arm64)

package main

import "github.com/ebitengine/purego"

type mailGTKBinding struct {
	target any
	symbol string
}

type mailAddSignalHook func(signal uint32, detail, callback, data, destroy uintptr) uintptr

func bindMailGTK(lib uintptr, bindings []mailGTKBinding) bool {
	for _, binding := range bindings {
		fn, err := purego.Dlsym(lib, binding.symbol)
		if err != nil {
			return false
		}
		purego.RegisterFunc(binding.target, fn)
	}
	return true
}
