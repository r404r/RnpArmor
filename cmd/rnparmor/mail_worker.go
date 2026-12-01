package main

import (
	"os"

	"github.com/r404r/RnpArmor/internal/mailpgp"
)

// Integration point, not wired from main. The first line of main would be:
//
//	if mailWorkerIntegrated(os.Args) { return }
func mailWorkerIntegrated(args []string) bool {
	for _, arg := range args {
		if arg == "--rnparmor-mail-worker" {
			if err := mailpgp.ServeWorker(os.Stdin, os.Stdout); err != nil {
				os.Exit(1)
			}
			return true
		}
	}
	return false
}
