//go:build windows

package main

import "log"

// raiseNofileLimit is a no-op on Windows; Winsock handles FD limits dynamically.
func raiseNofileLimit() {
	log.Printf("[RLIMIT] Windows detected — skipping RLIMIT_NOFILE adjustment")
}