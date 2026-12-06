//go:build linux

package main

import (
	"log"
	"syscall"
)

// raiseNofileLimit raises RLIMIT_NOFILE on Linux so 2,000+ concurrent connections don't hit "too many open files".
func raiseNofileLimit() {
	var rLim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rLim); err != nil {
		log.Printf("[RLIMIT] Getrlimit failed: %v", err)
		return
	}
	if rLim.Cur < rLim.Max {
		rLim.Cur = rLim.Max
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rLim); err != nil {
			log.Printf("[RLIMIT] Setrlimit to %d failed: %v", rLim.Max, err)
			return
		}
	}
	log.Printf("[RLIMIT] NOFILE limit set to cur=%d max=%d", rLim.Cur, rLim.Max)
}
