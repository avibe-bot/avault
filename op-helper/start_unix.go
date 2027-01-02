//go:build darwin || linux

package main

import (
	"os"
	"runtime/debug"
	"time"
)

func startPlatform() int {
	debug.SetTraceback("none")
	if err := harden(); err != nil {
		return exitUnsafe
	}
	keepOnlyProxyVariables()
	server := &server{
		in: os.Stdin, out: os.Stdout,
		helper:      &helper{way: installGate(), connect: sdkConnect},
		openWithin:  45 * time.Second,
		otherWithin: 25 * time.Second,
		writeWithin: 20 * time.Second,
		idleEnd:     65 * time.Minute,
		ageEnd:      12*time.Hour + 5*time.Minute,
	}
	return server.serve()
}
