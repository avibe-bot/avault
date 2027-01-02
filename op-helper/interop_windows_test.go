package main

import (
	"os"
	"testing"
)

// Only the compiled Go test executable can be the Rust integration peer. It
// uses the production entry point with a synthetic backend and no network.
func TestMain(m *testing.M) {
	if len(os.Args) == 1 && os.Getenv("AVAULT_OP_LIFETIME") != "" {
		w := newWorld()
		w.way = newGate(fakeNetwork{w})
		os.Exit(runWindows(w.connect, w.way))
	}
	os.Exit(m.Run())
}
