package main

import (
	"os"
	"testing"
	"time"
)

// Only the compiled Go test executable can be the Rust integration peer. It
// uses the production entry point with a synthetic backend and no network.
func TestMain(m *testing.M) {
	if len(os.Args) == 1 && os.Getenv("AVAULT_OP_LIFETIME") != "" {
		w := newWorld()
		// In the two-ensure race the name exists while SDK open is still
		// running. Hold that phase past the short client proof deadline.
		w.onCall = func(name string) {
			if name == "connect" {
				time.Sleep(8 * time.Second)
			}
		}
		w.way = newGate(fakeNetwork{w})
		os.Exit(runWindows(w.connect, w.way))
	}
	os.Exit(m.Run())
}
