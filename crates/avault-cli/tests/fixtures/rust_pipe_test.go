// Test-only Go overlay for the Rust source_pipe_go_interop check. Use the
// shipped request parser, server and response encoding; only the account
// and network are the Go tests' in-process doubles. No SDK traffic.
package main

import (
	"os"
	"testing"
	"time"
)

func TestRustPipePeer(t *testing.T) {
	world := newWorld()
	world.way = newGate(fakeNetwork{world})
	srv := &server{
		in: os.Stdin, out: os.Stdout,
		helper:     &helper{way: world.way, connect: world.connect},
		openWithin: 2 * time.Second, otherWithin: 2 * time.Second, writeWithin: 2 * time.Second,
		idleEnd: time.Minute, ageEnd: time.Hour,
	}
	if srv.serve() != exitEnded {
		t.Fail()
	}
}
