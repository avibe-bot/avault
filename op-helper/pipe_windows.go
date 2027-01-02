package main

import (
	"io"
	"runtime"
	"time"

	"golang.org/x/sys/windows"
)

// One instance, one outstanding operation. Keep the name claimed while
// cancelling a stalled peer. Neither its event nor its buffers can be used
// for the next client until Windows has completed the previous operation.
type namedPipe struct {
	h        windows.Handle
	deadline time.Duration
	failed   bool
}

func (p *namedPipe) connect() error {
	p.failed = false
	p.deadline = 0 // idle, age and lifetime remain under the process supervisor
	_, err := p.io(nil, false)
	return err
}

func (p *namedPipe) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	n, err := p.io(b, false)
	if err == nil && n == 0 {
		err = io.EOF
	}
	return n, err
}

func (p *namedPipe) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	n, err := p.io(b, true)
	p.failed = err != nil || n != len(b)
	return n, err
}

func (p *namedPipe) io(b []byte, write bool) (int, error) {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(event)
	ov := &windows.Overlapped{HEvent: event}
	var pinned runtime.Pinner
	pinned.Pin(ov)
	if len(b) > 0 {
		pinned.Pin(&b[0])
	}
	defer pinned.Unpin()
	var n uint32
	switch {
	case b == nil:
		err = windows.ConnectNamedPipe(p.h, ov)
	case write:
		err = windows.WriteFile(p.h, b, &n, ov)
	default:
		err = windows.ReadFile(p.h, b, &n, ov)
	}
	if err == windows.ERROR_IO_PENDING {
		for p.deadline != 0 {
			remaining := p.deadline - windows.DurationSinceBoot()
			if remaining <= 0 {
				_ = windows.CancelIoEx(p.h, ov)
				break
			}
			// WaitForSingleObject may exclude sleep. Re-check the boot
			// clock on wake, including when data arrived in the meantime.
			wait := (min(remaining, time.Second) + time.Millisecond - 1) / time.Millisecond
			status, e := windows.WaitForSingleObject(event, uint32(wait))
			if e != nil {
				_ = windows.CancelIoEx(p.h, ov)
				break
			}
			if status == windows.WAIT_OBJECT_0 {
				break
			}
		}
		err = windows.GetOverlappedResult(p.h, ov, &n, true)
	} else if err == nil && b != nil {
		err = windows.GetOverlappedResult(p.h, ov, &n, true)
	}
	if p.deadline != 0 && windows.DurationSinceBoot() >= p.deadline {
		return 0, windows.ERROR_TIMEOUT
	}
	return int(n), err
}
