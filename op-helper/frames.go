package main

import (
	"encoding/binary"
	"errors"
	"io"
)

// A frame is a 4-byte big-endian length, then that many bytes of JSON. See PROTOCOL.md.

var errFrameSize = errors.New("frame size")

// readFrame reads one frame of at most limit bytes. It returns io.EOF only when the input ended
// cleanly before a frame began.
func readFrame(in io.Reader, limit int) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(in, head[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		return nil, io.ErrUnexpectedEOF
	}
	size := binary.BigEndian.Uint32(head[:])
	if size == 0 || uint64(size) > uint64(limit) {
		return nil, errFrameSize
	}
	frame := make([]byte, size)
	if _, err := io.ReadFull(in, frame); err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	return frame, nil
}

// writeFrame writes head and body with one call, so that a reader never sees half a frame from us.
func writeFrame(out io.Writer, body []byte) error {
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(body)))
	copy(frame[4:], body)
	_, err := out.Write(frame)
	wipe(frame)
	return err
}

// wipe overwrites a buffer of ours. It is the little this program can do: the SDK's own copies and
// Go's strings stay until the process ends (PROTOCOL.md, "It cannot wipe its memory").
func wipe(buffer []byte) {
	for index := range buffer {
		buffer[index] = 0
	}
}
