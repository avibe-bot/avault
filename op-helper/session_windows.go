package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

const (
	exitClaim  = 4 // No SDK call. The launcher must check the existing pipe's owner.
	idleLimit  = time.Hour
	ageLimit   = 12 * time.Hour
	proofLimit = 5 * time.Second
	writeLimit = 20 * time.Second
)

// DurationSinceBoot includes suspension. The independent supervisor covers
// the session; a named peer's own I/O deadline instead cancels just its I/O.
type limits struct {
	sync.Mutex
	started, last, deadline time.Duration
	active                  bool
}

func (l *limits) expired(now time.Duration) bool {
	return now-l.started >= ageLimit || now-l.last >= idleLimit
}

// Phase deadlines never extend idle. Only an authenticated, completed call
// counts as use. Once admitted a call may finish, even across the age limit.
func (l *limits) phase(now, within time.Duration, active, completed bool) bool {
	l.Lock()
	defer l.Unlock()
	if l.overdue(now) {
		return false
	}
	if completed {
		l.last = now
	}
	l.active = active
	l.deadline = 0
	if within > 0 {
		l.deadline = now + within
	}
	return !l.overdue(now)
}

func (l *limits) overdue(now time.Duration) bool {
	return (l.deadline != 0 && now >= l.deadline) || (!l.active && l.expired(now))
}

func startPlatform() int {
	return runWindows(sdkConnect, nil)
}

// Windows' resolver needs SystemRoot. Reconstruct it from the OS, never
// from launcher-supplied environment data.
func windowsEnvironment() error {
	keepOnlyProxyVariables()
	root, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return err
	}
	if root == "" {
		return windows.ERROR_PATH_NOT_FOUND
	}
	return os.Setenv("SystemRoot", root)
}

func runWindows(connect connector, way *gate) int {
	start := windows.DurationSinceBoot()
	if harden() != nil {
		return exitUnsafe
	}
	lifetime, err := serviceLifetime()
	if err != nil || lifetime == nil {
		return exitUnsafe
	}
	if windowsEnvironment() != nil {
		return exitUnsafe
	}
	if way == nil {
		way = installGate()
	}
	s := &windowsSession{
		server: server{helper: &helper{way: way, connect: connect}},
		limits: limits{started: start, last: start, deadline: start + proofLimit},
	}
	// main calls os.Exit on return. Never join a blocked SDK, ConnectNamedPipe
	// or write on loss of the service. Only one goroutine touches the client.
	finished := make(chan int, 2)
	go func() {
		var end [1]byte
		_, _ = lifetime.Read(end[:])
		finished <- exitEnded
	}()
	go func() { finished <- s.serveWindows() }()
	alarm := time.NewTicker(time.Second)
	defer alarm.Stop()
	for {
		select {
		case status := <-finished:
			return status
		case <-alarm.C:
			s.limits.Lock()
			expired := s.limits.overdue(windows.DurationSinceBoot())
			s.limits.Unlock()
			if expired {
				return exitEnded
			}
		}
	}
}

type windowsSession struct {
	server
	limits  limits
	binding binding
}

func lowerHex(s string, length int) bool {
	if len(s) != length {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// encoding/json normally accepts repeated names, nulls and case aliases. None
// may smuggle an open, a proven version or a second binding into a request.
func fieldsAllowed(body []byte, allowed ...string) bool {
	if !utf8.Valid(body) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool, len(allowed))
	for _, name := range allowed {
		seen[name] = true
	}
	for dec.More() {
		key, err := dec.Token()
		name, ok := key.(string)
		if err != nil || !ok || !seen[name] {
			return false
		}
		delete(seen, name)
		var raw json.RawMessage
		if dec.Decode(&raw) != nil || bytes.Equal(raw, []byte("null")) || bytes.Equal(raw, []byte(`""`)) {
			return false
		}
		wipe(raw)
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return false
	}
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}

func (b *binding) bootstrap(in io.Reader) bool {
	body, err := readFrame(in, maxRequestBytes)
	defer wipe(body)
	return err == nil && fieldsAllowed(body, "token", "source", "pin", "vaults", "once") &&
		json.Unmarshal(body, b) == nil && lowerHex(b.Source, 32) && lowerHex(b.Pin, 64) && tokenForm(b.Token) &&
		(b.Vaults == nil || vaultListForm(b.Vaults)) && (b.Once == "" || lowerHex(b.Once, 32))
}

func (s *windowsSession) serveWindows() int {
	b := &s.binding
	if !b.bootstrap(os.Stdin) {
		return exitBroken
	}
	pipe, err := b.claim()
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return exitClaim
		}
		return exitUnsafe
	}
	defer windows.CloseHandle(pipe.h)
	channel, _ := b.handshake(os.Stdin, os.Stdout, false)
	if channel == nil || !channel.expect(os.Stdin, `{"id":1,"op":"open"}`) {
		return exitBroken
	}
	id := uint64(1)
	if !s.perform(channel, os.Stdout, request{ID: &id, Op: "open", Token: b.Token, Vaults: b.Vaults}) {
		return exitEnded
	}
	if !channel.expect(os.Stdin, "commit") || channel.send(os.Stdout, []byte("ready")) != nil {
		return exitBroken
	}
	os.Stdin.Close()
	os.Stdout.Close()
	// Only discovery changes the AAD suffix. Keep missing bound vaults on
	// subsequent starts, not just the subset the SDK reported at open.
	if b.Vaults == nil {
		for v := range s.helper.bound {
			b.Vaults = append(b.Vaults, v)
		}
		sort.Strings(b.Vaults)
	}
	return s.listen(pipe)
}

func (s *windowsSession) listen(pipe *namedPipe) int {
	firstBy := windows.DurationSinceBoot() + writeLimit
	for {
		now := windows.DurationSinceBoot()
		var wait time.Duration
		if s.binding.Once != "" {
			wait = firstBy - now
			if wait <= 0 {
				return exitEnded
			}
		}
		if !s.limits.phase(now, wait, false, false) {
			return exitEnded
		}
		switch pipe.connect() {
		case nil, windows.ERROR_PIPE_CONNECTED:
			if !s.limits.phase(windows.DurationSinceBoot(), 0, false, false) {
				return exitEnded
			}
			pipe.deadline = windows.DurationSinceBoot() + proofLimit
			if s.binding.Once != "" {
				pipe.deadline = min(pipe.deadline, firstBy)
			}
			if s.connection(pipe) {
				return exitEnded
			}
		case windows.ERROR_NO_DATA: // disconnected before ConnectNamedPipe
		default:
			return exitBroken
		}
		if windows.DisconnectNamedPipe(pipe.h) != nil {
			return exitBroken
		}
	}
}

// A bad proof closes only this connection. No diagnostic or provider request.
func (s *windowsSession) connection(pipe *namedPipe) bool {
	channel, end := s.binding.handshake(pipe, pipe, true)
	if channel == nil {
		return end
	}
	for {
		if !s.limits.phase(windows.DurationSinceBoot(), 0, false, false) {
			return true
		}
		pipe.deadline = windows.DurationSinceBoot() + writeLimit
		frame, err := channel.receive(pipe, 1, maxRequestBytes)
		if err != nil {
			return s.binding.Once != ""
		}
		req, ok := parse(frame, true)
		ok = ok && fieldsAllowed(frame, "op", "id", "vault", "item", "fields") && (req.Vault == "" || s.helper.bound[req.Vault])
		wipe(frame)
		if !ok {
			return s.binding.Once != ""
		}
		if !s.perform(channel, pipe, req) {
			// Don't discard the last sealed error while the client is
			// reading it. The supervisor also bounds this flush.
			_ = windows.FlushFileBuffers(pipe.h)
			return true
		}
		if pipe.failed {
			return s.binding.Once != ""
		}
	}
}

func (s *windowsSession) perform(channel *records, out io.Writer, req request) bool {
	within := 25 * time.Second
	if req.Op == "open" {
		within = 45 * time.Second
	}
	if !s.limits.phase(windows.DurationSinceBoot(), within+time.Second, true, false) {
		return false
	}
	s.helper.way.begin()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	done := make(chan reply, 1)
	go func() { done <- s.do(ctx, req) }()
	var answer reply
	select {
	case answer = <-done:
	case <-ctx.Done():
	}
	late := ctx.Err() != nil
	if late {
		answer = s.helper.fail(codeUnreachable)
	}
	pipe, named := out.(*namedPipe)
	sendLimit := writeLimit
	if named {
		pipe.deadline = windows.DurationSinceBoot() + writeLimit
		// A stalled writer is cancelled by the pipe, not the session alarm.
		sendLimit += time.Second
	}
	if answer == nil || !s.limits.phase(windows.DurationSinceBoot(), sendLimit, true, false) {
		return false
	}
	count := s.helper.way.read().requests
	answer.stamp(*req.ID, count)
	body, err := json.Marshal(answer)
	if err == nil && len(body) > maxAnswerBytes {
		wipe(body)
		answer = &failure{head: head{ID: *req.ID, Requests: count}, Code: codeTooLarge}
		body, err = json.Marshal(answer)
	}
	defer wipe(body)
	if err != nil {
		return false
	}
	sendErr := channel.send(out, body)
	if f, failed := answer.(*failure); late || (failed && (req.Op == "open" || f.ends())) {
		return false
	}
	if named {
		// An abandoned answer is never replayed and does not reset idle.
		return s.limits.phase(windows.DurationSinceBoot(), 0, false, sendErr == nil)
	}
	return sendErr == nil && s.limits.phase(windows.DurationSinceBoot(), writeLimit, false, true)
}
