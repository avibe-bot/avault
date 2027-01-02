// avault-op: the small program around 1Password's SDK. A part of avault; only avault starts it.
// What it is, what it answers and when it ends: PROTOCOL.md beside this file.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime/debug"
	"time"
)

const (
	protocolVersion = 1

	maxRequestBytes    = 64 * 1024
	maxAnswerBytes     = 1000 * 1000
	maxEntries         = 5000
	maxVaults          = 64
	maxTitleBytes      = 1024
	maxVaultTitleBytes = 256
	maxHosts           = 16
	maxFields          = 256
	maxReadFields      = 128
	maxValueBytes      = 256 * 1024

	httpDeadline = 20 * time.Second

	integrationName    = "Avibe"
	integrationVersion = "1"
)

// Exit statuses.
const (
	exitEnded  = 0
	exitBroken = 2
	exitUnsafe = 3
)

var proxyVariables = []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"}

func main() {
	os.Exit(start(os.Args))
}

func start(args []string) int {
	if len(args) != 1 {
		return exitUnsafe
	}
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

func keepOnlyProxyVariables() {
	kept := map[string]string{}
	for _, name := range proxyVariables {
		if value, ok := os.LookupEnv(name); ok {
			kept[name] = value
		}
	}
	os.Clearenv()
	for name, value := range kept {
		os.Setenv(name, value)
	}
}

type request struct {
	Op     string   `json:"op"`
	ID     *uint64  `json:"id"`
	Token  string   `json:"token"`
	Vaults []string `json:"vaults"`
	Vault  string   `json:"vault"`
	Item   string   `json:"item"`
	Fields []string `json:"fields"`
	// Proven: the content version avault holds as proven for the vault named. With it, item and read
	// ask 1Password for no version of their own.
	Proven *uint32 `json:"proven"`
}

// parse reads one request and checks its form. A request that is not well formed is a broken pipe
// partner, not a question to answer: the helper ends.
func parse(frame []byte, opened bool) (request, bool) {
	var req request
	decoder := json.NewDecoder(bytes.NewReader(frame))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil || req.ID == nil {
		return req, false
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return req, false
	}
	if req.Op == "open" {
		return req, !opened && req.Token != "" && (req.Vaults == nil || vaultListForm(req.Vaults)) &&
			req.Vault == "" && req.Item == "" && req.Fields == nil && req.Proven == nil
	}
	if !opened || req.Token != "" || req.Vaults != nil {
		return req, false
	}
	switch req.Op {
	case "version":
		return req, req.Vault == "" && req.Item == "" && req.Fields == nil && req.Proven == nil
	case "list":
		return req, isID(req.Vault) && req.Item == "" && req.Fields == nil && req.Proven == nil
	case "item":
		return req, isID(req.Vault) && isID(req.Item) && req.Fields == nil
	case "read":
		if !isID(req.Vault) || !isID(req.Item) || len(req.Fields) == 0 || len(req.Fields) > maxReadFields {
			return req, false
		}
		seen := map[string]bool{}
		for _, field := range req.Fields {
			if !isFieldID(field) || seen[field] {
				return req, false
			}
			seen[field] = true
		}
		return req, true
	}
	return req, false
}

type incoming struct {
	frame []byte
	err   error
}

type server struct {
	in          io.Reader
	out         io.Writer
	helper      *helper
	openWithin  time.Duration
	otherWithin time.Duration
	writeWithin time.Duration // how long avault may take to read an answer
	// Two nets under avault's own rule, which ends the helper 60 minutes after the last use and 12
	// hours after its start. Both are measured on the wall clock, so that the time the computer
	// sleeps counts. They are looked at every half minute and again when a request arrives: a helper
	// that wakes after its hour does not answer the request that woke it.
	idleEnd   time.Duration // without a request
	ageEnd    time.Duration // since its start: then it takes no new request
	lookEvery time.Duration // how often the two are looked at while nothing arrives; 0: by itself
	// ahead holds what arrived while the answer before it was still being handed over: avault had
	// read that answer, this side had not yet seen its own write come back. One request there is
	// avault asking on; a second one is a request before the answer to the first.
	ahead []incoming
}

// serve answers requests until the input ends, and returns the exit status.
func (s *server) serve() int {
	// The input is read beside the work, so that its end is seen at once, also in the middle of a
	// request: that is how avault ends this program, and what happens when avault itself ends.
	frames := make(chan incoming)
	go func() {
		for {
			frame, err := readFrame(s.in, maxRequestBytes)
			frames <- incoming{frame, err}
			if err != nil {
				return
			}
		}
	}()

	started := wall()
	lastUse := started
	// over says whether one of the two nets has been reached.
	over := func() bool {
		now := wall()
		return now.Sub(lastUse) >= s.idleEnd || now.Sub(started) >= s.ageEnd
	}
	every := s.lookEvery
	if every <= 0 {
		every = s.idleEnd
		if s.ageEnd < every {
			every = s.ageEnd
		}
		if every = every / 4; every > 30*time.Second {
			every = 30 * time.Second
		} else if every < time.Millisecond {
			every = time.Millisecond
		}
	}
	look := time.NewTicker(every)
	defer look.Stop()
	for {
		var next incoming
		if len(s.ahead) > 0 {
			next, s.ahead = s.ahead[0], s.ahead[1:]
		} else {
			waiting := true
			for waiting {
				select {
				case <-look.C:
					if over() {
						return exitEnded
					}
				case next = <-frames:
					waiting = false
				}
			}
		}
		if over() {
			// Too late: the request is not answered. avault finds the helper ended and starts a new one.
			wipe(next.frame)
			return exitEnded
		}
		if errors.Is(next.err, io.EOF) {
			return exitEnded
		}
		if next.err != nil {
			return s.broken(0, frames)
		}
		req, ok := parse(next.frame, s.helper.client != nil)
		wipe(next.frame)
		// A vault this helper is not bound to: avault refuses that before it asks, so whoever asks
		// for it here is not avault.
		if ok && req.Vault != "" && !s.helper.bound[req.Vault] {
			ok = false
		}
		if !ok {
			var id uint64
			if req.ID != nil {
				id = *req.ID
			}
			// Nothing was asked of 1Password for a request that is not one.
			s.helper.way.begin()
			return s.broken(id, frames)
		}
		status, goOn := s.answer(req, frames)
		if !goOn {
			return status
		}
		lastUse = wall()
		if lastUse.Sub(started) >= s.ageEnd {
			// Its last hour has passed: the request in hand is finished, no new one is taken.
			return exitEnded
		}
	}
}

// wall is the time of day without Go's monotonic reading, which stands still while the computer
// sleeps. Differences of such times count the sleep.
func wall() time.Time { return time.Now().Round(0) }

// broken answers a request that cannot be understood, if it still can, and ends.
func (s *server) broken(id uint64, frames <-chan incoming) int {
	if s.write(&failure{Code: codeFailed}, id, s.helper.way.read().requests, frames) == inputEnded {
		return exitEnded
	}
	return exitBroken
}

// answer does one request. It returns the exit status and whether the helper goes on.
func (s *server) answer(req request, frames <-chan incoming) (int, bool) {
	within := s.otherWithin
	if req.Op == "open" {
		within = s.openWithin
	}
	s.helper.way.begin()
	if len(s.ahead) > 0 {
		// A second request is here already, before the answer to this one.
		return s.broken(*req.ID, frames), false
	}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()

	done := make(chan reply, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- nil
			}
		}()
		done <- s.do(ctx, req)
	}()

	var result reply
	late := false
	select {
	case result = <-done:
		late = ctx.Err() != nil
	case <-ctx.Done():
		// The SDK did not come back in time. Whatever it still does, its answer is not waited for.
		result, late = s.helper.fail(codeUnreachable), true
	case next := <-frames:
		if errors.Is(next.err, io.EOF) {
			return exitEnded, false
		}
		// A second request before the answer to the first.
		wipe(next.frame)
		return s.broken(*req.ID, frames), false
	}
	if result == nil {
		return s.broken(*req.ID, frames), false
	}

	switch s.write(result, *req.ID, s.helper.way.read().requests, frames) {
	case inputEnded:
		return exitEnded, false
	case notWritten:
		return exitBroken, false
	}
	if failed, isFailure := result.(*failure); isFailure && failed.ends() {
		return exitEnded, false
	}
	return exitEnded, !late
}

func (s *server) do(ctx context.Context, req request) reply {
	switch req.Op {
	case "open":
		return s.helper.open(ctx, req.Token, req.Vaults)
	case "version":
		return s.helper.version(ctx)
	case "list":
		return s.helper.list(ctx, req.Vault)
	case "item":
		return s.helper.item(ctx, req.Vault, req.Item, req.Proven)
	default:
		return s.helper.read(ctx, req.Vault, req.Item, req.Fields, req.Proven)
	}
}

// What became of an answer.
const (
	written    = iota
	notWritten // avault did not take it in time, or the pipe is broken
	inputEnded // the input ended while the answer waited to be taken: that is the helper's end
)

// write sends one answer, with the request's id and the count of what was asked of 1Password for
// it. An answer over the limit becomes too_large. avault may be slow to read, or not read at all:
// the end of the input is obeyed here too, and the wait has a deadline of its own.
func (s *server) write(result reply, id uint64, requests int, frames <-chan incoming) int {
	result.stamp(id, requests)
	body, err := json.Marshal(result)
	if err == nil && len(body) > maxAnswerBytes {
		wipe(body)
		body, err = json.Marshal(&failure{head: head{ID: id, Requests: requests}, Code: codeTooLarge})
	}
	if err != nil {
		return notWritten
	}
	done := make(chan error, 1)
	go func() {
		done <- writeFrame(s.out, body)
		wipe(body)
	}()
	within := time.NewTimer(s.writeWithin)
	defer within.Stop()
	for {
		select {
		case err := <-done:
			if err != nil {
				return notWritten
			}
			return written
		case next := <-frames:
			if errors.Is(next.err, io.EOF) {
				return inputEnded
			}
			if len(s.ahead) >= 2 {
				// More than a request and its hasty follower ahead of one answer: that is not avault.
				wipe(next.frame)
				return notWritten
			}
			// avault has read this answer and asks on; our own write has only not come back yet.
			s.ahead = append(s.ahead, next)
		case <-within.C:
			return notWritten
		}
	}
}
