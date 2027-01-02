package main

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The gate is the one way out of this program. The SDK's core asks its host for every HTTP request,
// and the host (extism) sends it with http.DefaultClient; installGate puts the gate there. It lets
// through https to 1Password's own hosts and nothing else, counts every request, and notes what came
// back. The codes of PROTOCOL.md are told apart by these notes, never by the SDK's text.

var errNotOnePassword = errors.New("not a 1Password host")

type gateNotes struct {
	requests   int   // sent for the request in hand, failed ones included
	statuses   []int // HTTP statuses that were not 2xx, at most 8
	retryAfter int   // seconds 1Password asked us to wait, -1 if it did not say
	// Since the last mark:
	noAnswer    bool // a request ended without a whole HTTP answer
	serverError bool // 1Password answered 5xx
	limited     bool // 1Password answered 429
	blocked     bool // the SDK asked for something that is not 1Password over https
}

type gate struct {
	base  http.RoundTripper
	mutex sync.Mutex
	notes gateNotes
}

func newGate(base http.RoundTripper) *gate {
	return &gate{base: base, notes: gateNotes{retryAfter: -1}}
}

// installGate makes the gate the only HTTP way of this process.
func installGate() *gate {
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.ResponseHeaderTimeout = httpDeadline
	way := newGate(base)
	http.DefaultTransport = way
	http.DefaultClient = &http.Client{Transport: way, Timeout: httpDeadline}
	return way
}

// begin starts the notes of a new request of avault's.
func (way *gate) begin() {
	way.mutex.Lock()
	defer way.mutex.Unlock()
	way.notes = gateNotes{retryAfter: -1}
}

// mark forgets how the calls before went, and keeps the count: the next failure is judged by itself.
func (way *gate) mark() {
	way.mutex.Lock()
	defer way.mutex.Unlock()
	way.notes.noAnswer, way.notes.serverError, way.notes.limited, way.notes.blocked = false, false, false, false
}

func (way *gate) read() gateNotes {
	way.mutex.Lock()
	defer way.mutex.Unlock()
	notes := way.notes
	notes.statuses = append([]int(nil), way.notes.statuses...)
	return notes
}

func onePasswordHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, domain := range []string{"1password.com", "1password.ca", "1password.eu"} {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func (way *gate) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL == nil || request.URL.Scheme != "https" || !onePasswordHost(request.URL.Hostname()) {
		way.mutex.Lock()
		way.notes.blocked = true
		way.mutex.Unlock()
		return nil, errNotOnePassword
	}
	way.mutex.Lock()
	way.notes.requests++
	way.mutex.Unlock()

	response, err := way.base.RoundTrip(request)

	way.mutex.Lock()
	defer way.mutex.Unlock()
	if err != nil {
		way.notes.noAnswer = true
		return nil, err
	}
	if status := response.StatusCode; status < 200 || status > 299 {
		if len(way.notes.statuses) < 8 {
			way.notes.statuses = append(way.notes.statuses, status)
		}
		if status >= 500 {
			way.notes.serverError = true
		}
		if status == http.StatusTooManyRequests {
			way.notes.limited = true
			if wait, ok := retryAfterSeconds(response.Header.Get("Retry-After"), time.Now()); ok {
				way.notes.retryAfter = wait
			}
		}
	}
	if response.Body != nil {
		response.Body = &notedBody{ReadCloser: response.Body, way: way}
	}
	return response, nil
}

// notedBody notes a connection that breaks after the headers came, while the body is read: that is
// as little an answer as none at all, and must not be taken for a refusal of the token.
type notedBody struct {
	io.ReadCloser
	way *gate
}

func (body *notedBody) Read(buffer []byte) (int, error) {
	count, err := body.ReadCloser.Read(buffer)
	if err != nil && !errors.Is(err, io.EOF) {
		body.way.mutex.Lock()
		body.way.notes.noAnswer = true
		body.way.mutex.Unlock()
	}
	return count, err
}

// retryAfterSeconds reads a Retry-After header: a number of seconds or an HTTP date.
func retryAfterSeconds(header string, now time.Time) (int, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, false
	}
	if seconds, err := strconv.Atoi(header); err == nil {
		if seconds < 0 || seconds > 7*24*3600 {
			return 0, false
		}
		return seconds, true
	}
	if when, err := http.ParseTime(header); err == nil {
		wait := int(when.Sub(now) / time.Second)
		if wait < 0 {
			wait = 0
		}
		if wait > 7*24*3600 {
			return 0, false
		}
		return wait, true
	}
	return 0, false
}
