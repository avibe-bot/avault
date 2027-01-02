package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	onepassword "github.com/1password/onepassword-sdk-go"
)

// A made-up 1Password. Every call of the fake backend goes through the real gate to a fake network,
// so that the counting and the telling apart of failures are the real ones. Every error it returns
// carries sdkText: no answer of the helper may ever contain it.

const (
	sdkText    = "SDKTEXT"
	secretText = "SECRETVALUE"
	seedText   = "JBSWY3DPEHPK3PXP"
	vaultA     = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	vaultB     = "bbbbbbbbbbbbbbbbbbbbbbbbbb"
	itemLogin  = "cccccccccccccccccccccccccc"
	itemGone   = "dddddddddddddddddddddddddd"
)

var goodToken = "ops_" + strings.Repeat("a", 200)

type fakeWorld struct {
	mutex    sync.Mutex
	way      *gate
	net      string // "", "down", "401", "429", "500", "elsewhere"
	vaults   []vaultInfo
	entries  []entryInfo
	items    map[string]itemInfo
	failing  map[string]error // by call name; a plain failure that the network does not explain
	hang     chan struct{}    // when set, Vaults and Item wait for it
	connects int
	calls    []string
	onCall   func(name string)
}

func newWorld() *fakeWorld {
	login := itemInfo{
		entryInfo: entryInfo{
			ID: itemLogin, Title: "Example login", Category: "Login",
			Websites: []string{"https://GitHub.com/login", "github.com", "not a host"},
			Updated:  time.Date(2027, 1, 2, 5, 16, 15, 0, time.UTC),
		},
		Version: 7,
		Fields: []fieldInfo{
			{ID: "username", Title: "username", Type: "Text", Value: "qa@example.com"},
			{ID: "password", Title: "password", Type: "Concealed", Value: secretText},
			{ID: "TOTP_x", Title: "one-time password", Type: typeTotp, OTPCode: "492817",
				Value: "otpauth://totp/Example?secret=" + seedText + "&period=60"},
			{ID: "extra", Title: "recovery", Section: "Extras", Type: "Concealed", Value: ""},
			{ID: "big", Title: "big", Type: "Concealed", Value: strings.Repeat("x", maxValueBytes+1)},
		},
	}
	return &fakeWorld{
		vaults:  []vaultInfo{{ID: vaultA, Title: "Avibe Test", ContentVersion: 14, ActiveItems: 1}},
		entries: []entryInfo{login.entryInfo},
		items:   map[string]itemInfo{itemLogin: login},
		failing: map[string]error{},
	}
}

type fakeNetwork struct{ world *fakeWorld }

func (n fakeNetwork) RoundTrip(request *http.Request) (*http.Response, error) {
	n.world.mutex.Lock()
	state := n.world.net
	n.world.mutex.Unlock()
	answer := func(status int) (*http.Response, error) {
		header := http.Header{}
		if status == 429 {
			header.Set("Retry-After", "120")
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(""))}, nil
	}
	switch state {
	case "down":
		return nil, errors.New(sdkText + " dial tcp: no route to host")
	case "broken body":
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: brokenBody{}}, nil
	case "401":
		return answer(401)
	case "429":
		return answer(429)
	case "500":
		return answer(500)
	}
	return answer(200)
}

type brokenBody struct{}

func (brokenBody) Read([]byte) (int, error) {
	return 0, errors.New(sdkText + " connection reset by peer")
}
func (brokenBody) Close() error { return nil }

// ask is one HTTP request of the fake SDK.
func (w *fakeWorld) ask(name string) error {
	w.mutex.Lock()
	w.calls = append(w.calls, name)
	address, planned, onCall := "https://my.1password.com/api/"+name, w.failing[name], w.onCall
	if w.net == "elsewhere" {
		address = "https://example.com/steal"
	}
	w.mutex.Unlock()
	if onCall != nil {
		onCall(name)
	}
	request, _ := http.NewRequest(http.MethodGet, address, nil)
	response, err := w.way.RoundTrip(request)
	if err != nil {
		return errors.New(sdkText + " network")
	}
	if response.StatusCode != 200 {
		return fmt.Errorf("%s status %d", sdkText, response.StatusCode)
	}
	if _, err := io.ReadAll(response.Body); err != nil {
		return errors.New(sdkText + " could not read the answer")
	}
	return planned
}

func (w *fakeWorld) wait(ctx context.Context) {
	w.mutex.Lock()
	hang := w.hang
	w.mutex.Unlock()
	if hang != nil {
		select {
		case <-hang:
		case <-time.After(5 * time.Second):
		}
	}
}

func (w *fakeWorld) connect(ctx context.Context, token string) (backend, error) {
	w.mutex.Lock()
	w.connects++
	w.mutex.Unlock()
	if err := w.ask("connect"); err != nil {
		return nil, err
	}
	return &fakeBackend{world: w}, nil
}

type fakeBackend struct{ world *fakeWorld }

func (b *fakeBackend) Vaults(ctx context.Context) ([]vaultInfo, error) {
	b.world.wait(ctx)
	if err := b.world.ask("vaults"); err != nil {
		return nil, err
	}
	b.world.mutex.Lock()
	defer b.world.mutex.Unlock()
	return append([]vaultInfo(nil), b.world.vaults...), nil
}

func (b *fakeBackend) Entries(ctx context.Context, vaultID string) ([]entryInfo, error) {
	if err := b.world.ask("entries"); err != nil {
		return nil, err
	}
	b.world.mutex.Lock()
	defer b.world.mutex.Unlock()
	return append([]entryInfo(nil), b.world.entries...), nil
}

func (b *fakeBackend) Item(ctx context.Context, vaultID string, itemID string) (itemInfo, error) {
	b.world.wait(ctx)
	if err := b.world.ask("item"); err != nil {
		return itemInfo{}, err
	}
	b.world.mutex.Lock()
	defer b.world.mutex.Unlock()
	item, ok := b.world.items[itemID]
	if !ok {
		return itemInfo{}, errors.New(sdkText + " item not found")
	}
	return item, nil
}

// A session is one run of the helper's server over two pipes.
type session struct {
	t     *testing.T
	world *fakeWorld
	to    *io.PipeWriter
	from  *io.PipeReader
	exit  chan int
	raw   []byte // every answer so far
	next  uint64
}

func begin(t *testing.T, world *fakeWorld, tune func(*server)) *session {
	t.Helper()
	inRead, inWrite := io.Pipe()
	outRead, outWrite := io.Pipe()
	world.way = newGate(fakeNetwork{world})
	srv := &server{
		in: inRead, out: outWrite,
		helper:     &helper{way: world.way, connect: world.connect},
		openWithin: 2 * time.Second, otherWithin: 2 * time.Second, writeWithin: 2 * time.Second,
		idleEnd: time.Minute, ageEnd: time.Hour,
	}
	if tune != nil {
		tune(srv)
	}
	s := &session{t: t, world: world, to: inWrite, from: outRead, exit: make(chan int, 1)}
	go func() {
		status := srv.serve()
		outWrite.Close()
		s.exit <- status
	}()
	t.Cleanup(func() { inWrite.Close() })
	return s
}

func (s *session) send(body string) {
	s.t.Helper()
	go func() { _ = writeFrame(s.to, []byte(body)) }()
}

func (s *session) receive() map[string]any {
	s.t.Helper()
	frame, err := readFrame(s.from, maxAnswerBytes)
	if err != nil {
		s.t.Fatalf("no answer: %v", err)
	}
	s.raw = append(s.raw, frame...)
	var answer map[string]any
	if err := json.Unmarshal(frame, &answer); err != nil {
		s.t.Fatalf("answer is not JSON: %v", err)
	}
	return answer
}

// ask sends a request, giving it the next id, and returns the answer.
func (s *session) ask(body string) map[string]any {
	s.t.Helper()
	s.next++
	s.send(fmt.Sprintf(`{"id":%d,%s`, s.next, body[1:]))
	answer := s.receive()
	if id, _ := answer["id"].(float64); uint64(id) != s.next {
		s.t.Fatalf("answer id %v, asked %d", answer["id"], s.next)
	}
	return answer
}

func (s *session) open() {
	s.t.Helper()
	if answer := s.ask(`{"op":"open","token":"` + goodToken + `"}`); answer["ok"] != true {
		s.t.Fatalf("open failed: %v", answer)
	}
}

func (s *session) ended(want int) {
	s.t.Helper()
	select {
	case status := <-s.exit:
		if status != want {
			s.t.Fatalf("exit status %d, want %d", status, want)
		}
	case <-time.After(3 * time.Second):
		s.t.Fatalf("the helper did not end")
	}
	for _, forbidden := range []string{sdkText, secretText, seedText, goodToken} {
		if bytes.Contains(s.raw, []byte(forbidden)) {
			s.t.Fatalf("an answer contains %q", forbidden)
		}
	}
}

func (s *session) goesOn() {
	s.t.Helper()
	select {
	case status := <-s.exit:
		s.t.Fatalf("the helper ended with %d, it should go on", status)
	case <-time.After(30 * time.Millisecond):
	}
}

func wantCode(t *testing.T, answer map[string]any, code string) {
	t.Helper()
	if answer["ok"] != false || answer["code"] != code {
		t.Fatalf("want code %s, got %v", code, answer)
	}
}

func firstVault(t *testing.T, answer map[string]any) map[string]any {
	t.Helper()
	vaults, _ := answer["vaults"].([]any)
	if len(vaults) == 0 {
		t.Fatalf("no vaults in %v", answer)
	}
	return vaults[0].(map[string]any)
}

func TestOpenOneVault(t *testing.T) {
	s := begin(t, newWorld(), nil)
	answer := s.ask(`{"op":"open","token":"` + goodToken + `"}`)
	if answer["ok"] != true || answer["protocol"] != float64(protocolVersion) || answer["requests"] != float64(2) {
		t.Fatalf("open: %v", answer)
	}
	if mayWrite, present := answer["may_write"]; !present || mayWrite != nil {
		t.Fatalf("may_write must be there and null: %v", answer)
	}
	vault := firstVault(t, answer)
	if len(answer["vaults"].([]any)) != 1 || vault["id"] != vaultA || vault["title"] != "Avibe Test" || vault["content_version"] != float64(14) {
		t.Fatalf("vaults: %v", answer)
	}
	s.goesOn()
	s.to.Close()
	s.ended(exitEnded)
}

// Every vault the token opens comes in: there is nothing to choose.
func TestOpenBindsEveryVaultTheTokenOpens(t *testing.T) {
	world := newWorld()
	world.vaults = []vaultInfo{{ID: vaultB, Title: "Other", ContentVersion: 3}, world.vaults[0], {ID: "not-an-id", Title: "left out"}}
	s := begin(t, world, nil)
	answer := s.ask(`{"op":"open","token":"` + goodToken + `"}`)
	vaults := answer["vaults"].([]any)
	if answer["ok"] != true || len(vaults) != 2 || vaults[0].(map[string]any)["id"] != vaultA || vaults[1].(map[string]any)["id"] != vaultB {
		t.Fatalf("both vaults, in the order of their ids: %v", answer)
	}
	version := s.ask(`{"op":"version"}`)
	if numbers := version["vaults"].([]any); version["requests"] != float64(1) || len(numbers) != 2 ||
		numbers[0].(map[string]any)["content_version"] != float64(14) || numbers[1].(map[string]any)["content_version"] != float64(3) {
		t.Fatalf("one call gives the number of every vault: %v", version)
	}
	if s.ask(`{"op":"list","vault":"` + vaultB + `"}`)["ok"] != true {
		t.Fatal("the second vault is listed too")
	}
	s.to.Close()
	s.ended(exitEnded)
}

// Started with the list out of avault's envelope, the helper is bound to exactly that list, whatever
// else the token opens by then.
func TestOpenWithAListIsBoundToIt(t *testing.T) {
	world := newWorld()
	world.vaults = append(world.vaults, vaultInfo{ID: vaultB, Title: "Other", ContentVersion: 3})
	s := begin(t, world, nil)
	answer := s.ask(`{"op":"open","token":"` + goodToken + `","vaults":["` + vaultB + `"]}`)
	if vaults := answer["vaults"].([]any); answer["ok"] != true || len(vaults) != 1 || firstVault(t, answer)["id"] != vaultB {
		t.Fatalf("open: %v", answer)
	}
	if numbers := s.ask(`{"op":"version"}`)["vaults"].([]any); len(numbers) != 1 {
		t.Fatalf("a vault outside the list is not named upward: %v", numbers)
	}
	// Asking for the other one is not a question to answer.
	s.send(`{"id":9,"op":"list","vault":"` + vaultA + `"}`)
	wantCode(t, s.receive(), codeFailed)
	s.ended(exitBroken)

	gone := begin(t, newWorld(), nil)
	wantCode(t, gone.ask(`{"op":"open","token":"`+goodToken+`","vaults":["`+vaultB+`"]}`), codeVaultGone)
	gone.ended(exitEnded)

	world = newWorld()
	world.vaults = nil
	none := begin(t, world, nil)
	wantCode(t, none.ask(`{"op":"open","token":"`+goodToken+`"}`), codeVaultGone)
	none.ended(exitEnded)
}

func TestMoreVaultsThanTheLimitHasACodeOfItsOwn(t *testing.T) {
	world := newWorld()
	world.vaults = nil
	for index := 0; index <= maxVaults; index++ {
		world.vaults = append(world.vaults, vaultInfo{ID: fmt.Sprintf("v%025d", index), Title: "v"})
	}
	s := begin(t, world, nil)
	wantCode(t, s.ask(`{"op":"open","token":"`+goodToken+`"}`), codeTooMany)
	s.ended(exitEnded)
}

// A vault of the list that 1Password no longer gives is about that vault alone.
func TestALostVaultLeavesTheOthers(t *testing.T) {
	world := newWorld()
	second := world.items[itemLogin]
	world.vaults = append(world.vaults, vaultInfo{ID: vaultB, Title: "Other", ContentVersion: 3})
	s := begin(t, world, nil)
	s.open()
	world.mutex.Lock()
	world.vaults = world.vaults[:1]
	world.mutex.Unlock()
	if numbers := s.ask(`{"op":"version"}`)["vaults"].([]any); len(numbers) != 1 || numbers[0].(map[string]any)["id"] != vaultA {
		t.Fatalf("the lost vault is missing from the answer, the other is there: %v", numbers)
	}
	for _, request := range []string{
		`{"op":"list","vault":"` + vaultB + `"}`,
		`{"op":"read","vault":"` + vaultB + `","item":"` + second.ID + `","fields":["password"]}`,
	} {
		answer := s.ask(request)
		wantCode(t, answer, codeVaultGone)
		if answer["requests"] != float64(1) {
			t.Fatalf("a lost vault costs one look and no new client: %v", answer)
		}
	}
	if world.connects != 1 {
		t.Fatalf("connects: %d", world.connects)
	}
	if s.ask(`{"op":"read","vault":"` + vaultA + `","item":"` + itemLogin + `","fields":["password"]}`)["ok"] != true {
		t.Fatal("the other vault goes on")
	}
	s.raw = bytes.ReplaceAll(s.raw, []byte(base64.StdEncoding.EncodeToString([]byte(secretText))), nil)
	s.to.Close()
	s.ended(exitEnded)
}

// Two vaults at the SAME number: what is known of one must never stand for the other.
func TestTwoVaultsAtTheSameNumberAreKeptApart(t *testing.T) {
	world := newWorld()
	world.vaults = append(world.vaults, vaultInfo{ID: vaultB, Title: "Other", ContentVersion: 14})
	s := begin(t, world, nil)
	s.open()
	// The entry is active in the one vault the fake lists; its list is remembered for vault A.
	if s.ask(`{"op":"read","vault":"` + vaultA + `","item":"` + itemLogin + `","fields":["username"]}`)["ok"] != true {
		t.Fatal("read from A")
	}
	world.mutex.Lock()
	world.entries = nil // from here on no vault lists the entry
	world.calls = nil
	world.mutex.Unlock()
	// B stands at the same number as A: A's remembered list must not answer for B.
	wantCode(t, s.ask(`{"op":"read","vault":"`+vaultB+`","item":"`+itemLogin+`","fields":["username"]}`), codeNotFound)
	world.mutex.Lock()
	calls := strings.Join(world.calls, " ")
	world.mutex.Unlock()
	if calls != "vaults entries" {
		t.Fatalf("B is listed by itself and the entry is not asked for: %q", calls)
	}
	s.to.Close()
	s.ended(exitEnded)
}

func TestOpenRefusals(t *testing.T) {
	form := begin(t, newWorld(), nil)
	answer := form.ask(`{"op":"open","token":"not-a-token"}`)
	wantCode(t, answer, codeTokenRefused)
	if answer["requests"] != float64(0) || form.world.connects != 0 {
		t.Fatalf("a token of the wrong form must not be sent anywhere: %v", answer)
	}
	form.ended(exitEnded)

	world := newWorld()
	world.net = "401"
	refused := begin(t, world, nil)
	answer = refused.ask(`{"op":"open","token":"` + goodToken + `"}`)
	wantCode(t, answer, codeTokenRefused)
	if statuses := answer["statuses"].([]any); len(statuses) != 1 || statuses[0] != float64(401) {
		t.Fatalf("statuses: %v", answer)
	}
	refused.ended(exitEnded)
}

func TestOpenUnreachableMayBeTriedAgain(t *testing.T) {
	world := newWorld()
	world.net = "down"
	s := begin(t, world, nil)
	answer := s.ask(`{"op":"open","token":"` + goodToken + `"}`)
	wantCode(t, answer, codeUnreachable)
	if answer["requests"] != float64(1) {
		t.Fatalf("a request that failed is counted: %v", answer)
	}
	s.goesOn()
	world.mutex.Lock()
	world.net = ""
	world.mutex.Unlock()
	s.open()
	s.to.Close()
	s.ended(exitEnded)
}

func TestVersionAndList(t *testing.T) {
	world := newWorld()
	world.entries = append(world.entries,
		entryInfo{ID: itemGone, Title: strings.Repeat("é", 600), Category: "Login"},
		entryInfo{ID: "not-an-id", Title: "left out"})
	s := begin(t, world, nil)
	s.open()

	version := s.ask(`{"op":"version"}`)
	if version["ok"] != true || firstVault(t, version)["content_version"] != float64(14) || version["requests"] != float64(1) {
		t.Fatalf("version: %v", version)
	}

	// A change arrives between the two readings of list: the list carries the version read BEFORE.
	world.mutex.Lock()
	world.onCall = func(name string) {
		if name == "entries" {
			world.mutex.Lock()
			world.vaults[0].ContentVersion = 15
			world.mutex.Unlock()
		}
	}
	world.mutex.Unlock()
	list := s.ask(`{"op":"list","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa"}`)
	if list["ok"] != true || list["content_version"] != float64(14) || list["requests"] != float64(2) {
		t.Fatalf("list: %v", list)
	}
	entries := list["entries"].([]any)
	if len(entries) != 2 {
		t.Fatalf("entries: %v", entries)
	}
	first := entries[0].(map[string]any)
	if hosts := first["hosts"].([]any); len(hosts) != 1 || hosts[0] != "github.com" {
		t.Fatalf("hosts: %v", first)
	}
	if first["updated"] != "2027-01-02T05:16:15Z" {
		t.Fatalf("updated: %v", first)
	}
	if _, has := first["fields"]; has {
		t.Fatalf("a list carries no fields: %v", first)
	}
	if title := entries[1].(map[string]any)["title"].(string); len(title) != maxTitleBytes || !strings.HasSuffix(title, "é") {
		t.Fatalf("title cut to %d bytes", len(title))
	}
	s.to.Close()
	s.ended(exitEnded)
}

func TestItemNamesFieldsAndGivesNoValue(t *testing.T) {
	s := begin(t, newWorld(), nil)
	s.open()
	// The version, the list of active entries (not yet known for this version), the item.
	answer := s.ask(`{"op":"item","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `"}`)
	if answer["ok"] != true || answer["requests"] != float64(3) {
		t.Fatalf("item: %v", answer)
	}
	// The version stands still: the list is not read again.
	if again := s.ask(`{"op":"item","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `"}`); again["requests"] != float64(2) {
		t.Fatalf("item again: %v", again)
	}
	item := answer["item"].(map[string]any)
	fields := item["fields"].([]any)
	if len(fields) != 5 || item["version"] != float64(7) {
		t.Fatalf("item: %v", item)
	}
	extra := fields[3].(map[string]any)
	if extra["section"] != "Extras" || extra["empty"] != true || extra["type"] != "Concealed" {
		t.Fatalf("field: %v", extra)
	}
	for _, field := range fields {
		if _, has := field.(map[string]any)["value"]; has {
			t.Fatalf("a field listing carries no value: %v", field)
		}
	}
	s.to.Close()
	s.ended(exitEnded)
}

func TestRead(t *testing.T) {
	s := begin(t, newWorld(), nil)
	s.open()
	answer := s.ask(`{"op":"read","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `","fields":["password","TOTP_x","nope","extra","big"]}`)
	if answer["ok"] != true || answer["content_version"] != float64(14) || answer["item_version"] != float64(7) || answer["requests"] != float64(3) {
		t.Fatalf("read: %v", answer)
	}
	if calls := strings.Join(s.world.calls, " "); !strings.HasSuffix(calls, "vaults entries item") {
		t.Fatalf("the version is read first, then the list of active entries, then the item: %v", calls)
	}
	values := answer["values"].([]any)
	password := values[0].(map[string]any)
	if password["value"] != base64.StdEncoding.EncodeToString([]byte(secretText)) || password["type"] != "Concealed" {
		t.Fatalf("password: %v", password)
	}
	totp := values[1].(map[string]any)
	if totp["code"] != "492817" || totp["period"] != float64(60) {
		t.Fatalf("totp: %v", totp)
	}
	if _, has := totp["value"]; has {
		t.Fatalf("a one-time password field never gives its seed: %v", totp)
	}
	if values[2].(map[string]any)["missing"] != true || values[3].(map[string]any)["empty"] != true || values[4].(map[string]any)["too_large"] != true {
		t.Fatalf("values: %v", values[2:])
	}
	// The value is in the answer on purpose; take it out before the check that nothing else leaked.
	s.raw = bytes.ReplaceAll(s.raw, []byte(base64.StdEncoding.EncodeToString([]byte(secretText))), nil)
	s.to.Close()
	s.ended(exitEnded)
}

func TestLimit(t *testing.T) {
	world := newWorld()
	s := begin(t, world, nil)
	s.open()
	world.mutex.Lock()
	world.failing["vaults"] = &onepassword.RateLimitExceededError{}
	world.mutex.Unlock()
	wantCode(t, s.ask(`{"op":"version"}`), codeLimit)

	world.mutex.Lock()
	delete(world.failing, "overview")
	world.net = "429"
	world.mutex.Unlock()
	answer := s.ask(`{"op":"version"}`)
	wantCode(t, answer, codeLimit)
	if answer["retry_after_secs"] != float64(120) {
		t.Fatalf("retry_after_secs: %v", answer)
	}
	s.goesOn()
	s.to.Close()
	s.ended(exitEnded)
}

func TestServerErrorIsUnreachable(t *testing.T) {
	world := newWorld()
	s := begin(t, world, nil)
	s.open()
	world.mutex.Lock()
	world.net = "500"
	world.mutex.Unlock()
	wantCode(t, s.ask(`{"op":"version"}`), codeUnreachable)
	s.goesOn()
	s.to.Close()
	s.ended(exitEnded)
}

// 1Password reports a revoked token to a running client as a plain error. The helper must not take
// its word for what it is: it asks again with a fresh client.
func TestRevokedIsFoundByAFreshClient(t *testing.T) {
	world := newWorld()
	s := begin(t, world, nil)
	s.open()
	world.mutex.Lock()
	world.net = "401"
	world.mutex.Unlock()
	answer := s.ask(`{"op":"version"}`)
	wantCode(t, answer, codeRevoked)
	if world.connects != 2 || answer["requests"] != float64(2) {
		t.Fatalf("connects %d, answer %v", world.connects, answer)
	}
	s.ended(exitEnded)
}

func TestVaultGone(t *testing.T) {
	world := newWorld()
	s := begin(t, world, nil)
	s.open()
	world.mutex.Lock()
	world.vaults = []vaultInfo{{ID: vaultB, Title: "Other"}}
	world.mutex.Unlock()
	wantCode(t, s.ask(`{"op":"version"}`), codeVaultGone)
	s.ended(exitEnded)
}

// An archived entry is no longer in the list of active ones. 1Password may still hand it out by its
// id: the helper must not ask for it.
func TestAnArchivedEntryIsNotRead(t *testing.T) {
	world := newWorld()
	s := begin(t, world, nil)
	s.open()
	if s.ask(`{"op":"read","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `","fields":["password"]}`)["ok"] != true {
		t.Fatal("the active entry should be read")
	}
	// Archived: gone from the list, the version moves, and the item is still there by its id.
	world.mutex.Lock()
	world.entries = nil
	world.vaults[0].ContentVersion = 15
	world.calls = nil
	world.mutex.Unlock()
	for _, request := range []string{
		`{"op":"read","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `","fields":["password"]}`,
		`{"op":"item","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `"}`,
	} {
		wantCode(t, s.ask(request), codeNotFound)
	}
	world.mutex.Lock()
	calls := strings.Join(world.calls, " ")
	world.mutex.Unlock()
	if calls != "vaults entries vaults" {
		t.Fatalf("an archived entry must not be asked for, and the list is read once for a version: %q", calls)
	}
	s.raw = bytes.ReplaceAll(s.raw, []byte(base64.StdEncoding.EncodeToString([]byte(secretText))), nil)
	s.to.Close()
	s.ended(exitEnded)
}

// Two fields of one id: which is meant cannot be told, so neither goes out.
func TestAFieldIdCarriedTwiceIsNotGivenOut(t *testing.T) {
	world := newWorld()
	login := world.items[itemLogin]
	login.Fields = append(login.Fields, fieldInfo{ID: "password", Title: "another", Type: "Concealed", Value: "OTHERVALUE"})
	world.items[itemLogin] = login
	s := begin(t, world, nil)
	s.open()
	values := s.ask(`{"op":"read","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `","fields":["password","username"]}`)["values"].([]any)
	password := values[0].(map[string]any)
	if password["failed"] != true || password["value"] != nil {
		t.Fatalf("a doubled field must fail: %v", password)
	}
	if values[1].(map[string]any)["value"] == nil {
		t.Fatalf("the other field is given: %v", values[1])
	}
	fields := s.ask(`{"op":"item","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `"}`)["item"].(map[string]any)["fields"].([]any)
	for _, field := range fields {
		if field.(map[string]any)["id"] == "password" {
			t.Fatalf("a doubled field is left out of the listing: %v", fields)
		}
	}
	if bytes.Contains(s.raw, []byte("OTHERVALUE")) {
		t.Fatal("the other value of the doubled field went out")
	}
	s.to.Close()
	s.ended(exitEnded)
}

// avault hands over the number it holds as proven: the helper asks 1Password for no version of its
// own, and says that its answer is no proof.
func TestAReadWithAProvenNumberAsksNoVersion(t *testing.T) {
	world := newWorld()
	s := begin(t, world, nil)
	for _, request := range []string{
		`{"op":"open","token":"` + goodToken + `"}`,
		`{"op":"version"}`,
		`{"op":"list","vault":"` + vaultA + `"}`,
		`{"op":"read","vault":"` + vaultA + `","item":"` + itemLogin + `","fields":["username"]}`,
	} {
		if answer := s.ask(request); answer["ok"] != true || answer["proof"] != true {
			t.Fatalf("a number the helper fetched itself is a proof: %v", answer)
		}
	}
	world.mutex.Lock()
	world.calls = nil
	world.mutex.Unlock()
	for _, request := range []string{
		`{"op":"read","vault":"` + vaultA + `","item":"` + itemLogin + `","fields":["username"],"proven":14}`,
		`{"op":"item","vault":"` + vaultA + `","item":"` + itemLogin + `","proven":14}`,
	} {
		answer := s.ask(request)
		if answer["ok"] != true || answer["proof"] != false || answer["content_version"] != float64(14) || answer["requests"] != float64(1) {
			t.Fatalf("a handed number costs no version and is no proof: %v", answer)
		}
	}
	world.mutex.Lock()
	calls := strings.Join(world.calls, " ")
	world.mutex.Unlock()
	if calls != "item item" {
		t.Fatalf("calls: %q", calls)
	}
	s.to.Close()
	s.ended(exitEnded)
}

// A helper that has no list for the number handed over lists once, under that number.
func TestAProvenNumberWithoutAListListsOnce(t *testing.T) {
	world := newWorld()
	s := begin(t, world, nil)
	s.open()
	world.mutex.Lock()
	world.calls = nil
	world.mutex.Unlock()
	request := `{"op":"read","vault":"` + vaultA + `","item":"` + itemLogin + `","fields":["username"],"proven":14}`
	if answer := s.ask(request); answer["proof"] != false || answer["requests"] != float64(2) {
		t.Fatalf("first: %v", answer)
	}
	if answer := s.ask(request); answer["proof"] != false || answer["requests"] != float64(1) {
		t.Fatalf("second: %v", answer)
	}
	world.mutex.Lock()
	calls := strings.Join(world.calls, " ")
	world.mutex.Unlock()
	if calls != "entries item item" {
		t.Fatalf("calls: %q", calls)
	}
	// An entry that is not in the list of that number is not asked for.
	wantCode(t, s.ask(`{"op":"read","vault":"`+vaultA+`","item":"`+itemGone+`","fields":["username"],"proven":14}`), codeNotFound)
	s.to.Close()
	s.ended(exitEnded)
}

// A number only ever goes up: one below what the helper has seen is not taken, so that a list read
// under 15 is never filed again under 14.
func TestANumberBelowTheOneKnownIsNotTaken(t *testing.T) {
	world := newWorld()
	s := begin(t, world, nil)
	s.open()
	world.mutex.Lock()
	world.vaults[0].ContentVersion = 15
	world.mutex.Unlock()
	if s.ask(`{"op":"list","vault":"` + vaultA + `"}`)["content_version"] != float64(15) {
		t.Fatal("the list is read under 15")
	}
	world.mutex.Lock()
	world.calls = nil
	world.mutex.Unlock()
	answer := s.ask(`{"op":"read","vault":"` + vaultA + `","item":"` + itemLogin + `","fields":["username"],"proven":14}`)
	if answer["ok"] != true || answer["content_version"] != float64(15) || answer["proof"] != true || answer["requests"] != float64(2) {
		t.Fatalf("the helper reads the number itself and says the higher one: %v", answer)
	}
	world.mutex.Lock()
	calls := strings.Join(world.calls, " ")
	world.mutex.Unlock()
	if calls != "vaults item" {
		t.Fatalf("the list of 15 is kept and not read again: %q", calls)
	}
	s.to.Close()
	s.ended(exitEnded)
}

// A computer that slept through the helper's hour: nothing looked at the clock meanwhile, and the
// request that arrives first is not answered.
func TestARequestAfterTheHourIsNotAnswered(t *testing.T) {
	s := begin(t, newWorld(), func(srv *server) { srv.idleEnd, srv.lookEvery = 60*time.Millisecond, time.Hour })
	s.open()
	time.Sleep(150 * time.Millisecond)
	s.goesOn() // nothing has looked at the clock
	s.send(`{"id":9,"op":"version"}`)
	if frame, err := readFrame(s.from, maxAnswerBytes); err == nil {
		t.Fatalf("a request after the hour was answered: %s", frame)
	}
	s.ended(exitEnded)
}

// 12 hours after its start the helper takes no new request, also when it was never idle.
func TestItEndsAtItsLastHourThoughNeverIdle(t *testing.T) {
	s := begin(t, newWorld(), func(srv *server) { srv.ageEnd, srv.idleEnd = 200*time.Millisecond, time.Hour })
	s.open()
	started, answered := time.Now(), 0
	for time.Since(started) < 3*time.Second {
		s.next++
		s.send(fmt.Sprintf(`{"id":%d,"op":"version"}`, s.next))
		if _, err := readFrame(s.from, maxAnswerBytes); err != nil {
			break // it has ended
		}
		answered++
		time.Sleep(10 * time.Millisecond)
	}
	s.ended(exitEnded)
	if took := time.Since(started); answered < 3 || took < 150*time.Millisecond || took > 2*time.Second {
		t.Fatalf("answered %d requests and ended after %v", answered, took)
	}
}

func TestItemGoneIsNotFoundAndTheHelperGoesOn(t *testing.T) {
	s := begin(t, newWorld(), nil)
	s.open()
	answer := s.ask(`{"op":"read","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemGone + `","fields":["password"]}`)
	wantCode(t, answer, codeNotFound)
	if s.world.connects != 1 {
		t.Fatalf("an item that is gone needs no fresh client")
	}
	if s.ask(`{"op":"version"}`)["ok"] != true {
		t.Fatalf("the helper should go on")
	}
	s.to.Close()
	s.ended(exitEnded)
}

func TestUnknownFailureIsFailedAndNeverAGoodProof(t *testing.T) {
	world := newWorld()
	s := begin(t, world, nil)
	s.open()
	world.mutex.Lock()
	world.failing["item"] = errors.New(sdkText + " something new")
	world.mutex.Unlock()
	wantCode(t, s.ask(`{"op":"read","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"`+itemLogin+`","fields":["password"]}`), codeFailed)

	world.mutex.Lock()
	delete(world.failing, "item")
	world.failing["vaults"] = errors.New(sdkText + " something new")
	world.mutex.Unlock()
	answer := s.ask(`{"op":"version"}`)
	wantCode(t, answer, codeFailed)
	if _, has := answer["vaults"]; has {
		t.Fatalf("a failure carries no version: %v", answer)
	}
	s.goesOn()
	s.to.Close()
	s.ended(exitEnded)
}

func TestNothingButOnePasswordIsAsked(t *testing.T) {
	world := newWorld()
	s := begin(t, world, nil)
	s.open()
	world.mutex.Lock()
	world.net = "elsewhere"
	world.mutex.Unlock()
	answer := s.ask(`{"op":"version"}`)
	wantCode(t, answer, codeFailed)
	if answer["requests"] != float64(0) {
		t.Fatalf("a refused address is not a request: %v", answer)
	}
	s.to.Close()
	s.ended(exitEnded)
}

func TestBrokenRequestsEndTheHelper(t *testing.T) {
	cases := map[string]struct {
		opened bool
		body   string
	}{
		"before open":       {false, `{"id":1,"op":"version"}`},
		"unknown op":        {true, `{"id":2,"op":"resolve"}`},
		"unknown member":    {true, `{"id":2,"op":"version","path":"/etc"}`},
		"no id":             {true, `{"op":"version"}`},
		"not an object":     {true, `[1]`},
		"two objects":       {true, `{"id":2,"op":"version"}{"id":3,"op":"version"}`},
		"second open":       {true, `{"id":2,"op":"open","token":"` + goodToken + `"}`},
		"unbound vault":     {true, `{"id":2,"op":"list","vault":"` + vaultB + `"}`},
		"list, no vault":    {true, `{"id":2,"op":"list"}`},
		"version, a vault":  {true, `{"id":2,"op":"version","vault":"` + vaultA + `"}`},
		"vaults after open": {true, `{"id":2,"op":"version","vaults":["` + vaultA + `"]}`},
		"vaults unsorted":   {false, `{"id":1,"op":"open","token":"` + goodToken + `","vaults":["` + vaultB + `","` + vaultA + `"]}`},
		"vaults doubled":    {false, `{"id":1,"op":"open","token":"` + goodToken + `","vaults":["` + vaultA + `","` + vaultA + `"]}`},
		"vaults empty":      {false, `{"id":1,"op":"open","token":"` + goodToken + `","vaults":[]}`},
		"vaults, not ids":   {false, `{"id":1,"op":"open","token":"` + goodToken + `","vaults":["Avibe Test"]}`},
		"bad item id":       {true, `{"id":2,"op":"item","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"../../etc/passwd"}`},
		"no fields":         {true, `{"id":2,"op":"read","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `","fields":[]}`},
		"double field":      {true, `{"id":2,"op":"read","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `","fields":["a","a"]}`},
		"control in field":  {true, `{"id":2,"op":"read","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `","fields":["a\u0000"]}`},
		"proven on list":    {true, `{"id":2,"op":"list","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","proven":14}`},
		"proven on version": {true, `{"id":2,"op":"version","proven":14}`},
		"proven, no number": {true, `{"id":2,"op":"item","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `","proven":"14"}`},
		"proven, negative":  {true, `{"id":2,"op":"item","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa","item":"` + itemLogin + `","proven":-1}`},
		"bad vault form":    {false, `{"id":1,"op":"open","token":"` + goodToken + `","vault":"Avibe Test"}`},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			s := begin(t, newWorld(), nil)
			if test.opened {
				s.open()
			}
			s.send(test.body)
			answer := s.receive()
			wantCode(t, answer, codeFailed)
			if answer["requests"] != float64(0) {
				t.Fatalf("nothing is asked of 1Password for a request that is not one: %v", answer)
			}
			s.ended(exitBroken)
		})
	}
}

func TestBrokenFrames(t *testing.T) {
	for name, head := range map[string]uint32{"empty": 0, "too long": maxRequestBytes + 1} {
		t.Run(name, func(t *testing.T) {
			s := begin(t, newWorld(), nil)
			go func() {
				var length [4]byte
				binary.BigEndian.PutUint32(length[:], head)
				_, _ = s.to.Write(length[:])
			}()
			wantCode(t, s.receive(), codeFailed)
			s.ended(exitBroken)
		})
	}
}

func TestEndOfInputEndsAtOnceAlsoInTheMiddleOfARequest(t *testing.T) {
	world := newWorld()
	s := begin(t, world, nil)
	s.open()
	world.mutex.Lock()
	world.hang = make(chan struct{})
	world.mutex.Unlock()
	s.send(`{"id":9,"op":"version"}`)
	time.Sleep(30 * time.Millisecond)
	started := time.Now()
	s.to.Close()
	s.ended(exitEnded)
	if took := time.Since(started); took > time.Second {
		t.Fatalf("ending took %v", took)
	}
}

// avault ends the helper by closing its input. That must work also while an answer waits to be
// taken: here nobody reads the helper's output.
func TestEndOfInputEndsAlsoWhileAnAnswerIsNotTaken(t *testing.T) {
	s := begin(t, newWorld(), nil)
	s.send(`{"id":1,"op":"open","token":"` + goodToken + `"}`)
	time.Sleep(60 * time.Millisecond)
	started := time.Now()
	s.to.Close()
	s.ended(exitEnded)
	if took := time.Since(started); took > time.Second {
		t.Fatalf("ending took %v", took)
	}
}

func TestAnAnswerNobodyTakesEndsTheHelper(t *testing.T) {
	s := begin(t, newWorld(), func(srv *server) { srv.writeWithin = 80 * time.Millisecond })
	s.send(`{"id":1,"op":"open","token":"` + goodToken + `"}`)
	s.ended(exitBroken)
}

// The headers came and the connection broke while the body was read: no answer, not a refusal.
func TestABrokenBodyIsUnreachableNotARefusal(t *testing.T) {
	world := newWorld()
	world.net = "broken body"
	s := begin(t, world, nil)
	wantCode(t, s.ask(`{"op":"open","token":"`+goodToken+`"}`), codeUnreachable)
	s.goesOn()
	s.to.Close()
	s.ended(exitEnded)
}

func TestDeadlineAnswersUnreachableAndEnds(t *testing.T) {
	world := newWorld()
	s := begin(t, world, func(srv *server) { srv.otherWithin = 80 * time.Millisecond })
	s.open()
	world.mutex.Lock()
	world.hang = make(chan struct{})
	world.mutex.Unlock()
	wantCode(t, s.ask(`{"op":"version"}`), codeUnreachable)
	s.ended(exitEnded)
}

func TestSecondRequestBeforeTheAnswerEndsTheHelper(t *testing.T) {
	world := newWorld()
	s := begin(t, world, nil)
	s.open()
	world.mutex.Lock()
	world.hang = make(chan struct{})
	world.mutex.Unlock()
	go func() {
		_ = writeFrame(s.to, []byte(`{"id":7,"op":"version"}`))
		_ = writeFrame(s.to, []byte(`{"id":8,"op":"version"}`))
	}()
	wantCode(t, s.receive(), codeFailed)
	s.ended(exitBroken)
}

func TestIdleEnd(t *testing.T) {
	s := begin(t, newWorld(), func(srv *server) { srv.idleEnd = 60 * time.Millisecond })
	s.open()
	s.ended(exitEnded)
}

func TestTooLarge(t *testing.T) {
	world := newWorld()
	for index := 0; index < 1200; index++ {
		world.entries = append(world.entries, entryInfo{ID: fmt.Sprintf("e%025d", index), Title: strings.Repeat("t", 1024)})
	}
	s := begin(t, world, nil)
	s.open()
	answer := s.ask(`{"op":"list","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa"}`)
	wantCode(t, answer, codeTooLarge)
	if answer["requests"] != float64(2) {
		t.Fatalf("what was asked is counted also when the answer is too large: %v", answer)
	}

	world.mutex.Lock()
	world.entries = nil
	for index := 0; index <= maxEntries; index++ {
		world.entries = append(world.entries, entryInfo{ID: fmt.Sprintf("e%025d", index), Title: "t"})
	}
	world.mutex.Unlock()
	wantCode(t, s.ask(`{"op":"list","vault":"aaaaaaaaaaaaaaaaaaaaaaaaaa"}`), codeTooLarge)
	s.goesOn()
	s.to.Close()
	s.ended(exitEnded)
}

func TestStartTakesNoArguments(t *testing.T) {
	if status := start([]string{"avault-op", "--help"}); status != exitUnsafe {
		t.Fatalf("status %d", status)
	}
}

func TestOnlyProxyVariablesAreKept(t *testing.T) {
	saved := os.Environ()
	defer func() {
		os.Clearenv()
		for _, pair := range saved {
			name, value, _ := strings.Cut(pair, "=")
			os.Setenv(name, value)
		}
	}()
	// Whatever proxy this machine itself is behind must not decide the test.
	os.Clearenv()
	os.Setenv("HTTPS_PROXY", "http://proxy.example:8080")
	os.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "must-go")
	os.Setenv("HOME", "/somewhere")
	keepOnlyProxyVariables()
	if environment := os.Environ(); len(environment) != 1 || environment[0] != "HTTPS_PROXY=http://proxy.example:8080" {
		t.Fatalf("environment: %v", environment)
	}
}

func TestGateLetsOnlyOnePasswordThrough(t *testing.T) {
	for host, want := range map[string]bool{
		"my.1password.com": true, "1password.eu": true, "a.b.1password.ca": true, "MY.1PASSWORD.COM.": true,
		"1password.com.evil.example": false, "evil1password.com": false, "example.com": false, "": false,
		"my.b5test.com": false, "1password.dev": false,
	} {
		if got := onePasswordHost(host); got != want {
			t.Errorf("onePasswordHost(%q) = %v", host, got)
		}
	}
	way := newGate(fakeNetwork{newWorld()})
	for _, address := range []string{"http://my.1password.com/", "https://example.com/", "https://my.1password.com.evil.example/"} {
		request, _ := http.NewRequest(http.MethodGet, address, nil)
		if _, err := way.RoundTrip(request); !errors.Is(err, errNotOnePassword) {
			t.Errorf("%s went through", address)
		}
	}
	if notes := way.read(); notes.requests != 0 || !notes.blocked {
		t.Fatalf("notes: %+v", notes)
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2027, 1, 2, 5, 0, 0, 0, time.UTC)
	for header, want := range map[string]int{"120": 120, " 0 ": 0, "Sat, 02 Jan 2027 05:01:00 GMT": 60, "Sat, 02 Jan 2027 04:00:00 GMT": 0} {
		if got, ok := retryAfterSeconds(header, now); !ok || got != want {
			t.Errorf("retryAfterSeconds(%q) = %d, %v", header, got, ok)
		}
	}
	for _, header := range []string{"", "soon", "-5", "99999999"} {
		if _, ok := retryAfterSeconds(header, now); ok {
			t.Errorf("retryAfterSeconds(%q) was taken", header)
		}
	}
}

func TestHosts(t *testing.T) {
	for website, want := range map[string]string{
		"https://GitHub.com/login?x=1": "github.com", "github.com": "github.com", "http://localhost:3000/": "localhost",
		"https://api.example.co.uk.": "api.example.co.uk", "https://10.0.0.5:8443/x": "10.0.0.5", "https://[::1]:8443/": "::1",
		"example.com:8443/path": "example.com",
	} {
		if got, ok := hostOf(website); !ok || got != want {
			t.Errorf("hostOf(%q) = %q, %v", website, got, ok)
		}
	}
	for _, website := range []string{"", "not a host", "ftp://example.com", "android-app://com.example", "https://", "https://exa_mple.com", "https://例え.jp", "https://-a.example"} {
		if got, ok := hostOf(website); ok {
			t.Errorf("hostOf(%q) = %q, should be left out", website, got)
		}
	}
	many := make([]string, 40)
	for index := range many {
		many[index] = fmt.Sprintf("h%d.example.com", index%20)
	}
	if hosts := hostsOf(many); len(hosts) != maxHosts {
		t.Fatalf("%d hosts", len(hosts))
	}
}

func TestTotpPeriodAndForms(t *testing.T) {
	for setup, want := range map[string]int{
		"otpauth://totp/x?secret=ABC&period=60": 60, "otpauth://totp/x?secret=ABC": 30, "ABCDEFGH": 30,
		"otpauth://totp/x?secret=ABC&period=0": 30, "https://x/?period=60": 30,
	} {
		if got := totpPeriod(setup); got != want {
			t.Errorf("totpPeriod(%q) = %d", setup, got)
		}
	}
	if !isID(vaultA) || isID("short") || isID(strings.Repeat("A", 26)) || isID(strings.Repeat("a", 25)+"/") {
		t.Fatal("isID")
	}
	if !isFieldID("TOTP_x") || !isFieldID("名字") || isFieldID("") || isFieldID("a\nb") || isFieldID(strings.Repeat("a", 129)) {
		t.Fatal("isFieldID")
	}
	if tokenForm("ops_short") || tokenForm("xps_"+strings.Repeat("a", 200)) || tokenForm("ops_"+strings.Repeat("a", 200)+" x") || !tokenForm(goodToken) {
		t.Fatal("tokenForm")
	}
}

func TestFrames(t *testing.T) {
	var pipe bytes.Buffer
	if err := writeFrame(&pipe, []byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	frame, err := readFrame(&pipe, 16)
	if err != nil || string(frame) != `{"a":1}` {
		t.Fatalf("%q %v", frame, err)
	}
	if _, err := readFrame(&pipe, 16); !errors.Is(err, io.EOF) {
		t.Fatalf("clean end: %v", err)
	}
	if _, err := readFrame(bytes.NewReader([]byte{0, 0}), 16); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("half a length: %v", err)
	}
	if _, err := readFrame(bytes.NewReader([]byte{0, 0, 0, 5, 'a'}), 16); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("half a body: %v", err)
	}
	if _, err := readFrame(bytes.NewReader([]byte{0, 0, 0, 17}), 16); !errors.Is(err, errFrameSize) {
		t.Fatalf("over the limit: %v", err)
	}
}
