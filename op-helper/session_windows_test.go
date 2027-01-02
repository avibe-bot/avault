package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Exercise the actual bootstrap, gate, ACLs, pipe and exit paths in a child.
// Only the test executable has this entry point; it never opens a real account.
func TestWindowsChild(t *testing.T) {
	if os.Getenv("AVAULT_OP_TEST_CHILD") != "yes" {
		return
	}
	world := newWorld()
	world.way = newGate(fakeNetwork{world})
	world.onCall = func(name string) {
		if name == "item" {
			world.mutex.Lock()
			defer world.mutex.Unlock()
			world.items[itemLogin].Fields[1].Value += "+"
		}
	}
	trace := os.Getenv("AVAULT_TEST_TRACE")
	if trace != "" {
		// A reply larger than the pipe buffer lets the parent disconnect
		// after the length word, while the write is still in progress.
		world.items[itemLogin].Fields[1].Value = strings.Repeat("x", 200000)
	}
	status := runWindows(world.connect, world.way)
	if trace != "" {
		world.mutex.Lock()
		if strings.Join(world.calls, ",") != trace {
			status = 9
		}
		world.mutex.Unlock()
	}
	os.Exit(status)
}

type child struct {
	cmd      *exec.Cmd
	lifetime *os.File
	in       io.WriteCloser
	out      io.ReadCloser
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func launchTest(t *testing.T, b binding) *child {
	t.Helper()
	return launchWithTrace(t, b, "")
}

func launchWithTrace(t *testing.T, b binding, trace string) *child {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWindowsChild$")
	read, keep, err := os.Pipe()
	check(t, err)
	defer read.Close()
	t.Cleanup(func() { keep.Close() })
	check(t, windows.SetHandleInformation(windows.Handle(read.Fd()), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT))
	cmd.SysProcAttr = &syscall.SysProcAttr{AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(read.Fd())}}
	cmd.Env = []string{"AVAULT_OP_TEST_CHILD=yes", "AVAULT_OP_LIFETIME=" + strconv.FormatUint(uint64(read.Fd()), 10)}
	if trace != "" {
		cmd.Env = append(cmd.Env, "AVAULT_TEST_TRACE="+trace)
	}
	in, err := cmd.StdinPipe()
	check(t, err)
	out, err := cmd.StdoutPipe()
	check(t, err)
	check(t, cmd.Start())
	t.Cleanup(func() {
		keep.Close()
		in.Close()
		out.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Wait()
		}
	})
	body, err := json.Marshal(b)
	check(t, err)
	check(t, writeFrame(in, body))
	wipe(body)
	return &child{cmd, keep, in, out}
}

func (c *child) ended(t *testing.T, status int) {
	t.Helper()
	_ = c.cmd.Wait()
	if c.cmd.ProcessState.ExitCode() != status {
		t.Fatalf("unexpected helper exit %d", c.cmd.ProcessState.ExitCode())
	}
}

func testBinding() binding {
	var id [16]byte
	rand.Read(id[:])
	return binding{Source: hex.EncodeToString(id[:]), Pin: strings.Repeat("a", 64), Token: goodToken}
}

type peer struct {
	r   *records
	in  io.Reader
	out io.Writer
}

func hello(t *testing.T, b binding, in io.Reader, out io.Writer) peer {
	t.Helper()
	var salt [64]byte
	rand.Read(salt[:32])
	_, err := out.Write(append([]byte("OPW1"), salt[:32]...))
	check(t, err)
	_, err = io.ReadFull(in, salt[32:])
	check(t, err)
	r, err := b.records(salt[:])
	check(t, err)
	p := peer{r, in, out}
	p.send(t, "client")
	return p
}

func (p peer) send(t *testing.T, plain string) {
	t.Helper()
	binary.BigEndian.PutUint32(p.r.aad, uint32(len(plain)+16))
	body := p.r.Seal(nil, nonce("C2H1", p.r.sent), []byte(plain), p.r.aad)
	p.r.sent++
	check(t, writeFrame(p.out, body))
}

func (p peer) take(t *testing.T) []byte {
	t.Helper()
	body, err := readFrame(p.in, maxAnswerBytes+16)
	check(t, err)
	binary.BigEndian.PutUint32(p.r.aad, uint32(len(body)))
	plain, err := p.r.Open(nil, nonce("H2C1", p.r.received), body, p.r.aad)
	check(t, err)
	p.r.received++
	return plain
}

func (c *child) open(t *testing.T, b *binding) {
	t.Helper()
	p := hello(t, *b, c.out, c.in)
	if string(p.take(t)) != "helper" {
		t.Fatal("missing proof")
	}
	p.send(t, `{"id":1,"op":"open"}`)
	var opened openAnswer
	check(t, json.Unmarshal(p.take(t), &opened))
	if !opened.OK || opened.Requests != 2 || len(opened.Vaults) != 1 || opened.Vaults[0].ID != vaultA {
		t.Fatal("unexpected open")
	}
	p.send(t, "commit")
	if string(p.take(t)) != "ready" {
		t.Fatal("not committed")
	}
	if b.Vaults == nil {
		b.Vaults = []string{vaultA}
	}
	// The bootstrap writer is closed even though the child is very much alive.
	var one [1]byte
	if n, err := c.out.Read(one[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("bootstrap still open")
	}
}

func checkOwner(t *testing.T, h windows.Handle, kind windows.SE_OBJECT_TYPE) {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	check(t, err)
	sd, err := windows.GetSecurityInfo(h, kind, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	check(t, err)
	owner, _, err := sd.Owner()
	check(t, err)
	acl, _, err := sd.DACL()
	check(t, err)
	if owner == nil || !owner.Equals(u.User.Sid) || acl == nil || acl.AceCount != 1 {
		t.Fatal("not owner only")
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	check(t, windows.GetAce(acl, 0, &ace))
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(u.User.Sid) {
		t.Fatal("unexpected ACE")
	}
}

func dial(t *testing.T, b binding) *os.File {
	t.Helper()
	sid, _, err := userSecurity()
	check(t, err)
	name, err := windows.UTF16PtrFromString(b.pipeName(sid))
	check(t, err)
	until := time.Now().Add(5 * time.Second)
	for {
		h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.FILE_WRITE_DATA, 0, nil, windows.OPEN_EXISTING, windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if errors.Is(err, windows.ERROR_PIPE_BUSY) && time.Now().Before(until) {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		check(t, err)
		f := os.NewFile(uintptr(h), "client")
		t.Cleanup(func() { f.Close() })
		checkOwner(t, h, windows.SE_FILE_OBJECT)
		return f
	}
}

func noReply(t *testing.T, f *os.File) {
	t.Helper()
	var one [1]byte
	if n, err := f.Read(one[:]); n != 0 || err == nil {
		t.Fatal("rejected request got data")
	}
	f.Close()
}

func TestWindowsPipeOwnerProofFreshReadsAndEnd(t *testing.T) {
	b := testBinding()
	c := launchTest(t, b)
	c.open(t, &b)
	h, err := windows.OpenProcess(windows.READ_CONTROL, false, uint32(c.cmd.Process.Pid))
	check(t, err)
	defer windows.CloseHandle(h)
	checkOwner(t, h, windows.SE_KERNEL_OBJECT)
	// A second launch cannot steal the name even under our own SID.
	launchTest(t, b).ended(t, exitClaim)
	f := dial(t, b)
	check(t, writeFrame(f, []byte(`{"op":"version","id":1}`)))
	noReply(t, f)
	wrong := b
	wrong.Token += "x"
	f = dial(t, b)
	hello(t, wrong, f, f)
	noReply(t, f)
	f = dial(t, b)
	p := hello(t, b, f, f)
	p.take(t)
	p.send(t, `{"id":1,"op":"item","vault":"`+vaultA+`","item":"`+itemLogin+`","proven":14}`)
	noReply(t, f)
	for i := 1; i <= 10; i++ {
		f = dial(t, b)
		p = hello(t, b, f, f)
		if string(p.take(t)) != "helper" {
			t.Fatal("missing helper proof")
		}
		p.send(t, `{"id":1,"op":"read","vault":"`+vaultA+`","item":"`+itemLogin+`","fields":["password"]}`)
		var reply readAnswer
		check(t, json.Unmarshal(p.take(t), &reply))
		cost := 2
		if i == 1 {
			cost++
		} // initial active list
		if !reply.OK || !reply.Proof || reply.Requests != cost || len(reply.Values) != 1 || reply.Values[0].Value != base64.StdEncoding.EncodeToString([]byte(secretText+strings.Repeat("+", i))) {
			t.Fatalf("read %d not fresh or miscounted", i)
		}
		f.Close()
	}
	f = dial(t, b)
	_, err = f.Write([]byte("END1"))
	check(t, err)
	c.ended(t, exitEnded)
}

func TestWindowsPrivateUseAndServiceLoss(t *testing.T) {
	b := testBinding()
	b.Once = strings.Repeat("1", 32)
	b.Vaults = []string{vaultA, vaultB}
	c := launchTest(t, b)
	c.open(t, &b)
	f := dial(t, b)
	p := hello(t, b, f, f)
	p.take(t)
	p.send(t, `{"id":1,"op":"version"}`)
	p.take(t)
	f.Close()
	c.ended(t, exitEnded)
	b = testBinding()
	c = launchTest(t, b)
	c.open(t, &b)
	f = dial(t, b)
	p = hello(t, b, f, f)
	p.take(t)
	check(t, c.lifetime.Close())
	c.ended(t, exitEnded)
}

func TestWindowsCancelledReplyKeepsSession(t *testing.T) {
	b := testBinding()
	c := launchWithTrace(t, b, "connect,vaults,vaults,entries,item,vaults")
	c.open(t, &b)
	f := dial(t, b)
	p := hello(t, b, f, f)
	p.take(t)
	p.send(t, `{"id":1,"op":"read","vault":"`+vaultA+`","item":"`+itemLogin+`","fields":["password"]}`)
	var header [4]byte
	_, err := io.ReadFull(f, header[:])
	check(t, err)
	if binary.BigEndian.Uint32(header[:]) <= 65536 {
		t.Fatal("short cancellation fixture")
	}
	check(t, f.Close())
	checkStillOpen(t, b, c)
}

func TestWindowsSilentClientKeepsSession(t *testing.T) {
	b := testBinding()
	c := launchWithTrace(t, b, "connect,vaults,vaults")
	c.open(t, &b)
	// Freeze in the middle of a hello, then after both proofs. Neither is a use.
	f := dial(t, b)
	_, err := f.Write([]byte("OPW1"))
	check(t, err)
	noReply(t, f)
	f = dial(t, b)
	p := hello(t, b, f, f)
	p.take(t)
	noReply(t, f)
	checkStillOpen(t, b, c)
}

// The same child must answer; at exit check the complete SDK trace, including
// that no retry or new open came between the disconnect and this version.
func checkStillOpen(t *testing.T, b binding, c *child) {
	t.Helper()
	f := dial(t, b)
	p := hello(t, b, f, f)
	p.take(t)
	p.send(t, `{"id":1,"op":"version"}`)
	var answer versionAnswer
	check(t, json.Unmarshal(p.take(t), &answer))
	if !answer.OK || !answer.Proof || answer.Requests != 1 {
		t.Fatal("session lost after disconnect")
	}
	f.Close()
	f = dial(t, b)
	_, err := f.Write([]byte("END1"))
	check(t, err)
	c.ended(t, exitEnded)
}

func TestWindowsSleepAndAgeLimits(t *testing.T) {
	var idle limits
	if !idle.phase(idleLimit-time.Second, proofLimit, false, false) || idle.phase(idleLimit, proofLimit, true, false) {
		t.Fatal("proof extended idle")
	}
	age := limits{last: ageLimit - time.Minute}
	if !age.phase(ageLimit-time.Second, proofLimit, true, false) || age.phase(ageLimit, proofLimit, false, true) {
		t.Fatal("age limit changed")
	}
}

func TestWindowsRejectInvalidBootstrap(t *testing.T) {
	for _, field := range []string{`"once":""`, `"once":"bad"`, `"token":"again"`, `"vaults":null`, `"Vaults":[]`, `"vaults":["` + vaultB + `","` + vaultA + `"]`} {
		b := testBinding()
		body, err := json.Marshal(b)
		check(t, err)
		var in bytes.Buffer
		check(t, writeFrame(&in, append(body[:len(body)-1], ","+field+"}"...)))
		var got binding
		if got.bootstrap(&in) {
			t.Fatal("invalid bootstrap admitted")
		}
	}
}
