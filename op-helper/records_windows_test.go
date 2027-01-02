package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

type transcript struct {
	Vaults  []string
	Client  string `json:"client_hello_hex"`
	Helper  string `json:"helper_hello_hex"`
	Key     string `json:"key_hex"`
	Suffix  string `json:"aad_suffix_hex"`
	Records []struct {
		Direction string
		Counter   uint64
		Nonce     string `json:"nonce_hex"`
		Body      string `json:"plaintext_utf8"`
		Wire      string `json:"wire_hex"`
	}
}

func fromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) == 0 {
		t.Fatal("bad vector hex")
	}
	return b
}

func TestWindowsPipeVectors(t *testing.T) {
	var v struct {
		Source           string
		IKM              string `json:"ikm_hex"`
		Pin              string `json:"pin_hex"`
		End              string `json:"end_hex"`
		Discovery, Reuse transcript
		Reject           []struct {
			Reason string
			Wire   string `json:"wire_hex"`
		} `json:"reject_reuse_request"`
	}
	data, err := os.ReadFile("../tests/vectors/windows_source_pipe.json")
	if err != nil || json.Unmarshal(data, &v) != nil || len(v.Reject) != 7 {
		t.Fatal("missing shared vectors")
	}
	b := binding{Source: v.Source, Pin: v.Pin, Token: string(fromHex(t, v.IKM))}
	for _, trace := range []transcript{v.Discovery, v.Reuse} {
		b.Vaults = trace.Vaults
		c, h := fromHex(t, trace.Client), fromHex(t, trace.Helper)
		if len(c) != 36 || string(c[:4]) != "OPW1" || len(h) != 32 || len(trace.Records) != 6 {
			t.Fatal("incomplete transcript")
		}
		salt := append(c[4:], h...)
		key, err := b.key(salt)
		if err != nil || !bytes.Equal(key, fromHex(t, trace.Key)) {
			t.Fatal("wrong key")
		}
		r, err := b.records(salt)
		if err != nil || !bytes.Equal(r.aad[4:], fromHex(t, trace.Suffix)) {
			t.Fatal("wrong binding")
		}
		for i, frame := range trace.Records {
			if frame.Counter != uint64(i/2) || !bytes.Equal(nonce(frame.Direction, frame.Counter), fromHex(t, frame.Nonce)) {
				t.Fatalf("nonce %d", i)
			}
			wire := fromHex(t, frame.Wire)
			if i%2 == 0 {
				if !r.expect(bytes.NewReader(wire), frame.Body) {
					t.Fatalf("client frame %d", i)
				}
			} else {
				var out bytes.Buffer
				if r.send(&out, []byte(frame.Body)) != nil || !bytes.Equal(out.Bytes(), wire) {
					t.Fatalf("helper frame %d", i)
				}
			}
		}
	}
	if _, end := b.handshake(bytes.NewReader(fromHex(t, v.End)), &bytes.Buffer{}, true); !end {
		t.Fatal("end refused")
	}
	salt := append(fromHex(t, v.Reuse.Client)[4:], fromHex(t, v.Reuse.Helper)...)
	proof := fromHex(t, v.Reuse.Records[0].Wire)
	for _, bad := range v.Reject {
		r, err := b.records(salt)
		if err != nil || !r.expect(bytes.NewReader(proof), "client") {
			t.Fatal("no proof")
		}
		if _, err := r.receive(bytes.NewReader(fromHex(t, bad.Wire)), 1, maxRequestBytes); err == nil {
			t.Error(bad.Reason)
		}
	}
	for i := 0; i < 6; i++ {
		other := b
		s := bytes.Clone(salt)
		switch i {
		case 0:
			other.Token += "!"
		case 1:
			other.Source = strings.Repeat("0", 32)
		case 2:
			other.Pin = strings.Repeat("0", 64)
		case 3:
			other.Vaults = b.Vaults[:1]
		case 4:
			s[0] ^= 1
		case 5:
			s[32] ^= 1
		}
		r, err := other.records(s)
		if err != nil || r.expect(bytes.NewReader(proof), "client") {
			t.Fatalf("changed input %d", i)
		}
	}
	r, err := b.records(salt)
	if err != nil {
		t.Fatal(err)
	}
	r.received, r.sent = math.MaxUint64, math.MaxUint64
	if r.expect(bytes.NewReader(proof), "client") || r.send(&bytes.Buffer{}, []byte("helper")) == nil {
		t.Fatal("counter wrapped")
	}
}
