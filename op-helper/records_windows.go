package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
)

// The bootstrap and each named client have independent hellos, keys and counters.
// The binding is fixed locally, never negotiated on the named pipe.
type binding struct {
	Source string   `json:"source"`
	Token  string   `json:"token"`
	Pin    string   `json:"pin"`
	Vaults []string `json:"vaults,omitempty"`
	Once   string   `json:"once,omitempty"`
}

var errRecord = errors.New("invalid pipe record")

func (b *binding) key(salt []byte) ([]byte, error) {
	token := []byte(b.Token)
	defer wipe(token)
	return hkdf.Key(sha256.New, token, salt, "avault:op:windows-pipe:v1:"+b.Source, 32)
}

type records struct {
	cipher.AEAD
	aad            []byte
	received, sent uint64
}

func (b *binding) records(salt []byte) (*records, error) {
	pin, err := hex.DecodeString(b.Pin)
	if err != nil || len(pin) != sha256.Size || len(salt) != 64 {
		return nil, errRecord
	}
	key, err := b.key(salt)
	if err != nil {
		return nil, errRecord
	}
	defer wipe(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errRecord
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errRecord
	}
	aad := append(make([]byte, 4), pin...)
	for _, id := range b.Vaults {
		aad = append(aad, id...)
	}
	return &records{AEAD: gcm, aad: aad}, nil
}

func nonce(direction string, n uint64) []byte {
	var buf [12]byte
	copy(buf[:4], direction)
	binary.BigEndian.PutUint64(buf[4:], n)
	return buf[:]
}

// A stream has a single owner. Any error is terminal for it: no retries or
// attempts to resynchronize with a different key, counter or length.
func (r *records) receive(in io.Reader, minSize, maxSize int) ([]byte, error) {
	if r.received == math.MaxUint64 {
		return nil, errRecord
	}
	if _, err := io.ReadFull(in, r.aad[:4]); err != nil {
		return nil, errRecord
	}
	size := binary.BigEndian.Uint32(r.aad)
	if size < uint32(minSize+r.Overhead()) || size > uint32(maxSize+r.Overhead()) {
		return nil, errRecord
	}
	frame := make([]byte, size)
	if _, err := io.ReadFull(in, frame); err != nil {
		return nil, errRecord
	}
	body, err := r.Open(frame[:0], nonce("C2H1", r.received), frame, r.aad)
	if err != nil {
		wipe(frame)
		return nil, errRecord
	}
	r.received++
	return body, nil
}

func (r *records) expect(in io.Reader, text string) bool {
	body, err := r.receive(in, len(text), len(text))
	defer wipe(body)
	return err == nil && bytes.Equal(body, []byte(text))
}

func (r *records) send(out io.Writer, body []byte) error {
	if len(body) == 0 || len(body) > maxAnswerBytes || r.sent == math.MaxUint64 {
		return errRecord
	}
	binary.BigEndian.PutUint32(r.aad, uint32(len(body)+r.Overhead()))
	frame := make([]byte, 4, 4+len(body)+r.Overhead())
	copy(frame, r.aad[:4])
	frame = r.Seal(frame, nonce("H2C1", r.sent), body, r.aad)
	r.sent++
	n, err := out.Write(frame)
	if err != nil || n != len(frame) {
		return errRecord
	}
	return nil
}

// Only a fresh named connection recognizes END1. The initial token-bearing
// bootstrap input is not part of this stream and has no equivalent on the pipe.
func (b *binding) handshake(in io.Reader, out io.Writer, named bool) (channel *records, end bool) {
	var prefix [4]byte
	if _, err := io.ReadFull(in, prefix[:]); err != nil {
		return nil, false
	}
	if string(prefix[:]) != "OPW1" {
		return nil, named && string(prefix[:]) == "END1"
	}
	var salt [64]byte
	if _, err := io.ReadFull(in, salt[:32]); err != nil {
		return nil, false
	}
	rand.Read(salt[32:])
	if n, err := out.Write(salt[32:]); err != nil || n != 32 {
		return nil, false
	}
	r, err := b.records(salt[:])
	if err != nil || !r.expect(in, "client") || r.send(out, []byte("helper")) != nil {
		return nil, false
	}
	return r, false
}
