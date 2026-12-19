package qremote

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unicode"
)

// What travels, in the clear and sealed. Everything starts with the same
// four bytes and one more that says what it is.
//
// A call, the body of a POST:
//
//	"QVR1" 'C' | key number, 4 bytes | salt, 32 bytes | sealed
//
// sealed with a key made for this call alone, HKDF-SHA256 of the shared
// key with that salt and the words "quevu-remote call", and a nonce of
// zeros; what is in the clear is authenticated with it. Inside:
//
//	the moment, 8 bytes, milliseconds since 1970 | length of the token,
//	2 bytes | the token | the HTTP request, as it is written on a wire
//
// Its answer:
//
//	"QVR1" 'A' or 'R' | nonce, 12 bytes | sealed
//
// sealed with another key of this call alone, the same HKDF with the
// words "quevu-remote answer", so that an answer is of its call and of no
// other. Inside an 'A' is the HTTP response, as it is written on a wire;
// inside an 'R', the reason the call was refused, in words.
//
// A stream, in messages of a WebSocket:
//
//	caller:    "QVR1" 'H' | key number, 4 bytes | 32 bytes at random
//	acceptor:  "QVR1" 'S' | 32 bytes at random
//	           or "QVR1" 'N' | the reason, in words, and that is all
//
// and from then on every message is sealed, each way with its own key:
// HKDF-SHA256 of the shared key, with the two random parts one after the
// other as the salt and the words "quevu-remote stream up" for what the
// caller sends and "quevu-remote stream down" for what it receives. The
// nonce is the number of the message, from zero, in the last 8 of its 12
// bytes. Inside, the first byte says what it is:
//
//	'T' | length of the path, 2 bytes | the path | the token   (the caller, first)
//	'K'                    accepted                           (the acceptor, first)
//	'N' | the reason       refused, and that is all
//	'D' | bytes            a piece of the stream
//	'E'                    the end: what is cut without it was cut by somebody
//
// Numbers are big-endian. The cipher is AES-256-GCM everywhere.
const (
	magic = "QVR1"

	kindCall   = 'C'
	kindAnswer = 'A'
	kindRefuse = 'R'
	kindHello  = 'H'
	kindServer = 'S'
	kindNo     = 'N'

	frameToken = 'T'
	frameOK    = 'K'
	frameNo    = 'N'
	frameData  = 'D'
	frameEnd   = 'E'

	infoCall   = "quevu-remote call"
	infoAnswer = "quevu-remote answer"
	infoUp     = "quevu-remote stream up"
	infoDown   = "quevu-remote stream down"

	saltSize  = 32
	nonceSize = 12
	tagSize   = 16

	callHead   = len(magic) + 1 + 4 + saltSize
	answerHead = len(magic) + 1 + nonceSize

	// contentType marks the body of a call and of its answer.
	contentType = "application/x-quevu-remote"
)

// zeroNonce seals what has a key of its own, used once.
var zeroNonce [nonceSize]byte

// derive makes the cipher of one use from the shared key.
func derive(secret, salt []byte, info string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret, salt, info, KeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// streamNonce is the nonce of the message with a number.
func streamNonce(seq uint64) []byte {
	var n [nonceSize]byte
	binary.BigEndian.PutUint64(n[4:], seq)
	return n[:]
}

// random fills a new slice with bytes nobody can guess.
func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("qremote: the system gives no random bytes: " + err.Error())
	}
	return b
}

// sealAnswer seals what answers a call: an HTTP response, or the reason
// of a refusal.
func sealAnswer(aead cipher.AEAD, kind byte, plain []byte) []byte {
	out := make([]byte, 0, answerHead+len(plain)+tagSize)
	out = append(out, magic...)
	out = append(out, kind)
	out = append(out, random(nonceSize)...)
	return aead.Seal(out, out[len(magic)+1:answerHead], plain, out[:answerHead:answerHead])
}

// openAnswer opens what sealAnswer sealed.
func openAnswer(aead cipher.AEAD, raw []byte) (kind byte, plain []byte, err error) {
	if len(raw) < answerHead+tagSize || string(raw[:len(magic)]) != magic {
		return 0, nil, fmt.Errorf("qremote: what came back is not an answer of quevu-remote")
	}
	kind = raw[len(magic)]
	if kind != kindAnswer && kind != kindRefuse {
		return 0, nil, fmt.Errorf("qremote: what came back is not an answer of quevu-remote")
	}
	plain, err = aead.Open(nil, raw[len(magic)+1:answerHead], raw[answerHead:], raw[:answerHead])
	if err != nil {
		return 0, nil, fmt.Errorf("qremote: the answer was not sealed by the other end")
	}
	return kind, plain, nil
}

// Refused is the error of a call or of a stream that the other end did
// not accept.
type Refused struct {
	// Reason is what the other end said, in words.
	Reason string
	// Proven says the refusal came sealed, so it is of whoever has the
	// key. One that is not could be of anybody on the way.
	Proven bool
}

func (e *Refused) Error() string { return "qremote: refused: " + e.Reason }

// words makes a text that came from outside fit to be shown: one line,
// not long, with nothing that is not a letter of some kind.
func words(b []byte) string {
	s := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, string(b[:min(len(b), 300)]))
	return strings.TrimSpace(s)
}

// Refusal is what the side that accepts is told of something it did not
// accept.
type Refusal struct {
	Addr   string // where it came from, as the web server saw it
	Path   string // the address it arrived at
	Name   string // of the token, if it got that far
	Reason string
}

// clock is the time of a Caller or of an Acceptor: the one of the
// machine, unless a test says otherwise.
type clock func() time.Time

func (c clock) now() time.Time {
	if c != nil {
		return c()
	}
	return time.Now()
}
