package qremote

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// KeySize is the length of the secret of a key, in bytes.
const KeySize = 32

// sendMargin is how long before its end a key stops being chosen to send
// with, when there is another: the clocks of two machines never agree to
// the second, and the one that accepts does not take a key that for it
// has already expired.
const sendMargin = time.Minute

// Key is a shared key. The two machines have the same one, and it gets
// from one to the other by hand, never through the channel it protects.
//
// A key has a number, which travels in the clear and says which key
// something was sealed with, and a moment from which it is no longer
// good. Several can be in force at once: the next one is handed out
// while the one before is still in use.
type Key struct {
	ID      uint32
	Secret  []byte // KeySize bytes
	Expires time.Time
}

// NewKey makes a key with a secret nobody can guess.
func NewKey(id uint32, expires time.Time) (Key, error) {
	k := Key{ID: id, Secret: make([]byte, KeySize), Expires: expires}
	if _, err := rand.Read(k.Secret); err != nil {
		return Key{}, err
	}
	return k, k.check()
}

func (k Key) check() error {
	if len(k.Secret) != KeySize {
		return fmt.Errorf("qremote: the secret of key %d has %d bytes, not %d", k.ID, len(k.Secret), KeySize)
	}
	if k.Expires.IsZero() {
		return fmt.Errorf("qremote: key %d has no end", k.ID)
	}
	return nil
}

// String writes the key in one line, as ParseKey reads it: its number,
// its end and its secret. Whoever reads the line has the key.
func (k Key) String() string {
	return fmt.Sprintf("%d %s %s", k.ID, k.Expires.UTC().Format(time.RFC3339), base64.StdEncoding.EncodeToString(k.Secret))
}

// ParseKey reads a key from a line: its number, its end and its secret in
// base64, with spaces between them. The end is a moment, as
// 2027-03-01T00:00:00Z, or a day, as 2027-03-01, which is the first moment
// of that day in UTC: the key is not good on that day.
func ParseKey(line string) (Key, error) {
	f := strings.Fields(line)
	if len(f) != 3 {
		return Key{}, errors.New("qremote: a key is a number, an end and a secret")
	}
	id, err := strconv.ParseUint(f[0], 10, 32)
	if err != nil {
		return Key{}, fmt.Errorf("qremote: %q is not the number of a key", f[0])
	}
	end, err := parseEnd(f[1])
	if err != nil {
		return Key{}, fmt.Errorf("qremote: key %d: %w", id, err)
	}
	secret, err := base64.StdEncoding.DecodeString(f[2])
	if err != nil {
		return Key{}, fmt.Errorf("qremote: the secret of key %d is not base64", id)
	}
	k := Key{ID: uint32(id), Secret: secret, Expires: end}
	return k, k.check()
}

// ParseEnd reads the end of a key or of a grant: a moment, as
// 2027-03-01T00:00:00Z, or a day, as 2027-03-01, which is its first moment
// in UTC.
func ParseEnd(s string) (time.Time, error) {
	t, err := parseEnd(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("qremote: %w", err)
	}
	return t, nil
}

func parseEnd(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("%q is not a moment like 2027-03-01T00:00:00Z nor a day like 2027-03-01", s)
}

// ErrNoKey says there is no key to send with: there are none, or all of
// them have expired.
var ErrNoKey = errors.New("qremote: no key in force")

// Keyring holds the keys of a machine. It can be changed while it is in
// use, which is how a new key comes in without stopping anything.
type Keyring struct {
	mu   sync.RWMutex
	keys []Key
}

// NewKeyring makes a keyring with these keys.
func NewKeyring(keys ...Key) (*Keyring, error) {
	r := &Keyring{}
	return r, r.Set(keys...)
}

// Set changes all the keys for these. No two may have the same number.
// What is already open goes on with the key it started with.
func (r *Keyring) Set(keys ...Key) error {
	own := make([]Key, len(keys))
	ids := make(map[uint32]bool, len(keys))
	for i, k := range keys {
		if err := k.check(); err != nil {
			return err
		}
		if ids[k.ID] {
			return fmt.Errorf("qremote: two keys have the number %d", k.ID)
		}
		ids[k.ID] = true
		own[i] = Key{ID: k.ID, Secret: append([]byte(nil), k.Secret...), Expires: k.Expires}
	}
	r.mu.Lock()
	r.keys = own
	r.mu.Unlock()
	return nil
}

// IDs lists the numbers of the keys that are in force at a moment, in no
// order.
func (r *Keyring) IDs(at time.Time) []uint32 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var ids []uint32
	for _, k := range r.keys {
		if at.Before(k.Expires) {
			ids = append(ids, k.ID)
		}
	}
	return ids
}

// find is the key with a number, for what arrives sealed with it.
func (r *Keyring) find(id uint32, now time.Time) (Key, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, k := range r.keys {
		if k.ID != id {
			continue
		}
		if !now.Before(k.Expires) {
			return Key{}, fmt.Errorf("key %d has expired", id)
		}
		return k, nil
	}
	return Key{}, fmt.Errorf("no key %d", id)
}

// current is the key to send with: of those in force, the one that ends
// first, so that an old key is used up before the next one begins. One
// about to end is left aside if there is another.
func (r *Keyring) current(now time.Time) (Key, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var best, last *Key
	for i := range r.keys {
		k := &r.keys[i]
		if !now.Before(k.Expires) {
			continue
		}
		if last == nil || k.Expires.Before(last.Expires) {
			last = k
		}
		if now.Add(sendMargin).Before(k.Expires) && (best == nil || k.Expires.Before(best.Expires)) {
			best = k
		}
	}
	if best == nil {
		best = last
	}
	if best == nil {
		return Key{}, ErrNoKey
	}
	return *best, nil
}
