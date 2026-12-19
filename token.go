package qremote

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// What a token may do, as quevu uses the words. They are only words: a
// program may give its tokens others of its own, and ask for them.
const (
	View     = "view"    // see the units and read the logs
	Operate  = "operate" // start and stop
	SendLogs = "logs"    // send logs to be kept
)

var (
	nameRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	wordRE = regexp.MustCompile(`^[a-z0-9._-]{1,32}$`)
)

// Grant is what the side that accepts keeps of a token: who it is, what
// it may do, and the hash of the token, not the token. Whoever reads the
// list of grants cannot call with any of them.
type Grant struct {
	Name    string    // who calls with it: letters, digits, dot, dash, underscore and @
	Can     []string  // what it may do
	Hash    [32]byte  // SHA-256 of the token
	Expires time.Time // zero: it has no end
}

// NewToken makes a token nobody can guess, for name, and the grant to
// keep where it will be accepted. The token is for whoever calls, and
// this is the only moment it can be read.
func NewToken(name string, can ...string) (token string, g Grant, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", Grant{}, err
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	g = Grant{Name: name, Can: slices.Clone(can), Hash: HashToken(token)}
	return token, g, g.check()
}

// HashToken is the hash a grant keeps of a token.
func HashToken(token string) [32]byte { return sha256.Sum256([]byte(token)) }

func (g Grant) check() error {
	if !nameRE.MatchString(g.Name) {
		return fmt.Errorf("qremote: %q is not a name for a token (letters, digits, dot, dash, underscore and @, up to 64)", g.Name)
	}
	for _, w := range g.Can {
		if !wordRE.MatchString(w) {
			return fmt.Errorf("qremote: %q is not a word for what a token may do (lower case letters, digits, dot, dash and underscore, up to 32)", w)
		}
	}
	return nil
}

// String writes the grant in one line, as ParseGrant reads it.
func (g Grant) String() string {
	can := "-"
	if len(g.Can) > 0 {
		can = strings.Join(g.Can, ",")
	}
	s := g.Name + " " + can + " " + hex.EncodeToString(g.Hash[:])
	if !g.Expires.IsZero() {
		s += " " + g.Expires.UTC().Format(time.RFC3339)
	}
	return s
}

// ParseGrant reads a grant from a line: the name, what it may do with
// commas between the words (or a dash, for nothing), the hash of the
// token in hexadecimal and, if it has one, its end, as ParseKey reads it.
func ParseGrant(line string) (Grant, error) {
	f := strings.Fields(line)
	if len(f) != 3 && len(f) != 4 {
		return Grant{}, errors.New("qremote: a grant is a name, what it may do, a hash and maybe an end")
	}
	g := Grant{Name: f[0]}
	if f[1] != "-" {
		g.Can = strings.Split(f[1], ",")
	}
	hash, err := hex.DecodeString(f[2])
	if err != nil || len(hash) != len(g.Hash) {
		return Grant{}, fmt.Errorf("qremote: the hash of %s is not 64 hexadecimal digits", g.Name)
	}
	copy(g.Hash[:], hash)
	if len(f) == 4 {
		if g.Expires, err = parseMoment(f[3]); err != nil {
			return Grant{}, fmt.Errorf("qremote: %s: %w", g.Name, err)
		}
	}
	return g, g.check()
}

// Grants holds the grants of the side that accepts. It can be changed
// while it is in use.
type Grants struct {
	mu     sync.RWMutex
	byHash map[[32]byte]Grant
}

// NewGrants makes the list of who is accepted.
func NewGrants(grants ...Grant) (*Grants, error) {
	s := &Grants{}
	return s, s.Set(grants...)
}

// Set changes all the grants for these. No two may be of the same token.
// A stream that is already open goes on as it was accepted.
func (s *Grants) Set(grants ...Grant) error {
	m := make(map[[32]byte]Grant, len(grants))
	for _, g := range grants {
		if err := g.check(); err != nil {
			return err
		}
		if _, dup := m[g.Hash]; dup {
			return fmt.Errorf("qremote: two grants are of the same token (%s)", g.Name)
		}
		g.Can = slices.Clone(g.Can)
		m[g.Hash] = g
	}
	s.mu.Lock()
	s.byHash = m
	s.mu.Unlock()
	return nil
}

// admit says who a token is, if it is accepted and may do what is needed.
// need may be empty: then any token that is accepted will do.
func (s *Grants) admit(token []byte, need string, now time.Time) (Peer, error) {
	s.mu.RLock()
	g, ok := s.byHash[sha256.Sum256(token)]
	s.mu.RUnlock()
	if !ok {
		return Peer{}, errors.New("the token is not accepted")
	}
	p := Peer{Name: g.Name, Can: g.Can}
	if !g.Expires.IsZero() && !now.Before(g.Expires) {
		return p, errors.New("the token has expired")
	}
	if need != "" && !p.May(need) {
		return p, fmt.Errorf("the token may not %s", need)
	}
	return p, nil
}

// Peer is who is at the other end of a call or of a stream that was
// accepted: the name of its token and what it may do.
type Peer struct {
	Name string
	Can  []string
	Addr string // where it calls from, as the web server saw it
}

// May says whether the token may do something.
func (p Peer) May(word string) bool { return slices.Contains(p.Can, word) }
