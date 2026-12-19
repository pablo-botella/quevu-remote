package qremote

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAKeyIsWrittenAndReadInOneLine(t *testing.T) {
	end := time.Date(2027, 3, 1, 12, 30, 0, 0, time.UTC)
	k, err := NewKey(7, end)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseKey("  " + k.String() + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != 7 || !got.Expires.Equal(end) || !bytes.Equal(got.Secret, k.Secret) {
		t.Fatalf("read %v, want %v", got, k)
	}
	other, _ := NewKey(7, end)
	if bytes.Equal(other.Secret, k.Secret) {
		t.Fatal("two keys have the same secret")
	}

	// A day is its first moment, in UTC.
	day, err := ParseKey("3 2027-03-01 " + strings.Fields(k.String())[2])
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC); !day.Expires.Equal(want) {
		t.Fatalf("the day ends at %v, want %v", day.Expires, want)
	}

	for what, line := range map[string]string{
		"nothing":            "",
		"no secret":          "1 2027-03-01",
		"a number too large": "4294967296 2027-03-01 " + strings.Fields(k.String())[2],
		"a word for a day":   "1 tomorrow " + strings.Fields(k.String())[2],
		"a short secret":     "1 2027-03-01 c2hvcnQ=",
		"not base64":         "1 2027-03-01 ***",
		"one thing too many": k.String() + " more",
	} {
		if _, err := ParseKey(line); err == nil {
			t.Errorf("%s: read as a key", what)
		}
	}
	if _, err := NewKey(1, time.Time{}); err == nil {
		t.Error("a key with no end was made")
	}
}

func TestTheKeyToSendWithIsTheOneThatEndsFirst(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	first, _ := NewKey(1, now.Add(10*24*time.Hour))
	second, _ := NewKey(2, now.Add(60*24*time.Hour))
	r, err := NewKeyring(second, first)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what string
		at   time.Time
		want uint32
	}{
		{"both in force", now, 1},
		{"the first about to end", first.Expires.Add(-30 * time.Second), 2},
		{"the first over", first.Expires, 2},
		{"the last about to end, and no other", second.Expires.Add(-30 * time.Second), 2},
	} {
		k, err := r.current(c.at)
		if err != nil || k.ID != c.want {
			t.Errorf("%s: key %d, %v; want %d", c.what, k.ID, err, c.want)
		}
	}
	if _, err := r.current(second.Expires); !errors.Is(err, ErrNoKey) {
		t.Errorf("all over: %v, want ErrNoKey", err)
	}

	// What arrives is taken with any key in force, and with no other.
	if _, err := r.find(1, now); err != nil {
		t.Error(err)
	}
	if _, err := r.find(1, first.Expires); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("a key that is over: %v", err)
	}
	if _, err := r.find(9, now); err == nil || !strings.Contains(err.Error(), "no key 9") {
		t.Errorf("a key nobody has: %v", err)
	}
	if got := r.IDs(first.Expires); len(got) != 1 || got[0] != 2 {
		t.Errorf("in force after the first: %v", got)
	}

	if err := r.Set(first, first); err == nil {
		t.Error("two keys with one number were taken")
	}
	// A keyring keeps its own copy of the secrets.
	mine, _ := NewKey(5, now.Add(time.Hour))
	r.Set(mine)
	want := append([]byte(nil), mine.Secret...)
	mine.Secret[0] ^= 0xFF
	if k, _ := r.find(5, now); !bytes.Equal(k.Secret, want) {
		t.Error("the keyring shares the secret with whoever gave it")
	}
}

func TestAGrantIsWrittenAndReadInOneLine(t *testing.T) {
	token, g, err := NewToken("panel@office", View, Operate)
	if err != nil {
		t.Fatal(err)
	}
	if g.Hash != HashToken(token) {
		t.Fatal("the grant is not of its token")
	}
	if strings.Contains(g.String(), token) {
		t.Fatal("the grant shows the token")
	}
	got, err := ParseGrant(g.String())
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != g.Name || got.Hash != g.Hash || strings.Join(got.Can, ",") != "view,operate" || !got.Expires.IsZero() {
		t.Fatalf("read %v, want %v", got, g)
	}
	g.Expires = time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	g.Can = nil
	got, err = ParseGrant(g.String())
	if err != nil || !got.Expires.Equal(g.Expires) || len(got.Can) != 0 {
		t.Fatalf("read %v, %v; want %v", got, err, g)
	}
	hash := strings.Fields(g.String())[2]
	for what, line := range map[string]string{
		"nothing":       "",
		"a bad name":    "a/b view " + hash,
		"a bad word":    "panel View " + hash,
		"a short hash":  "panel view abcd",
		"a bad end":     "panel view " + hash + " soon",
		"too many":      "panel view " + hash + " 2027-01-01 more",
		"no permission": "panel " + hash,
	} {
		if _, err := ParseGrant(line); err == nil {
			t.Errorf("%s: read as a grant", what)
		}
	}
	if _, _, err := NewToken("two words", View); err == nil {
		t.Error("a name with a space was taken")
	}
}

func TestWhoIsAccepted(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	see, gSee, _ := NewToken("viewer", View)
	old, gOld, _ := NewToken("old", View, Operate)
	gOld.Expires = now
	s, err := NewGrants(gSee, gOld)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := s.admit([]byte(see), View, now); err != nil || p.Name != "viewer" || !p.May(View) || p.May(Operate) {
		t.Errorf("the viewer: %v, %v", p, err)
	}
	if _, err := s.admit([]byte(see), "", now); err != nil {
		t.Errorf("with nothing needed: %v", err)
	}
	if p, err := s.admit([]byte(see), Operate, now); err == nil || p.Name != "viewer" {
		t.Errorf("the viewer may operate: %v, %v", p, err)
	}
	if _, err := s.admit([]byte(old), View, now); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("a token that is over: %v", err)
	}
	if _, err := s.admit([]byte(old), View, now.Add(-time.Second)); err != nil {
		t.Errorf("a token still in force: %v", err)
	}
	if _, err := s.admit([]byte("nobody"), View, now); err == nil {
		t.Error("a token nobody gave was accepted")
	}
	if err := s.Set(gSee, gSee); err == nil {
		t.Error("two grants of one token were taken")
	}
}
