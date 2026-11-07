package auth

import (
	"testing"
	"time"
)

func TestSessions(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	s := New(time.Minute)
	s.now = func() time.Time { return now }

	token, err := s.Create("admin")
	if err != nil {
		t.Fatal(err)
	}
	if !s.Valid(token) {
		t.Fatal("new token must be valid")
	}
	if s.Valid("bogus") {
		t.Fatal("unknown token must be invalid")
	}

	now = now.Add(2 * time.Minute)
	if s.Valid(token) {
		t.Fatal("expired token must be invalid")
	}
}
