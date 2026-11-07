// Package auth holds short-lived, in-memory admin sessions.
package auth

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

type session struct {
	username  string
	expiresAt time.Time
}

type Sessions struct {
	mu     sync.Mutex
	ttl    time.Duration
	tokens map[string]session
	now    func() time.Time
}

func New(ttl time.Duration) *Sessions {
	return &Sessions{ttl: ttl, tokens: map[string]session{}, now: time.Now}
}

func (s *Sessions) Create(username string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	s.tokens[token] = session{username: username, expiresAt: s.now().Add(s.ttl)}
	return token, nil
}

func (s *Sessions) Valid(token string) bool {
	if token == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.tokens[token]
	if !ok {
		return false
	}
	if s.now().After(sess.expiresAt) {
		delete(s.tokens, token)
		return false
	}
	return true
}

func (s *Sessions) Delete(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.tokens, token)
}

func (s *Sessions) pruneLocked() {
	now := s.now()
	for token, sess := range s.tokens {
		if now.After(sess.expiresAt) {
			delete(s.tokens, token)
		}
	}
}
