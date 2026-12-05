package auth

import (
	"context"
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Errors returned by session drivers.
var (
	ErrInvalidSessionID = errors.New("invalid session id")
	ErrSessionNotFound  = errors.New("session not found")
	ErrSessionExpired   = errors.New("session expired")
	ErrInvalidUser      = errors.New("invalid user")
)

// SessionDriver defines the contract for session-based drivers.
// U is the user type; P is the proof type used by Validate (often string).
// Login must return a session ID (string), and Logout removes that session.
type SessionDriver[U, P any] interface {
	Validator[U, P]
	LoginHandler[U]
	LogoutHandler
}

const memorySessionTTL = time.Hour

// session holds in-memory session data.
type session struct {
	userID    string
	expiresAt time.Time
}

func (s session) isExpired(now time.Time) bool {
	return s.expiresAt.Before(now)
}

// MemorySessionDriver is an in-memory implementation of SessionDriver.
// Useful for testing or simple setups without external storage.
// Its zero value is ready to use.
type MemorySessionDriver struct {
	mu        sync.Mutex
	sessions  map[string]session
	lastSweep time.Time
}

var _ SessionDriver[any, any] = (*MemorySessionDriver)(nil)

// NewMemorySessionDriver initializes a MemorySessionDriver with an empty session store.
func NewMemorySessionDriver() *MemorySessionDriver {
	return &MemorySessionDriver{}
}

// Validate checks that the session ID exists and is unexpired,
// and returns a Verified user context.
func (m *MemorySessionDriver) Validate(_ context.Context, proof any) (Verified[any], error) {
	sessionID, ok := proof.(string)
	if !ok {
		return Verified[any]{}, ErrInvalidSessionID
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	storedSession, found := m.sessions[sessionID]
	if !found {
		return Verified[any]{}, ErrSessionNotFound
	}

	if storedSession.isExpired(time.Now()) {
		delete(m.sessions, sessionID)
		return Verified[any]{}, ErrSessionExpired
	}

	return Verified[any]{User: &User{ID: storedSession.userID}}, nil
}

// Login generates a new session ID for the given user and stores it in memory.
func (m *MemorySessionDriver) Login(_ context.Context, user any) (string, error) {
	sessionUser, _ := user.(*User)
	if sessionUser == nil || sessionUser.ID == "" {
		return "", ErrInvalidUser
	}

	loginAt := time.Now()

	m.mu.Lock()
	defer m.mu.Unlock()

	if loginAt.Sub(m.lastSweep) > sweepInterval {
		maps.DeleteFunc(m.sessions, func(_ string, s session) bool {
			return s.isExpired(loginAt)
		})
		m.lastSweep = loginAt
	}

	if m.sessions == nil {
		m.sessions = make(map[string]session)
	}
	sessionID := uuid.NewString()
	m.sessions[sessionID] = session{userID: sessionUser.ID, expiresAt: loginAt.Add(memorySessionTTL)}

	return sessionID, nil
}

// Logout removes the session with the given ID from the in-memory store.
func (m *MemorySessionDriver) Logout(_ context.Context, sessionID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, found := m.sessions[sessionID]; !found {
		return ErrSessionNotFound
	}

	delete(m.sessions, sessionID)

	return nil
}
