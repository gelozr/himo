package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/gelozr/himo/hash"
	"github.com/google/uuid"
)

// Errors returned by MemoryUserProvider.
var (
	ErrUserNotFound      error = &kindError{"user not found", ErrInvalidCredentials}
	ErrUserAlreadyExists       = errors.New("user already exists")
	ErrIncorrectPassword error = &kindError{"incorrect password", ErrInvalidCredentials}
)

// User represents a basic user record for MemoryUserProvider.
// Password holds the plain password on registration and the hash once stored.
type User struct {
	ID       string
	Email    string
	Password string
}

// PasswordCredentials is a simple email/password credential struct.
type PasswordCredentials struct {
	Email    string
	Password string
}

var dummyPasswordHash = sync.OnceValue(func() string {
	h, _ := hash.Hash("dummy password")
	return h
})

// MemoryUserProvider is an in-memory, demo/test only UserProvider.
// It stores users keyed by lowercased email and implements FindByCredentials
// to satisfy AnyHandler’s dynamic handler model.
// Its zero value is ready to use.
type MemoryUserProvider struct {
	mu    sync.RWMutex
	users map[string]User
}

var (
	_ UserProvider[any, any] = (*MemoryUserProvider)(nil)
	_ UserRegisterer[any]    = (*MemoryUserProvider)(nil)
)

// NewMemoryUserProvider creates an empty in-memory provider.
// Intended for testing or demos; not for production use.
func NewMemoryUserProvider() *MemoryUserProvider {
	return &MemoryUserProvider{}
}

// FindByCredentials looks up a user by email/password.
// Expects credentials of type PasswordCredentials, returns any to fit AnyHandler.
func (p *MemoryUserProvider) FindByCredentials(_ context.Context, credentials any) (any, error) {
	creds, ok := credentials.(PasswordCredentials)
	if !ok {
		return nil, &kindError{"invalid credentials type", ErrInvalidCredentials}
	}

	user, err := p.GetByEmail(creds.Email)
	if err != nil {
		// Spend the same hashing time as a real check so response time doesn't reveal which emails exist.
		_, _ = hash.Check(creds.Password, dummyPasswordHash())
		return nil, fmt.Errorf("get user by email: %w", err)
	}

	matches, err := hash.Check(creds.Password, user.Password)
	if err != nil {
		return nil, fmt.Errorf("check password: %w", err)
	}
	if !matches {
		return nil, ErrIncorrectPassword
	}

	return user, nil
}

// GetByEmail returns a copy of the user with the given email or ErrUserNotFound.
func (p *MemoryUserProvider) GetByEmail(email string) (*User, error) {
	user, ok := p.lookupByEmailKey(strings.ToLower(email))
	if !ok {
		return nil, ErrUserNotFound
	}
	return &user, nil
}

func (p *MemoryUserProvider) lookupByEmailKey(emailKey string) (User, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()

	user, ok := p.users[emailKey]
	return user, ok
}

// RegisterUser stores a copy of the user with a generated ID and hashed password.
// Expects user of type *User and returns the stored copy; the argument is not modified.
// An existing email returns ErrUserAlreadyExists.
func (p *MemoryUserProvider) RegisterUser(_ context.Context, user any) (any, error) {
	input, _ := user.(*User)
	if input == nil {
		return nil, errors.New("invalid user type")
	}

	emailKey := strings.ToLower(input.Email)
	if _, exists := p.lookupByEmailKey(emailKey); exists {
		return nil, ErrUserAlreadyExists
	}

	passwordHash, err := hash.Hash(input.Password)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	stored := User{ID: uuid.NewString(), Email: input.Email, Password: passwordHash}

	p.mu.Lock()
	defer p.mu.Unlock()

	// Another registration may have stored this email during hashing.
	if _, exists := p.users[emailKey]; exists {
		return nil, ErrUserAlreadyExists
	}

	if p.users == nil {
		p.users = make(map[string]User)
	}
	p.users[emailKey] = stored
	return &stored, nil
}
