package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testGuardEmail      = "a@example.com"
	testGuardPassword   = "secret"
	testGuardSigningKey = "test-key"
)

type guardTestUsers struct{}

func (guardTestUsers) FindByCredentials(_ context.Context, c PasswordCredentials) (string, error) {
	if c.Email != testGuardEmail {
		return "", ErrUserNotFound
	}
	if c.Password != testGuardPassword {
		return "", ErrIncorrectPassword
	}
	return c.Email, nil
}

func newTestGuard() *TokenGuard[PasswordCredentials, string, string] {
	return NewTokenGuard(guardTestUsers{}, NewJWTTokens(NewJWTDriver([]byte(testGuardSigningKey))))
}

func TestTokenGuard_LoginRefreshVerify(t *testing.T) {
	ctx := t.Context()
	g := newTestGuard()

	tok, err := g.Login(ctx, PasswordCredentials{Email: testGuardEmail, Password: testGuardPassword})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if id, err := g.Verify(ctx, tok); err != nil || id != testGuardEmail {
		t.Fatalf("Verify = %q, %v", id, err)
	}

	newTok, err := g.Refresh(ctx, tok)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if _, err := g.Refresh(ctx, tok); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("reused refresh token: got %v, want ErrInvalidToken", err)
	}
	if _, err := g.Verify(ctx, tok); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("old token after refresh: got %v, want ErrInvalidToken", err)
	}
	if id, err := g.Verify(ctx, newTok); err != nil || id != testGuardEmail {
		t.Errorf("Verify new token = %q, %v", id, err)
	}
}

func TestTokenGuard_Errors(t *testing.T) {
	ctx := t.Context()
	g := newTestGuard()

	for _, tc := range []struct {
		name  string
		creds PasswordCredentials
	}{
		{"wrong password", PasswordCredentials{Email: testGuardEmail, Password: "wrong"}},
		{"unknown email", PasswordCredentials{Email: "b@example.com", Password: testGuardPassword}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := g.Login(ctx, tc.creds); !errors.Is(err, ErrInvalidCredentials) {
				t.Errorf("Login: got %v, want ErrInvalidCredentials", err)
			}
		})
	}

	if _, err := g.Verify(ctx, "garbage"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("garbage bearer: got %v, want ErrInvalidToken", err)
	}

	now := time.Now()
	claims := Claims{
		UserID:   "u1",
		AuthTime: jwt.NewNumericDate(now),
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(now.Add(-time.Minute)),
		},
	}
	expired, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(testGuardSigningKey))
	if err != nil {
		t.Fatalf("sign expired bearer fixture: %v", err)
	}
	if _, err := g.Verify(ctx, expired); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("expired bearer: got %v, want ErrTokenExpired", err)
	}
	if _, err := g.Refresh(ctx, expired); !errors.Is(err, ErrInvalidToken) || errors.Is(err, ErrTokenExpired) {
		t.Errorf("expired refresh: got %v, want ErrInvalidToken only", err)
	}
}
