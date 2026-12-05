package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// Errors returned by JWTDriver.
var (
	ErrJWTExpired error = &kindError{"JWT is expired", ErrTokenExpired}
	ErrJWTInvalid error = &kindError{"JWT is invalid", ErrInvalidToken}
	ErrJWTRevoked error = &kindError{"JWT is revoked", ErrInvalidToken}
)

// TokenDriver defines the contract for token-based authentication drivers.
// U is the user type, P is the token type (e.g., string or JWT container).
// Drivers must implement Validate (from Validator), and IssueToken to generate tokens.
type TokenDriver[U, P any] interface {
	Validator[U, P]
	IssueToken(ctx context.Context, user U) (P, error)
}

const (
	jwtTTL = 15 * time.Minute
	// jwtMaxLoginAge caps how long RefreshToken can extend one login before the user must sign in again.
	jwtMaxLoginAge = 7 * 24 * time.Hour
	// sweepInterval limits how often expired entries are removed, so the O(n) scan can't run on every call.
	sweepInterval = time.Minute
)

// Claims represents the JWT payload structure used by JWTDriver.
type Claims struct {
	UserID   string
	AuthTime *jwt.NumericDate `json:"auth_time,omitempty"` // when the user logged in; kept across refreshes
	jwt.RegisteredClaims
}

// JWTDriver is a JWT-based TokenDriver signed with HMAC-SHA256.
// Revoked token IDs are kept in memory until the token would expire anyway,
// so revocations are lost on restart and not shared between processes.
type JWTDriver struct {
	key []byte

	mu        sync.Mutex
	revoked   map[string]time.Time // token ID -> token expiry
	lastSweep time.Time
}

var (
	_ TokenDriver[any, any] = (*JWTDriver)(nil)
	_ TokenRefresher[any]   = (*JWTDriver)(nil)
	_ TokenRevoker          = (*JWTDriver)(nil)
)

// NewJWTDriver creates a JWTDriver that signs and verifies tokens with a copy of key.
// It panics if key is empty.
func NewJWTDriver(key []byte) *JWTDriver {
	if len(key) == 0 {
		panic("auth: JWT key must not be empty")
	}
	return &JWTDriver{
		key:     bytes.Clone(key),
		revoked: make(map[string]time.Time),
	}
}

// Sign generates a signed JWT string and returns its expiration time.
// authTime is when the user logged in; RefreshToken refuses tokens older than jwtMaxLoginAge.
func (d *JWTDriver) Sign(uid string, authTime time.Time) (string, time.Time, error) {
	now := time.Now()
	issuedAt := jwt.NewNumericDate(now)
	expiresAt := jwt.NewNumericDate(now.Add(jwtTTL))

	claims := Claims{
		UserID:   uid,
		AuthTime: jwt.NewNumericDate(authTime),
		RegisteredClaims: jwt.RegisteredClaims{
			ID:        uuid.NewString(),
			IssuedAt:  issuedAt,
			ExpiresAt: expiresAt,
			NotBefore: issuedAt,
		},
	}

	signed, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(d.key)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("signing token: %w", err)
	}

	return signed, expiresAt.Time, nil
}

// Parse validates and decodes a JWT string into Claims.
// Every error matches ErrJWTExpired or ErrJWTInvalid.
// It does not check revocation; Validate does.
func (d *JWTDriver) Parse(tokenStr string) (Claims, error) {
	var claims Claims
	_, err := jwt.ParseWithClaims(tokenStr, &claims, func(*jwt.Token) (any, error) {
		return d.key, nil
	}, jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}), jwt.WithExpirationRequired())

	switch {
	case err == nil:
		return claims, nil
	case errors.Is(err, jwt.ErrTokenSignatureInvalid), errors.Is(err, jwt.ErrTokenMalformed):
		return Claims{}, ErrJWTInvalid
	case errors.Is(err, jwt.ErrTokenExpired):
		return Claims{}, ErrJWTExpired
	default:
		return Claims{}, fmt.Errorf("%w: %w", ErrJWTInvalid, err)
	}
}

// IssueToken creates a JWT for the given user (expected as *User).
func (d *JWTDriver) IssueToken(_ context.Context, usr any) (any, error) {
	u, _ := usr.(*User)
	if u == nil || u.ID == "" {
		return nil, ErrInvalidUser
	}

	jwtStr, _, err := d.Sign(u.ID, time.Now())
	if err != nil {
		return nil, fmt.Errorf("sign jwt: %w", err)
	}

	return jwtStr, nil
}

// Validate parses and validates the JWT, returning a Verified[any] with the user.
func (d *JWTDriver) Validate(_ context.Context, proof any) (Verified[any], error) {
	token, ok := proof.(string)
	if !ok {
		return Verified[any]{}, ErrJWTInvalid
	}

	claims, err := d.Parse(token)
	if err != nil {
		return Verified[any]{}, fmt.Errorf("parse token: %w", err)
	}

	d.mu.Lock()
	_, revoked := d.revoked[claims.ID]
	d.mu.Unlock()
	if revoked {
		return Verified[any]{}, ErrJWTRevoked
	}

	return Verified[any]{
		User: &User{ID: claims.UserID},
	}, nil
}

// RefreshToken exchanges a valid, unexpired token for a new one and revokes the old one.
// There is no separate long-lived refresh token: a client must refresh before expiry,
// and must log in again once the original login is older than jwtMaxLoginAge.
func (d *JWTDriver) RefreshToken(_ context.Context, token string) (any, error) {
	claims, err := d.Parse(token)
	if err != nil {
		return nil, fmt.Errorf("parse token: %w", err)
	}
	if claims.AuthTime == nil || time.Since(claims.AuthTime.Time) > jwtMaxLoginAge {
		return nil, ErrJWTExpired
	}

	if !d.revoke(claims) {
		return nil, ErrJWTRevoked
	}

	jwtStr, _, err := d.Sign(claims.UserID, claims.AuthTime.Time)
	if err != nil {
		return nil, fmt.Errorf("sign jwt: %w", err)
	}

	return jwtStr, nil
}

// RevokeToken makes a token unusable before it expires. Expired tokens are a no-op.
func (d *JWTDriver) RevokeToken(_ context.Context, token string) error {
	claims, err := d.Parse(token)
	switch {
	case err == nil:
		d.revoke(claims)
		return nil
	case errors.Is(err, ErrJWTExpired):
		return nil
	default:
		return fmt.Errorf("parse token: %w", err)
	}
}

// revoke records the token ID as revoked. It returns false if it already was,
// so concurrent refreshes of the same token can't both succeed.
func (d *JWTDriver) revoke(claims Claims) bool {
	now := time.Now()

	d.mu.Lock()
	defer d.mu.Unlock()

	// shortcut: in-memory and per process, so revocations aren't shared between instances; use a shared store for that.
	if now.Sub(d.lastSweep) > sweepInterval {
		maps.DeleteFunc(d.revoked, func(_ string, expiresAt time.Time) bool {
			return now.After(expiresAt)
		})
		d.lastSweep = now
	}

	if _, ok := d.revoked[claims.ID]; ok {
		return false
	}
	d.revoked[claims.ID] = claims.ExpiresAt.Time
	return true
}
