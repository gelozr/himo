package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testJWTSigningKey = "test-key"

func TestNewJWTDriver_CopiesKey(t *testing.T) {
	const want = "\x01\x02\x03"
	key := []byte(want)
	d := NewJWTDriver(key)
	clear(key)

	if string(d.key) != want {
		t.Fatal("clearing the input changed the driver's key")
	}
}

func TestJWTDriver_IssueTokenRejectsNilUser(t *testing.T) {
	d := NewJWTDriver([]byte(testJWTSigningKey))
	var user *User
	if token, err := d.IssueToken(t.Context(), user); token != nil || !errors.Is(err, ErrInvalidUser) {
		t.Fatalf("IssueToken for nil *User = %v, %v; want nil, ErrInvalidUser", token, err)
	}
}

func TestJWTDriver_RevokeAndRefresh(t *testing.T) {
	const userID = "u1"
	ctx := t.Context()
	d := NewJWTDriver([]byte(testJWTSigningKey))

	issued, err := d.IssueToken(ctx, &User{ID: userID})
	originalToken, ok := issued.(string)
	if err != nil || !ok {
		t.Fatalf("IssueToken = %T, %v; want a string and no error", issued, err)
	}

	verified, err := d.Validate(ctx, originalToken)
	if user, _ := verified.User.(*User); err != nil || user == nil || user.ID != userID {
		t.Fatalf("Validate = %v, %v; want user %q and no error", verified, err, userID)
	}

	refreshed, err := d.RefreshToken(ctx, originalToken)
	refreshedToken, ok := refreshed.(string)
	if err != nil || !ok {
		t.Fatalf("RefreshToken = %T, %v; want a string and no error", refreshed, err)
	}
	if _, err := d.Validate(ctx, originalToken); !errors.Is(err, ErrJWTRevoked) {
		t.Errorf("old token after refresh: got %v, want ErrJWTRevoked", err)
	}
	if _, err := d.RefreshToken(ctx, originalToken); !errors.Is(err, ErrJWTRevoked) {
		t.Errorf("second refresh of same token: got %v, want ErrJWTRevoked", err)
	}

	if err := d.RevokeToken(ctx, refreshedToken); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	if _, err := d.Validate(ctx, refreshedToken); !errors.Is(err, ErrJWTRevoked) {
		t.Errorf("revoked token: got %v, want ErrJWTRevoked", err)
	}
}

func TestJWTDriver_RejectsForeignTokens(t *testing.T) {
	const userID = "u1"
	ctx := t.Context()
	key := []byte(testJWTSigningKey)
	d := NewJWTDriver(key)

	wrongKeyToken, _, err := NewJWTDriver([]byte("other-key")).Sign(userID, time.Now())
	if err != nil {
		t.Fatalf("sign token with a different key: %v", err)
	}
	if _, err := d.Validate(ctx, wrongKeyToken); !errors.Is(err, ErrJWTInvalid) {
		t.Errorf("wrong key: got %v, want ErrJWTInvalid", err)
	}

	claims := Claims{
		UserID: userID,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}
	hs512Token, err := jwt.NewWithClaims(jwt.SigningMethodHS512, claims).SignedString(key)
	if err != nil {
		t.Fatalf("sign HS512 token: %v", err)
	}
	if _, err := d.Validate(ctx, hs512Token); !errors.Is(err, ErrJWTInvalid) {
		t.Errorf("unexpected alg: got %v, want ErrJWTInvalid", err)
	}
}

func TestMemorySessionDriver_RejectsNilUser(t *testing.T) {
	d := NewMemorySessionDriver()
	var user *User

	if id, err := d.Login(t.Context(), user); id != "" || !errors.Is(err, ErrInvalidUser) {
		t.Errorf("Login = %q, %v; want empty session ID and ErrInvalidUser", id, err)
	}
}

func TestMemorySessionDriver_ZeroValue(t *testing.T) {
	const userID = "u1"
	var d MemorySessionDriver
	ctx := t.Context()

	sessionID, err := d.Login(ctx, &User{ID: userID})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if sessionID == "" {
		t.Fatal("Login returned an empty session ID")
	}
	verified, err := d.Validate(ctx, sessionID)
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if verifiedUser, _ := verified.User.(*User); verifiedUser == nil || verifiedUser.ID != userID {
		t.Fatalf("Validate returned user %#v; want *User with ID %q", verified.User, userID)
	}
	if err := d.Logout(ctx, sessionID); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if _, err := d.Validate(ctx, sessionID); !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("Validate after Logout = %v; want ErrSessionNotFound", err)
	}
}

func TestMemorySessionDriver_ValidateRemovesExpiredSession(t *testing.T) {
	const sessionID = "stale"
	ctx := t.Context()
	d := &MemorySessionDriver{
		sessions: map[string]session{sessionID: {}},
	}

	if _, err := d.Validate(ctx, sessionID); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("Validate = %v; want ErrSessionExpired", err)
	}
	if _, err := d.Validate(ctx, sessionID); !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("Validate after expiration = %v; want ErrSessionNotFound", err)
	}
}

func TestMemorySessionDriver_LoginSweepsExpiredSessions(t *testing.T) {
	const sessionID = "abandoned"
	ctx := t.Context()
	d := &MemorySessionDriver{
		sessions: map[string]session{sessionID: {}},
	}

	if _, err := d.Login(ctx, &User{ID: "u3"}); err != nil {
		t.Fatalf("Login before Validate: %v", err)
	}
	if _, err := d.Validate(ctx, sessionID); !errors.Is(err, ErrSessionNotFound) {
		t.Errorf("Validate after Login sweep = %v; want ErrSessionNotFound", err)
	}
}

func TestManager_RegisterUserRejectsNilUser(t *testing.T) {
	var user *User
	if registered, err := New().RegisterUser(t.Context(), user); err == nil || registered != nil {
		t.Fatalf("RegisterUser for nil *User = %v, %v; want nil and an error", registered, err)
	}
}

func TestManager_AuthenticateClassifiesInvalidCredentialType(t *testing.T) {
	if _, err := New().Authenticate(t.Context(), "credentials"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Authenticate = %v; want ErrInvalidCredentials", err)
	}
}

func TestMemoryUserProvider_ZeroValue(t *testing.T) {
	var p MemoryUserProvider
	const email = "a@example.com"
	if _, err := p.GetByEmail(email); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("GetByEmail before registration = %v, want ErrUserNotFound", err)
	}
	registered, err := p.RegisterUser(t.Context(), &User{Email: email, Password: "secret"})
	if err != nil {
		t.Fatalf("RegisterUser: %v", err)
	}
	want, _ := registered.(*User)
	if want == nil {
		t.Fatalf("RegisterUser = %v (%T), want a user", registered, registered)
	}
	got, err := p.GetByEmail(email)
	if err != nil {
		t.Fatalf("GetByEmail after registration: %v", err)
	}
	if got == nil || *got != *want {
		t.Fatalf("GetByEmail after registration = %v, want %v", got, want)
	}
}

func TestMemoryUserProvider_HashesPasswords(t *testing.T) {
	ctx := t.Context()
	p := NewMemoryUserProvider()

	input := User{Email: "a@example.com", Password: "secret"}
	original := input
	registered, err := p.RegisterUser(ctx, &input)
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := registered.(*User)
	if stored == nil {
		t.Fatalf("RegisterUser = %v (%T), want a user", registered, registered)
	}
	if input != original {
		t.Errorf("RegisterUser modified its argument: got %+v, want %+v", input, original)
	}
	if stored.Password == original.Password {
		t.Error("password stored in plain text")
	}

	creds := PasswordCredentials{Email: original.Email, Password: original.Password}
	if _, err := p.FindByCredentials(ctx, creds); err != nil {
		t.Errorf("correct password: %v", err)
	}
	creds.Password = "wrong"
	if _, err := p.FindByCredentials(ctx, creds); !errors.Is(err, ErrIncorrectPassword) {
		t.Errorf("wrong password: got %v, want ErrIncorrectPassword", err)
	}
}

func TestJWTDriver_RefreshStopsAfterMaxLoginAge(t *testing.T) {
	d := NewJWTDriver([]byte(testJWTSigningKey))
	authTime := time.Now().Add(-jwtMaxLoginAge - time.Minute)
	token, _, err := d.Sign("u1", authTime)
	if err != nil {
		t.Fatalf("sign token for an old login: %v", err)
	}
	if _, err := d.RefreshToken(t.Context(), token); !errors.Is(err, ErrJWTExpired) {
		t.Errorf("got %v, want ErrJWTExpired", err)
	}
}

func TestJWTDriver_ParseRejectsMissingExpiration(t *testing.T) {
	key := []byte(testJWTSigningKey)
	d := NewJWTDriver(key)
	claims := Claims{UserID: "u1"}
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
	if err != nil {
		t.Fatalf("sign token without expiration: %v", err)
	}
	if _, err := d.Parse(token); !errors.Is(err, ErrJWTInvalid) {
		t.Errorf("token without exp: got %v, want ErrJWTInvalid", err)
	}
}

func TestMemoryUserProvider_EmailIsCaseInsensitive(t *testing.T) {
	const email = "A@Example.com"
	const password = "secret"
	ctx := t.Context()
	p := NewMemoryUserProvider()
	if _, err := p.RegisterUser(ctx, &User{Email: email, Password: password}); err != nil {
		t.Fatalf("register original email: %v", err)
	}
	duplicate := &User{Email: strings.ToLower(email), Password: strings.Repeat("a", 73)}
	if _, err := p.RegisterUser(ctx, duplicate); !errors.Is(err, ErrUserAlreadyExists) {
		t.Errorf("register email with different case: got %v, want ErrUserAlreadyExists", err)
	}
	if _, err := p.FindByCredentials(ctx, PasswordCredentials{Email: strings.ToUpper(email), Password: password}); err != nil {
		t.Errorf("login with different case: %v", err)
	}
}

// Run with -race: SetDefault must not race with requests.
func TestManager_ConcurrentSetDefaultAndValidate(t *testing.T) {
	m := New()
	if err := m.Extend("other", HandlerOption{Driver: NewJWTDriver([]byte("k")), UserProvider: NewMemoryUserProvider()}); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			_ = m.SetDefault("other")
			_ = m.SetDefault("default")
		}
	}()
	for range 100 {
		_, _ = m.Validate(context.Background(), "token")
	}
	<-done
}
