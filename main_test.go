package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gelozr/himo/auth"
	"github.com/gelozr/himo/event"
	"github.com/gelozr/himo/mail"
)

func TestRoutes_RegisterLoginMeLogout(t *testing.T) {
	users := auth.New(auth.HandlerOption{
		Driver:       auth.NewJWTDriver([]byte(strings.Repeat("k", 32))),
		UserProvider: auth.NewMemoryUserProvider(),
	})
	srv := httptest.NewServer(routes(users, event.NewBus[userRegistered](), slog.New(slog.DiscardHandler)))
	defer srv.Close()

	// do sends a request, checks the status and returns the response body.
	do := func(method, path, token, requestBody string, wantStatus int) []byte {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(requestBody))
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "bearer "+token) // lowercase: the scheme is case-insensitive
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		responseBody, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != wantStatus {
			t.Fatalf("%s %s = %d, want %d (body %q)", method, path, resp.StatusCode, wantStatus, responseBody)
		}
		if path == "/me" && wantStatus == http.StatusUnauthorized {
			challenge := `Bearer realm="himo"`
			if token != "" {
				challenge += `, error="invalid_token"`
			}
			if got := resp.Header.Get("WWW-Authenticate"); got != challenge {
				t.Errorf("%s %s WWW-Authenticate = %q, want %q", method, path, got, challenge)
			}
		}
		return responseBody
	}
	readToken := func(body []byte) string {
		t.Helper()
		var response struct{ Token string }
		if err := json.Unmarshal(body, &response); err != nil {
			t.Fatal(err)
		}
		return response.Token
	}

	account := `{"email":"a@example.com","password":"correct horse"}`
	do(http.MethodPost, "/register", "", account+" {}", http.StatusBadRequest)
	do(http.MethodPost, "/register", "", account+" invalid", http.StatusBadRequest)
	do(http.MethodPost, "/register", "", account+" \n", http.StatusCreated)
	do(http.MethodPost, "/register", "", account, http.StatusConflict)
	for _, body := range []string{
		`{"email":"b@example.com","password":"short"}`,
		`{"email":"Desk <\"front desk\"@example.com>","password":"correct horse"}`,
		`{"email":"<\"front desk\"@example.com>","password":"correct horse"}`,
		`{"email":"\"front desk\"@example.com (Desk)","password":"correct horse"}`,
		`{"email":"\"front\ndesk\"@example.com","password":"correct horse"}`,
	} {
		do(http.MethodPost, "/register", "", body, http.StatusBadRequest)
	}
	quotedAccount := `{"email":"\"front desk\"@example.com","password":"correct horse"}`
	do(http.MethodPost, "/register", "", quotedAccount, http.StatusCreated)
	do(http.MethodPost, "/login", "", quotedAccount, http.StatusOK)
	do(http.MethodPost, "/login", "", `{"email":"a@example.com","password":"wrong password"}`, http.StatusUnauthorized)

	loginToken := readToken(do(http.MethodPost, "/login", "", account, http.StatusOK))

	do(http.MethodGet, "/me", "", "", http.StatusUnauthorized)
	do(http.MethodGet, "/me", loginToken, "", http.StatusOK)

	refreshedToken := readToken(do(http.MethodPost, "/refresh", loginToken, "", http.StatusOK))
	do(http.MethodGet, "/me", loginToken, "", http.StatusUnauthorized) // refresh revokes the old token
	do(http.MethodGet, "/me", refreshedToken, "", http.StatusOK)

	do(http.MethodPost, "/logout", refreshedToken, "", http.StatusNoContent)
	do(http.MethodGet, "/me", refreshedToken, "", http.StatusUnauthorized)
}

func TestBearerTokenAllowsMultipleSpaces(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/me", nil)
	r.Header.Set("Authorization", "Bearer   example.token")
	if token, ok := bearerToken(r); token != "example.token" || !ok {
		t.Fatalf("bearerToken() = %q, %t, want %q, true", token, ok, "example.token")
	}
}

func TestDecodeRejectsOversizeBody(t *testing.T) {
	for name, body := range map[string]string{
		"JSON value":          `{"email":"` + strings.Repeat("a", maxJSONBodyBytes) + `"}`,
		"trailing whitespace": `{}` + strings.Repeat(" ", maxJSONBodyBytes),
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
			w := httptest.NewRecorder()
			if accepted := decodeJSONBody(w, r, new(credentials)); accepted || w.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("decodeJSONBody() returned %t with status %d, want false with status %d", accepted, w.Code, http.StatusRequestEntityTooLarge)
			}
		})
	}
}

func TestMailFrom(t *testing.T) {
	for _, tc := range []struct {
		value, wantName, wantAddress string
	}{
		{`noreply@example.com`, "himo", `noreply@example.com`},
		{`Welcome Team <noreply@example.com>`, "Welcome Team", `noreply@example.com`},
		{`"no  reply"@example.com`, "himo", `"no  reply"@example.com`},
		{`"Welcome <Team>" <"desk@\"room\" >"@example.com>`, "Welcome <Team>", `"desk@\"room\" >"@example.com`},
		{`"Welcome" <"@desk"@example.com>`, "Welcome", `"@desk"@example.com`},
		{`Welcome <""@example.com>`, "Welcome", `""@example.com`},
		{`Welcome <"fröm desk"@example.com>`, "Welcome", `"fröm desk"@example.com`},
		{`noreply@[IPv6:2001:db8::1]`, "himo", `noreply@[IPv6:2001:db8::1]`},
		{`"Welcome @[IPv6:2001:db8::1]" <"desk@room"@[ipv6:2001:db8::1]>`, "Welcome @[IPv6:2001:db8::1]", `"desk@room"@[ipv6:2001:db8::1]`},
		{`quoted-local@example.com ("other"@example.net)`, `"other"@example.net`, "quoted-local@example.com"},
	} {
		t.Run(tc.value, func(t *testing.T) {
			t.Setenv("MAIL_FROM", tc.value)
			from, err := mailFrom()
			if err != nil {
				t.Fatal(err)
			}
			want := mail.Address{Name: tc.wantName, Address: tc.wantAddress}
			if from != want {
				t.Errorf("mailFrom() = %#v, want %#v", from, want)
			}
		})
	}
}

func TestMailFromRejectsInvalidAddress(t *testing.T) {
	for _, tc := range []struct{ name, value string }{
		{"tab in quoted local part", "Welcome <\"tab\tinside\"@example.com>"},
		{"IPv4 address with IPv6 tag", `Welcome <noreply@[IPv6:192.0.2.1]>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MAIL_FROM", tc.value)
			if _, err := mailFrom(); err == nil {
				t.Fatalf("mailFrom accepted %q", tc.value)
			}
		})
	}
}

func TestWelcomeMailRejectsOutOfRangePort(t *testing.T) {
	t.Setenv("MAIL_HOST", "localhost")
	t.Setenv("MAIL_FROM", "noreply@example.com")

	for _, port := range []string{"-1", "0", "65536"} {
		t.Run(port, func(t *testing.T) {
			t.Setenv("MAIL_PORT", port)
			_, err := welcomeMail()
			if err == nil || !strings.HasPrefix(err.Error(), "MAIL_PORT:") {
				t.Fatalf("welcomeMail() error = %v, want MAIL_PORT error", err)
			}
		})
	}
}
