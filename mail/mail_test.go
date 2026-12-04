package mail

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"testing"
	"time"
)

func testMessage() *Message {
	return &Message{
		From:    Address{Name: "Sender", Address: "from@example.com"},
		To:      []Address{{Name: "Ünïcode Name", Address: "to@example.com"}},
		Subject: "Hello wörld",
		Text:    "a=b and a long line " + strings.Repeat("x", 100),
		HTML:    "<p>hi</p>",
		Headers: map[string]string{"x-tag": "welcome"},
	}
}

func buildTestMessage(t *testing.T, m *Message) []byte {
	t.Helper()
	raw, err := buildMessage(m, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestBuildMessage(t *testing.T) {
	m := testMessage()
	raw := buildTestMessage(t, m)
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("not a valid message: %v", err)
	}

	subject, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if subject != m.Subject {
		t.Errorf("Subject = %q", subject)
	}
	if to, err := msg.Header.AddressList("To"); err != nil || to[0].Name != m.To[0].Name {
		t.Errorf("To = %v, %v", to, err)
	}
	if !strings.HasSuffix(msg.Header.Get("Message-ID"), "@example.com>") {
		t.Errorf("Message-ID = %q", msg.Header.Get("Message-ID"))
	}
	if msg.Header.Get("X-Tag") != m.Headers["x-tag"] {
		t.Errorf("custom header missing")
	}

	_, params, _ := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	reader := multipart.NewReader(msg.Body, params["boundary"])
	textPart, err := reader.NextPart() // decodes quoted-printable
	if err != nil {
		t.Fatal(err)
	}
	textBody, err := io.ReadAll(textPart)
	if err != nil {
		t.Fatalf("read text body: %v", err)
	}
	if string(textBody) != m.Text {
		t.Errorf("text body = %q", textBody)
	}
}

func TestBuildMessage_FoldsLongHeaders(t *testing.T) {
	const recipientCount = 40
	m := testMessage()
	m.Subject = strings.Repeat("привет ", 30)
	m.To = make([]Address, recipientCount)
	for i := range m.To {
		m.To[i].Address = fmt.Sprintf("recipient%02d@example.com", i)
	}

	raw := buildTestMessage(t, m)
	assertLineLengths(t, raw)

	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if subject, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject")); subject != m.Subject {
		t.Errorf("Subject = %q", subject)
	}
	if to, err := msg.Header.AddressList("To"); err != nil || len(to) != recipientCount {
		t.Errorf("To: %d addresses, %v", len(to), err)
	}
}

func TestBuildMessage_FoldsLongDisplayNames(t *testing.T) {
	m := testMessage()
	name := strings.TrimSpace(strings.Repeat("привет ", 60))
	m.From.Name, m.To[0].Name = name, name

	raw := buildTestMessage(t, m)
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"From", "To"} {
		if addrs, err := msg.Header.AddressList(h); err != nil || addrs[0].Name != name {
			t.Errorf("%s = %v, %v", h, addrs, err)
		}
	}
}

func TestBuildMessage_FoldsLongASCIISubject(t *testing.T) {
	m := testMessage()
	m.Subject = strings.Repeat("Status update  \t", 150) + "complete"
	raw := buildTestMessage(t, m)
	assertLineLengths(t, raw)
	_, afterSubject, _ := bytes.Cut(raw, []byte("\r\nSubject: "))
	subject, _, _ := bytes.Cut(afterSubject, []byte("\r\nFrom: "))
	if string(bytes.ReplaceAll(subject, []byte("\r\n"), nil)) != m.Subject {
		t.Fatal("unfolded subject differs from the original")
	}
}

func assertLineLengths(t *testing.T, raw []byte) {
	t.Helper()
	const maxRFC5322LineBytes = 998
	for line := range bytes.SplitSeq(raw, []byte("\r\n")) {
		if len(line) > maxRFC5322LineBytes {
			t.Fatalf("line has %d bytes, want at most %d", len(line), maxRFC5322LineBytes)
		}
	}
}

func TestBuildMessage_RejectsInvalidMessages(t *testing.T) {
	for name, edit := range map[string]func(*Message){
		"subject":     func(m *Message) { m.Subject = "hi\r\nBcc: victim@example.com" },
		"to":          func(m *Message) { m.To[0].Address = "to@example.com\r\nBcc: victim@example.com" },
		"name":        func(m *Message) { m.From.Name = "x\nBcc: victim@example.com" },
		"header":      func(m *Message) { m.Headers["X-A"] = "v\r\nBcc: victim@example.com" },
		"no rcpt":     func(m *Message) { m.To = nil },
		"no body":     func(m *Message) { m.Text, m.HTML = "", "" },
		"dup":         func(m *Message) { m.Headers["content-type"] = "text/plain" },
		"bcc":         func(m *Message) { m.Headers["Bcc"] = "victim@example.com" },
		"cc":          func(m *Message) { m.Headers["cc"] = "other@example.com" },
		"base64":      func(m *Message) { m.Headers["content-transfer-encoding"] = "base64" },
		"empty k":     func(m *Message) { m.Headers[""] = "v" },
		"space k":     func(m *Message) { m.Headers["X Foo"] = "v" },
		"colon k":     func(m *Message) { m.Headers["X:Foo"] = "v" },
		"non-ASCII k": func(m *Message) { m.Headers["X-Café"] = "v" },
		"long":        func(m *Message) { m.Subject = strings.Repeat("a", 1000) },
	} {
		t.Run(name, func(t *testing.T) {
			m := testMessage()
			edit(m)
			if _, err := buildMessage(m, time.Now()); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

// fakeSMTP serves one connection. If silent, it never replies.
func fakeSMTP(t *testing.T, silent bool, extensions ...string) (*SMTPMailer, <-chan smtpMessage) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	got := make(chan smtpMessage, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		if silent {
			_, _ = io.Copy(io.Discard, conn)
			return
		}
		tp := textproto.NewConn(conn)
		_ = tp.PrintfLine("220 localhost ready")
		var msg smtpMessage
		defer func() { got <- msg }()
		for {
			line, err := tp.ReadLine()
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				reply := "localhost"
				for _, extension := range extensions {
					_ = tp.PrintfLine("250-%s", reply)
					reply = extension
				}
				_ = tp.PrintfLine("250 %s", reply)
				continue
			case line == "DATA":
				_ = tp.PrintfLine("354 go ahead")
				msg.data, _ = tp.ReadDotBytes()
			case line == "QUIT":
				_ = tp.PrintfLine("221 bye")
				return
			default:
				msg.envelope = append(msg.envelope, line)
			}
			_ = tp.PrintfLine("250 ok")
		}
	}()

	addr := ln.Addr().(*net.TCPAddr)
	return &SMTPMailer{Host: addr.IP.String(), Port: addr.Port}, got
}

type smtpMessage struct {
	envelope []string
	data     []byte
}

func TestSMTPMailer_Send(t *testing.T) {
	mailer, got := fakeSMTP(t, false)
	if err := mailer.Send(t.Context(), testMessage()); err != nil {
		t.Fatal(err)
	}
	if msg := <-got; !bytes.Contains(msg.data, []byte("Subject:")) {
		t.Errorf("server got %q", msg.data)
	}
}

func TestSMTPMailer_RejectsEmptyHost(t *testing.T) {
	local, _ := fakeSMTP(t, false)
	mailer := NewSMTPMailer(Config{MailPort: local.Port})
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	if err := mailer.Send(ctx, testMessage()); err == nil || err.Error() != "SMTP host is required" {
		t.Fatalf("Send() = %v, want a missing SMTP host error", err)
	}
}

func TestSMTPMailer_SendRequiresSMTPUTF8(t *testing.T) {
	smtpUTF8Extensions := []string{"SMTPUTF8", "8BITMIME"}
	for _, tc := range []struct {
		name              string
		from              string
		secondRecipient   string
		extensions        []string
		wantSMTPUTF8Error bool
	}{
		{name: "sender", from: "fröm@example.com", secondRecipient: "to@example.com", wantSMTPUTF8Error: true},
		{name: "second recipient", from: "from@example.com", secondRecipient: "tö@example.com", wantSMTPUTF8Error: true},
		{name: "extension advertised", from: "fröm@example.com", secondRecipient: "tö@example.com", extensions: smtpUTF8Extensions},
		{name: "quoted local parts", from: `"fröm desk"@example.com`, secondRecipient: `"受 付"@example.com`, extensions: smtpUTF8Extensions},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mailer, got := fakeSMTP(t, false, tc.extensions...)
			m := testMessage()
			m.From.Address = tc.from
			m.To = append(m.To, Address{Address: tc.secondRecipient})

			err := mailer.Send(t.Context(), m)
			if tc.wantSMTPUTF8Error {
				if err == nil || !strings.Contains(err.Error(), "SMTPUTF8") {
					t.Fatalf("Send() = %v, want an SMTPUTF8 error", err)
				}
				if msg := <-got; len(msg.envelope) != 0 {
					t.Errorf("server received SMTP commands %q", msg.envelope)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			msg := <-got
			want := []string{
				"MAIL FROM:<" + tc.from + "> BODY=8BITMIME SMTPUTF8",
				"RCPT TO:<" + m.To[0].Address + ">",
				"RCPT TO:<" + tc.secondRecipient + ">",
			}
			if !slices.Equal(msg.envelope, want) {
				t.Errorf("envelope = %q, want %q", msg.envelope, want)
			}
		})
	}
}

func TestSMTPMailer_SendQuotedMailboxes(t *testing.T) {
	mailer, got := fakeSMTP(t, false)
	m := testMessage()
	m.From.Address = `"from@ \"desk\" \\  =?here"@example.com`
	m.To[0].Address = `""@example.net`
	m.To = append(m.To, Address{Address: `"even.simple"@example.org`})

	if err := mailer.Send(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	msg := <-got
	want := []string{
		"MAIL FROM:<" + m.From.Address + ">",
		"RCPT TO:<" + m.To[0].Address + ">",
		"RCPT TO:<" + m.To[1].Address + ">",
	}
	if !slices.Equal(msg.envelope, want) {
		t.Errorf("envelope = %q, want %q", msg.envelope, want)
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(msg.data))
	if err != nil {
		t.Fatal(err)
	}
	if from := parsed.Header.Get("From"); from != `"Sender" <`+m.From.Address+">" {
		t.Errorf("From = %q", from)
	}
	if to := parsed.Header.Get("To"); to != mime.QEncoding.Encode("utf-8", m.To[0].Name)+" <"+m.To[0].Address+">, <"+m.To[1].Address+">" {
		t.Errorf("To = %q", to)
	}
	if id := parsed.Header.Get("Message-ID"); !strings.HasSuffix(id, "@example.com>") {
		t.Errorf("Message-ID = %q", id)
	}
}

func TestSMTPMailer_SendIPv6AddressLiterals(t *testing.T) {
	mailer, got := fakeSMTP(t, false)
	m := testMessage()
	m.From = Address{Address: `"sender@desk"@[IPv6:2001:db8::1]`}
	m.To = []Address{{Address: "recipient@[ipv6:::ffff:192.0.2.1]"}}

	if err := mailer.Send(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	msg := <-got
	want := []string{
		"MAIL FROM:<" + m.From.Address + ">",
		"RCPT TO:<" + m.To[0].Address + ">",
	}
	if !slices.Equal(msg.envelope, want) {
		t.Errorf("envelope = %q, want %q", msg.envelope, want)
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(msg.data))
	if err != nil {
		t.Fatal(err)
	}
	for header, address := range map[string]string{"From": m.From.Address, "To": m.To[0].Address} {
		if value := parsed.Header.Get(header); value != "<"+address+">" {
			t.Errorf("%s = %q, want <%s>", header, value, address)
		}
	}
}

func TestBuildMessage_RejectsNonBareMailboxes(t *testing.T) {
	for _, address := range []string{
		`Sender <sender@example.com>`,
		`<"quoted"@example.com>`,
		`"quoted"@example.com (Sender)`,
		`"quoted"@ example.com`,
		`"quoted"@example.com `,
		`"not closed@example.com`,
		`"bad \"@example.com`,
		"\"bad\tspace\"@example.com",
		"\"bad\\\tspace\"@example.com",
		"\"bad\r\nspace\"@example.com",
		`"bad\é"@example.com`,
		"\"bad\xff\"@example.com",
		`sender@[2001:db8::1]`,
		`"sender@desk"@[::1]`,
		`sender@[IPv6:192.0.2.1]`,
		`sender@[IPv6:2001:db8::xyz]`,
		`sender@[IPv6:fe80::1%eth0]`,
		`<sender@[IPv6:2001:db8::1]>`,
	} {
		m := testMessage()
		m.From.Address = address
		if _, err := buildMessage(m, time.Now()); err == nil {
			t.Errorf("expected error for %q", address)
		}
	}
}

func TestSMTPMailer_RejectsNilMessage(t *testing.T) {
	m := NewSMTPMailer(Config{})
	if err := m.Send(t.Context(), nil); err == nil || err.Error() != "message is nil" {
		t.Fatalf("Send(nil) = %v, want message is nil", err)
	}
}

func TestBuildMessage_RejectsInvalidSMTPDomainLabels(t *testing.T) {
	for _, domain := range []string{"mail_host.example.com", "example+tag.com", "example.-mail.com", "example.mail-.com", "café_mail.example"} {
		m := testMessage()
		m.To[0].Address = `"to@desk"@` + domain
		if _, err := buildMessage(m, time.Now()); err == nil {
			t.Errorf("accepted invalid recipient domain %q", domain)
		}
	}
}

func TestBuildMessage_AcceptsSMTPDomainLabels(t *testing.T) {
	for _, domain := range []string{"Mail-1.Example.com", "xn--caf-dma.example", "café.example", "[192.0.2.1]"} {
		m := testMessage()
		m.From.Address = `"from_desk@office"@` + domain
		if _, err := buildMessage(m, time.Now()); err != nil {
			t.Errorf("rejected valid sender domain %q: %v", domain, err)
		}
	}
}

func TestSMTPMailer_SendHonoursContext(t *testing.T) {
	mailer, _ := fakeSMTP(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()

	if err := mailer.Send(ctx, testMessage()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, want context.DeadlineExceeded", err)
	}
}

func TestManager(t *testing.T) {
	const fakeDriver Driver = "fake"
	m := NewManager(Config{})
	fake := mailerFunc(func(context.Context, *Message) error { return nil })

	if err := m.RegisterDriver(fakeDriver, fake); err != nil {
		t.Fatalf("RegisterDriver(%q) = %v", fakeDriver, err)
	}
	if err := m.RegisterDriver(fakeDriver, fake); err == nil {
		t.Error("expected duplicate driver error")
	}
	if err := m.SetDefaultDriver("missing"); !errors.Is(err, ErrMailerNotFound) {
		t.Errorf("SetDefaultDriver(missing) = %v, want ErrMailerNotFound", err)
	}
	if err := m.SetDefaultDriver(fakeDriver); err != nil {
		t.Fatalf("SetDefaultDriver(%q) = %v", fakeDriver, err)
	}
	if err := m.Send(t.Context(), testMessage()); err != nil {
		t.Error(err)
	}
}

func TestManager_RejectsNilDriver(t *testing.T) {
	const brokenDriver Driver = "broken"
	m := NewManager(Config{})
	if err := m.RegisterDriver(brokenDriver, nil); err == nil {
		t.Error("RegisterDriver accepted a nil mailer")
	}
	if err := m.SetDefaultDriver(brokenDriver); !errors.Is(err, ErrMailerNotFound) {
		t.Errorf("SetDefaultDriver(%s) = %v, want ErrMailerNotFound", brokenDriver, err)
	}
}

func TestManager_ZeroValue(t *testing.T) {
	var m Manager
	if _, err := m.Mailer(SMTP); !errors.Is(err, ErrMailerNotFound) {
		t.Errorf("Mailer(SMTP) = %v, want ErrMailerNotFound", err)
	}
	if err := m.Send(t.Context(), testMessage()); !errors.Is(err, ErrMailerNotFound) {
		t.Errorf("Send() = %v, want ErrMailerNotFound", err)
	}
	if err := m.SetDefaultDriver(SMTP); !errors.Is(err, ErrMailerNotFound) {
		t.Errorf("SetDefaultDriver(SMTP) = %v, want ErrMailerNotFound", err)
	}
	if err := m.RegisterDriver(SMTP, NewSMTPMailer(Config{})); err == nil {
		t.Error("RegisterDriver(SMTP) accepted an uninitialized manager")
	}
}

type mailerFunc func(context.Context, *Message) error

func (f mailerFunc) Send(ctx context.Context, m *Message) error { return f(ctx, m) }
