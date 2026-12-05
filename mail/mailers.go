package mail

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"maps"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/gelozr/himo/internal/mailbox"
	"github.com/google/uuid"
)

// SMTPMailer sends mail through an SMTP server.
type SMTPMailer struct {
	Host          string
	Port          int
	Username      string
	Password      string
	SkipTLSVerify bool
}

// NewSMTPMailer creates an SMTPMailer from the Mail* fields of cfg.
func NewSMTPMailer(cfg Config) *SMTPMailer {
	return &SMTPMailer{
		Host:          cfg.MailHost,
		Port:          cfg.MailPort,
		Username:      cfg.MailUser,
		Password:      cfg.MailPass,
		SkipTLSVerify: cfg.MailSkipTLSVerify,
	}
}

// Send delivers the message. Cancelling ctx aborts the SMTP exchange.
// Port 465 uses implicit TLS; other ports upgrade with STARTTLS when the server offers it.
// STARTTLS is opportunistic, as in net/smtp.SendMail: without it, mail goes out unencrypted,
// but credentials are never sent (smtp.PlainAuth refuses plaintext except to localhost).
// Authentication is skipped when Username is empty.
func (s *SMTPMailer) Send(ctx context.Context, m *Message) error {
	messageData, err := buildMessage(m, time.Now())
	if err != nil {
		return err
	}
	if s.Host == "" {
		return errors.New("SMTP host is required")
	}

	address := net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	// Closing the connection unblocks whatever SMTP command is in flight when ctx ends.
	stopClosingOnCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClosingOnCancel()

	if deliveryErr := s.deliver(conn, m, messageData); deliveryErr != nil {
		return cmp.Or(ctx.Err(), deliveryErr)
	}
	return nil
}

func (s *SMTPMailer) deliver(conn net.Conn, m *Message, messageData []byte) error {
	implicitTLS := s.Port == 465
	tlsCfg := &tls.Config{
		ServerName:         s.Host,
		InsecureSkipVerify: s.SkipTLSVerify, //nolint:gosec // opt-in through Config.MailSkipTLSVerify, for local test servers
	}

	if implicitTLS {
		conn = tls.Client(conn, tlsCfg)
	}

	client, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp new client: %w", err)
	}
	defer func() { _ = client.Close() }()

	if !implicitTLS {
		if advertised, _ := client.Extension("STARTTLS"); advertised {
			if err := client.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("start tls: %w", err)
			}
		}
	}

	if s.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", s.Username, s.Password, s.Host)); err != nil {
			return fmt.Errorf("client auth: %w", err)
		}
	}
	if err := checkSMTPUTF8(client, m); err != nil {
		return err
	}
	if err := client.Mail(m.From.Address); err != nil {
		return fmt.Errorf("client mail: %w", err)
	}
	for _, recipient := range m.To {
		if err := client.Rcpt(recipient.Address); err != nil {
			return fmt.Errorf("client rcpt: %s: %w", recipient.Address, err)
		}
	}

	dataWriter, err := client.Data()
	if err != nil {
		return fmt.Errorf("client data: %w", err)
	}
	if _, err := dataWriter.Write(messageData); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := dataWriter.Close(); err != nil {
		return fmt.Errorf("writer close: %w", err)
	}

	// The server has accepted the message at this point; a failed QUIT doesn't un-send it.
	_ = client.Quit()
	return nil
}

func checkSMTPUTF8(client *smtp.Client, m *Message) error {
	if advertised, _ := client.Extension("SMTPUTF8"); advertised {
		return nil
	}
	requiresSMTPUTF8 := func(a Address) bool {
		return strings.ContainsFunc(a.Address, func(r rune) bool { return r > unicode.MaxASCII })
	}
	if requiresSMTPUTF8(m.From) || slices.ContainsFunc(m.To, requiresSMTPUTF8) {
		return errors.New("SMTP server does not advertise SMTPUTF8 required by an envelope address")
	}
	return nil
}

const maxHeaderLineBytes = 998

// buildMessage renders m as a MIME multipart/alternative message.
func buildMessage(m *Message, now time.Time) ([]byte, error) {
	if err := validateMessage(m); err != nil {
		return nil, err
	}

	body, contentType, err := buildBody(m)
	if err != nil {
		return nil, err
	}

	formattedRecipients := make([]string, len(m.To))
	for i, recipient := range m.To {
		formattedRecipients[i] = formatAddress(recipient)
	}
	domain := addressDomain(m.From.Address)

	var (
		message         bytes.Buffer
		oversizedHeader string
	)
	writeHeader := func(name, value string) {
		if oversizedHeader != "" {
			return
		}
		line := name + ": " + value
		if name == "Subject" {
			if encoded := mime.QEncoding.Encode("utf-8", value); encoded != value {
				line = name + ": " + foldEncodedWords(encoded)
			} else if len(line) > maxHeaderLineBytes {
				line = foldSubject(line)
			}
		}
		for physicalLine := range strings.SplitSeq(line, "\r\n") {
			if len(physicalLine) > maxHeaderLineBytes {
				oversizedHeader = name
				return
			}
		}
		message.WriteString(line)
		message.WriteString("\r\n")
	}
	writeHeader("MIME-Version", "1.0")
	writeHeader("Date", now.Format(time.RFC1123Z))
	writeHeader("Message-ID", fmt.Sprintf("<%d.%s@%s>", now.UnixNano(), uuid.NewString(), domain))
	writeHeader("Subject", m.Subject)
	writeHeader("From", formatAddress(m.From))
	writeHeader("To", strings.Join(formattedRecipients, ",\r\n "))
	for _, name := range slices.Sorted(maps.Keys(m.Headers)) {
		encoded := mime.QEncoding.Encode("utf-8", m.Headers[name])
		writeHeader(textproto.CanonicalMIMEHeaderKey(name), foldEncodedWords(encoded))
	}
	writeHeader("Content-Type", contentType)
	if oversizedHeader != "" {
		return nil, fmt.Errorf("header %s is longer than %d characters", oversizedHeader, maxHeaderLineBytes)
	}
	message.WriteString("\r\n")
	message.Write(body)

	return message.Bytes(), nil
}

// validateMessage rejects messages that can't be sent, and addresses or
// header values that could inject extra headers.
func validateMessage(m *Message) error {
	if m == nil {
		return errors.New("message is nil")
	}
	if err := checkAddress(m.From); err != nil {
		return fmt.Errorf("from: %w", err)
	}
	if len(m.To) == 0 {
		return errors.New("no recipients")
	}
	for _, a := range m.To {
		if err := checkAddress(a); err != nil {
			return fmt.Errorf("to: %w", err)
		}
	}
	if hasNewline(m.Subject) {
		return errors.New("subject contains a newline")
	}
	if m.Text == "" && m.HTML == "" {
		return errors.New("empty body")
	}
	for name, value := range m.Headers {
		if !isFieldName(name) || hasNewline(value) {
			return fmt.Errorf("invalid header %q", name)
		}
		if reservedHeaders[textproto.CanonicalMIMEHeaderKey(name)] {
			return fmt.Errorf("header %q is reserved by the mailer", name)
		}
	}
	return nil
}

// buildBody writes the quoted-printable parts and returns the body and its Content-Type.
func buildBody(m *Message) ([]byte, string, error) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, bodyPart := range []struct{ mediaType, content string }{
		{"text/plain", m.Text},
		{"text/html", m.HTML},
	} {
		if bodyPart.content == "" {
			continue
		}
		part, err := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {bodyPart.mediaType + `; charset="UTF-8"`},
			"Content-Transfer-Encoding": {"quoted-printable"},
			"Content-Disposition":       {"inline"},
		})
		if err != nil {
			return nil, "", err
		}
		encoder := quotedprintable.NewWriter(part)
		if _, err := encoder.Write([]byte(bodyPart.content)); err != nil {
			return nil, "", err
		}
		if err := encoder.Close(); err != nil {
			return nil, "", err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, "", err
	}

	return body.Bytes(), "multipart/alternative; boundary=" + mw.Boundary(), nil
}

// These headers can conflict with the generated message or its SMTP recipients.
// Cc and Bcc are included because the mailer only delivers to To, so those addresses would never get the mail.
var reservedHeaders = map[string]bool{
	"Mime-Version": true, "Date": true, "Message-Id": true, "Subject": true,
	"From": true, "To": true, "Content-Type": true, "Cc": true, "Bcc": true,
	"Content-Transfer-Encoding": true, // The multipart body uses the default 7bit encoding.
}

// SMTPUTF8 can carry Unicode domain labels, so this checks only ASCII syntax.
var invalidSMTPDomainLabel = regexp.MustCompile(`^-|-$|[^a-zA-Z0-9\x{80}-\x{10FFFF}-]`)

func checkAddress(a Address) error {
	if hasNewline(a.Name) || hasNewline(a.Address) {
		return fmt.Errorf("address %q contains a newline", a.Address)
	}
	if !mailbox.Valid(a.Address) {
		return fmt.Errorf("invalid address %q", a.Address)
	}
	domain := addressDomain(a.Address)
	if literal, ok := strings.CutPrefix(domain, "["); ok {
		if tag, _, hasColon := strings.Cut(literal, ":"); hasColon && !strings.EqualFold(tag, "IPv6") {
			return fmt.Errorf("invalid address %q: IPv6 literal requires an IPv6: tag", a.Address)
		}
		return nil
	}
	for label := range strings.SplitSeq(domain, ".") {
		if invalidSMTPDomainLabel.MatchString(label) {
			return fmt.Errorf("invalid address %q: invalid SMTP domain label %q", a.Address, label)
		}
	}
	return nil
}

func addressDomain(address string) string {
	return address[strings.LastIndexByte(address, '@')+1:]
}

func formatAddress(a Address) string {
	if a.Name == "" {
		return "<" + a.Address + ">"
	}
	// Let net/mail format the display name without re-quoting the validated mailbox.
	const placeholder = "x@example.com"
	name := strings.TrimSuffix((&mail.Address{Name: a.Name, Address: placeholder}).String(), "<"+placeholder+">")
	if strings.HasPrefix(name, "=?") {
		name = foldEncodedWords(name)
	}
	return name + "<" + a.Address + ">"
}

func foldEncodedWords(v string) string {
	return strings.ReplaceAll(v, " =?", "\r\n =?")
}

func foldSubject(line string) string {
	var folded strings.Builder
	// Subject whitespace can be folded before text, but its trailing spaces cannot.
	content := strings.TrimRight(line, " \t")
	trailing := line[len(content):]
	maxContentLength := maxHeaderLineBytes - len(trailing)
	for len(content) > maxContentLength {
		lastWhitespace := strings.LastIndexAny(content[:min(len(content), maxHeaderLineBytes+1)], " \t")
		physicalLine := strings.TrimRight(content[:lastWhitespace+1], " \t")
		if physicalLine == "" {
			break
		}
		folded.WriteString(physicalLine)
		folded.WriteString("\r\n")
		content = content[len(physicalLine):]
	}
	if folded.Len() == 0 {
		return line
	}
	folded.WriteString(content)
	folded.WriteString(trailing)
	return folded.String()
}

// isFieldName reports whether k is a valid header name: printable ASCII except ':' (RFC 5322 section 3.6.8).
func isFieldName(k string) bool {
	return k != "" && !strings.ContainsFunc(k, func(c rune) bool {
		return c <= ' ' || c > '~' || c == ':'
	})
}

func hasNewline(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}
