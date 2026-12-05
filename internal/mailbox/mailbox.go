// Package mailbox preserves SMTP mailbox syntax when parsing addresses.
package mailbox

import (
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"unicode/utf8"
)

const quotedLocalSuffix = `"@`
const quotedLocalPattern = `"(?:[^"\\]|\\.)*` + quotedLocalSuffix

const ipv6Tag = "IPv6"
const addressLiteralPrefix = "@["
const taggedIPv6Prefix = addressLiteralPrefix + ipv6Tag + ":"

var quotedLocal = regexp.MustCompile(quotedLocalPattern)
var leadingQuotedLocal = regexp.MustCompile(`^` + quotedLocalPattern)
var taggedIPv6Literal = regexp.MustCompile(`(?i)` + regexp.QuoteMeta(taggedIPv6Prefix) + `[^\[\]]+\]`)

// Valid reports whether address is a bare mailbox, without header syntax outside it.
func Valid(address string) bool {
	if strings.HasPrefix(address, `"`) {
		quotedPrefix := leadingQuotedLocal.FindString(address)
		if quotedPrefix == "" || !validQuotedLocal(strings.TrimSuffix(quotedPrefix[1:], quotedLocalSuffix)) {
			return false
		}
		// Go's parser unquotes the local part and rejects an empty one.
		address = "x@" + strings.TrimPrefix(address, quotedPrefix)
	}
	// Go's parser accepts IP literals without the SMTP IPv6 tag.
	local, literalSuffix, _ := strings.Cut(address, addressLiteralPrefix)
	if tag, untaggedSuffix, hasColon := strings.Cut(literalSuffix, ":"); hasColon && strings.EqualFold(tag, ipv6Tag) {
		if !strings.Contains(untaggedSuffix, ":") {
			return false
		}
		address = local + addressLiteralPrefix + untaggedSuffix
	}
	parsed, err := mail.ParseAddress(address)
	return err == nil && parsed.Address == address
}

// The quoted-local match guarantees an escaped byte follows each backslash.
func validQuotedLocal(local string) bool {
	if !utf8.ValidString(local) {
		return false
	}
	for i := 0; i < len(local); i++ {
		switch ch := local[i]; {
		case ch == '\\':
			i++
			escaped := local[i]
			if escaped < ' ' || escaped > '~' {
				return false
			}
		case ch < ' ' || ch == '\x7f':
			return false
		}
	}
	return true
}

// ParseAddress preserves SMTP mailbox syntax when parsing an optional display name.
func ParseAddress(value string) (*mail.Address, error) {
	parsed, err := parseAddressWithQuotedLocal(value)
	if err == nil {
		return parsed, nil
	}
	for _, span := range taggedIPv6Literal.FindAllStringIndex(value, -1) {
		start, end := span[0], span[1]
		taggedLiteral := value[start:end]
		untaggedLiteral := addressLiteralPrefix + taggedLiteral[len(taggedIPv6Prefix):]
		candidate, parseErr := parseAddressWithQuotedLocal(value[:start] + untaggedLiteral + value[end:])
		if parseErr != nil {
			continue
		}
		local, ok := strings.CutSuffix(candidate.Address, untaggedLiteral)
		if !ok {
			continue
		}
		restoredAddress := local + taggedLiteral
		if !Valid(restoredAddress) {
			continue
		}
		candidate.Address = restoredAddress
		return candidate, nil
	}
	return nil, err
}

func parseAddressWithQuotedLocal(value string) (*mail.Address, error) {
	parsed, err := mail.ParseAddress(value)
	const defaultProbePrefix = "quoted-local@"
	probePrefix := defaultProbePrefix
	if parsed != nil && strings.HasPrefix(parsed.Address, probePrefix) {
		probePrefix = "other-" + defaultProbePrefix
	}
	for offset := 0; offset < len(value); {
		span := quotedLocal.FindStringIndex(value[offset:])
		if span == nil {
			break
		}
		start, end := offset+span[0], offset+span[1]
		// A candidate can start at a display name's closing quote and overlap the local part.
		offset = start + 1
		// A quote can be in a name or comment. Only restore it if the probe became the local part.
		withProbe, probeErr := mail.ParseAddress(value[:start] + probePrefix + value[end:])
		if probeErr != nil {
			continue
		}
		domain, ok := strings.CutPrefix(withProbe.Address, probePrefix)
		if !ok {
			continue
		}
		restoredAddress := value[start:end] + domain
		if !Valid(restoredAddress) {
			return nil, fmt.Errorf("invalid address %q", restoredAddress)
		}
		withProbe.Address = restoredAddress
		return withProbe, nil
	}
	return parsed, err
}
