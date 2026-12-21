package inspect

import "strings"

// unescape decodes %XX sequences and '+', leaving malformed escapes ("%zz",
// a trailing "%4") untouched. It is deliberately lenient: net/url.QueryUnescape
// fails on the whole string if ANY escape is invalid, which would let an
// attacker append "%zz" to stop decoding of the payload before it.
func unescape(s string) (out string, changed bool) {
	if !strings.ContainsAny(s, "%+") {
		return s, false
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+':
			b.WriteByte(' ')
			changed = true
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			changed = true
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), changed
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// maxDecodeRounds bounds iterative decoding. Three rounds catch double and
// triple encoding ("%252e" -> "%2e" -> "."); more is not meaningful for real
// attacks and unbounded looping would be a CPU lever for attackers.
const maxDecodeRounds = 3

// decode repeatedly URL-decodes until the string stops changing.
func decode(s string) string {
	for range maxDecodeRounds {
		d, changed := unescape(s)
		if !changed {
			break
		}
		s = d
	}
	return s
}
