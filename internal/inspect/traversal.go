package inspect

import "strings"

var sensitiveFragments = []string{
	"/etc/passwd", "/etc/shadow", "/etc/hosts", "/proc/self/",
	"\\windows\\win.ini", "c:\\windows", "c:/windows", "/windows/win.ini", "boot.ini",
}

// overlong UTF-8 encodings of '.', '/' and '\' that some decoders normalize
// back to the ASCII character. Checked on the raw (pre-decode) lowercase text.
var overlongFragments = []string{"%c0%ae", "%c0%af", "%c1%9c", "%c1%1c", "%e0%80%ae", "%c0%2f", "%c0%5c"}

// PathTraversal reports whether s tries to climb out of a directory.
//
// It decodes first (so %2e%2e, %252e%252e and "..%2f" are all caught), then
// splits on both '/' and '\' and examines each *segment*. Segment-wise
// comparison is the key false-positive control: "v1..2", "a..b", "wait..." and
// "report..pdf" contain ".." but no segment IS "..".
//
// strict additionally flags well-known sensitive file paths (/etc/passwd,
// win.ini...). Use strict for URL paths and query values, where such a string
// is almost never legitimate; leave it off for free-text request bodies.
func PathTraversal(s string, strict bool) (rule string, hit bool) {
	raw := strings.ToLower(s)
	for _, o := range overlongFragments {
		if strings.Contains(raw, o) {
			return RuleOverlong, true
		}
	}

	d := decode(s)
	if strings.ContainsRune(d, 0) {
		return RuleNullByte, true
	}
	for _, seg := range strings.FieldsFunc(d, func(r rune) bool { return r == '/' || r == '\\' }) {
		// "..;/" (Tomcat/Spring path-parameter trick): ignore ";params".
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			seg = seg[:i]
		}
		seg = strings.TrimSpace(seg)
		switch {
		case seg == "..":
			return RuleDotDot, true
		case len(seg) >= 4 && strings.Trim(seg, ".") == "":
			// "....//" survives a naive single-pass strip of "../" and
			// becomes "../" afterwards.
			return RuleDotEvasion, true
		}
	}
	if strict {
		low := strings.ToLower(d)
		for _, f := range sensitiveFragments {
			if strings.Contains(low, f) {
				return RuleSensitive, true
			}
		}
	}
	return "", false
}
