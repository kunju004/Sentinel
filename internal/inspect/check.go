package inspect

// Locations a value can come from. A closed set, safe as a metrics label.
const (
	WherePath   = "path"
	WhereQuery  = "query"
	WhereBody   = "body"
	WhereHeader = "header"
)

// Kinds of detector, also used as metric labels.
const (
	KindSQLi      = "sqli"
	KindTraversal = "path_traversal"
)

// Opts selects which detectors run on a value.
type Opts struct {
	SQL           bool
	Traversal     bool
	StrictTravers bool // include sensitive-file fragments (path/query only)
}

// Finding describes a detection.
type Finding struct {
	Kind   string // KindSQLi | KindTraversal
	Rule   string
	Where  string
	Sample string // truncated copy of the offending value, for logs
}

const sampleMax = 80

// Check runs the enabled detectors over one value.
func Check(value, where string, o Opts) (Finding, bool) {
	if o.Traversal {
		if rule, ok := PathTraversal(value, o.StrictTravers); ok {
			return Finding{KindTraversal, rule, where, truncate(value)}, true
		}
	}
	if o.SQL {
		if rule, ok := SQLInjection(value); ok {
			return Finding{KindSQLi, rule, where, truncate(value)}, true
		}
	}
	return Finding{}, false
}

func truncate(s string) string {
	if len(s) <= sampleMax {
		return s
	}
	// Cut on a rune boundary so the log line stays valid UTF-8.
	cut := sampleMax
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }
