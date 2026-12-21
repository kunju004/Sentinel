// Package inspect contains the request-inspection detectors.
//
// IMPORTANT: these are heuristic, signature-style filters. They are a cheap
// first line of defence and a source of useful signals, NOT a substitute for
// parameterized queries and path canonicalization in the application. They
// are designed to favour precision (few false positives) over recall: every
// SQL rule requires SQL *structure* (e.g. "union select <column list>"), never
// a bare keyword, so ordinary prose containing the words "select", "union" or
// an apostrophe passes.
package inspect

import (
	"regexp"
	"strings"
)

// Rule names are a small closed set so they are safe as Prometheus labels.
const (
	RuleUnionSelect  = "union_select"
	RuleTautology    = "tautology"
	RuleQuoteComment = "quote_comment"
	RuleStackedQuery = "stacked_query"
	RuleTimeDelay    = "time_delay"
	RuleInfoSchema   = "info_schema"
	RuleSelectFunc   = "select_function"
	RuleSelectStar   = "select_star_from"
	RuleDotDot       = "dotdot_segment"
	RuleDotEvasion   = "dot_evasion"
	RuleNullByte     = "null_byte"
	RuleOverlong     = "overlong_utf8"
	RuleSensitive    = "sensitive_file"
)

type sqlRule struct {
	name string
	// any is a cheap prefilter: the regex only runs if the normalized input
	// contains at least one of these substrings. Every pattern below needs one
	// of its tokens to match at all, so this never changes results; it only
	// skips regex work for the (overwhelmingly common) clean request.
	any []string
	re  *regexp.Regexp
	// confirm, if set, must also approve a match (used where RE2 lacks
	// backreferences, e.g. "both sides of = are identical").
	confirm func(m []string) bool
}

// All patterns run on normalized input: URL-decoded (up to 3 rounds),
// comments replaced by a space, whitespace collapsed, lowercased.
var sqlRules = []sqlRule{
	{name: RuleUnionSelect, any: []string{"union"}, re: regexp.MustCompile(
		`\bunion(?:\s+(?:all|distinct))?\s+select\s+(?:null\b|\d|@@|\*|['"` + "`" + `(]|[\w.]+\s*(?:\(|,|\s+from\b))`)},

	// "or 1=1", "and 'a'='a'": a boolean connective followed by a comparison
	// whose two operands are identical.
	{name: RuleTautology, any: []string{"or ", "and "},
		re:      regexp.MustCompile(`\b(?:or|and)\s+['"]?(\w+)['"]?\s*(?:=|like)\s*['"]?(\w+)`),
		confirm: func(m []string) bool { return m[1] == m[2] }},
	// "' or ''='" - the final quote is the application's own closing quote,
	// so the right-hand side is a single quote, not an empty-string pair.
	{name: RuleTautology, any: []string{"or ", "and "}, re: regexp.MustCompile(`\b(?:or|and)\s+(?:''|"")\s*=\s*['"]`)},

	// A word immediately followed by a quote and a comment: the classic
	// "admin'--" that truncates the rest of a query. Requiring the word
	// directly before the quote avoids prose like  'hello' -- she said.
	{name: RuleQuoteComment, any: []string{`'`, `"`}, re: regexp.MustCompile(`\w['"](?:--|#|/\*|\s+(?:--|#)\s*$)`)},

	// A second statement with real statement structure after a semicolon.
	{name: RuleStackedQuery, any: []string{";"}, re: regexp.MustCompile(
		`;\s*(?:drop\s+(?:table|database)\b|truncate\s+table\b|delete\s+from\b|insert\s+into\b|update\s+\w+\s+set\b|alter\s+table\b|exec(?:ute)?\s*[\w(]|shutdown\b)` +
			`|['")\d]\s*;\s*select\b`)},

	{name: RuleTimeDelay, any: []string{"sleep", "benchmark", "waitfor"}, re: regexp.MustCompile(
		`\b(?:pg_)?sleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(\s*\d+\s*,|\bwaitfor\s+delay\s+['"]`)},

	{name: RuleInfoSchema, any: []string{"information_schema", "xp_cmdshell"}, re: regexp.MustCompile(
		`\binformation_schema\s*\.\s*(?:tables|columns|schemata)\b|\bxp_cmdshell\b`)},

	// select <function>( ...  or  select @@version. Bare "select user" is
	// English; "select user(" is SQL.
	{name: RuleSelectFunc, any: []string{"select"}, re: regexp.MustCompile(
		`\bselect\s+(?:@@\w+|(?:version|user|database|current_user|session_user|group_concat|concat|concat_ws|char|ascii|substring|substr|extractvalue|updatexml|load_file|sleep|benchmark|pg_sleep|count)\s*\()`)},

	{name: RuleSelectStar, any: []string{"select"}, re: regexp.MustCompile(`\bselect\s+\*\s+from\s+\w+`)},
}

var (
	commentRE = regexp.MustCompile(`(?s)/\*.*?\*/`)
)

// normalizeSQL prepares a value for SQL signature matching.
func normalizeSQL(s string) string {
	s = decode(s)
	if strings.Contains(s, "/*") {
		s = commentRE.ReplaceAllString(s, " ") // defeats  UN/**/ION/**/SELECT
	}
	s = strings.ToLower(s)
	return strings.Join(strings.Fields(s), " ") // collapses tabs, newlines, runs of spaces
}

// SQLInjection reports whether s contains an SQL-injection signature and, if
// so, which rule fired.
func SQLInjection(s string) (rule string, hit bool) {
	n := normalizeSQL(s)
	if n == "" {
		return "", false
	}
	for _, r := range sqlRules {
		if !containsAny(n, r.any) {
			continue
		}
		if r.confirm == nil {
			if r.re.MatchString(n) {
				return r.name, true
			}
			continue
		}
		for _, m := range r.re.FindAllStringSubmatch(n, -1) {
			if r.confirm(m) {
				return r.name, true
			}
		}
	}
	return "", false
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
