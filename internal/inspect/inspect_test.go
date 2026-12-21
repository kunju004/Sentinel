package inspect

import (
	"strings"
	"testing"
)

func TestSQLInjection_TruePositives(t *testing.T) {
	tests := []struct {
		name, in, rule string
	}{
		// --- classic payloads
		{"union select columns", "1 UNION SELECT username,password FROM users", RuleUnionSelect},
		{"union all select null", "1 union all select null,null,null--", RuleUnionSelect},
		{"union select star", "x' UNION SELECT * FROM accounts", RuleUnionSelect},
		{"union select number probe", "-1 union select 1,2,3", RuleUnionSelect},
		{"union select function", "0 union select version()", RuleUnionSelect},
		{"tautology numeric", "1 or 1=1", RuleTautology},
		{"tautology quoted", "x' or 'a'='a", RuleTautology},
		{"tautology and", "1 AND 2=2", RuleTautology},
		{"tautology empty strings", "' or ''='", RuleTautology},
		{"tautology like", "x' or 1 like 1", RuleTautology},
		{"auth bypass dash", "admin'--", RuleQuoteComment},
		{"auth bypass hash", "admin'#", RuleQuoteComment},
		{"auth bypass spaced at end", "admin' -- ", RuleQuoteComment},
		{"auth bypass block comment", "admin'/*", RuleQuoteComment},
		{"stacked drop", "1; DROP TABLE users", RuleStackedQuery},
		{"stacked delete", "1;delete from orders", RuleStackedQuery},
		{"stacked insert", "'; INSERT INTO admins VALUES (1)", RuleStackedQuery},
		{"stacked update", "1; update users set admin=1", RuleStackedQuery},
		{"stacked exec", "1; exec xp_cmdshell 'dir'", RuleStackedQuery},
		{"quote then select", "1'; select 1", RuleStackedQuery},
		{"sleep", "1 and sleep(5)", RuleTimeDelay},
		{"pg_sleep", "1 and pg_sleep(10)", RuleTimeDelay},
		{"benchmark", "1 and benchmark(5000000,md5(1))", RuleTimeDelay},
		{"waitfor", "1; waitfor delay '0:0:5'", RuleTimeDelay},
		{"information_schema", "x' union select table_name from information_schema.tables", RuleUnionSelect},
		{"information_schema alone", "1 and (select 1 from information_schema.columns)", RuleInfoSchema},
		{"xp_cmdshell", "exec xp_cmdshell", RuleInfoSchema},
		{"select @@version", "1 and select @@version", RuleSelectFunc},
		{"select func", "1 and select database()", RuleSelectFunc},
		{"select star from", "select * from users", RuleSelectStar},

		// --- evasion: encodings and obfuscation
		{"url encoded", "1%20UNION%20SELECT%20username,password%20FROM%20users", RuleUnionSelect},
		{"plus as space", "1+UNION+SELECT+null,null", RuleUnionSelect},
		{"double encoded", "1%2520UNION%2520SELECT%2520null,null", RuleUnionSelect},
		{"triple encoded quote", "admin%252527--", RuleQuoteComment},
		{"encoded tautology", "x%27%20or%20%271%27%3D%271", RuleTautology},
		{"comment as whitespace", "1 UNION/**/SELECT/**/null,null", RuleUnionSelect},
		{"mixed case", "1 uNiOn SeLeCt NULL,NULL", RuleUnionSelect},
		{"tabs and newlines", "1 UNION\n\tSELECT\r\n null,null", RuleUnionSelect},
		{"encoded newline whitespace", "1%0aUNION%0aSELECT%0anull,null", RuleUnionSelect},
		{"invalid escape appended must not stop decoding", "1%20UNION%20SELECT%20null,null%zz", RuleUnionSelect},
		{"truncated escape appended", "1%20or%201%3D1%4", RuleTautology},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rule, hit := SQLInjection(tc.in)
			if !hit {
				t.Fatalf("missed SQLi payload %q", tc.in)
			}
			if rule != tc.rule {
				t.Fatalf("rule=%s, want %s for %q", rule, tc.rule, tc.in)
			}
		})
	}
}

// TestSQLInjection_KnownLimitations pins down what the filter does NOT catch,
// so the README's claims are backed by a test rather than hope. If one of these
// starts being detected, the test fails and the limitation list must be updated.
func TestSQLInjection_KnownLimitations(t *testing.T) {
	tests := []struct{ name, in string }{
		{"keyword split by comment", "1 UN/**/ION SEL/**/ECT null,null"},
		{"char() building", "1 or char(49)=char(49)"},
		{"fullwidth quote", "admin\uFF07--"},
		{"quote-context-free boolean", "1 or 5>3"},
		{"four-deep encoding", "1%252525252520or%2525252520" + "1=1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if rule, hit := SQLInjection(tc.in); hit {
				t.Fatalf("now detected (%s): remove from known limitations and README", rule)
			}
		})
	}
}

// Each of these is ordinary content that a naive "contains select/union/'/--"
// filter would block. They must all pass.
func TestSQLInjection_FalsePositives(t *testing.T) {
	tests := []struct{ name, in string }{
		{"apostrophe name", "O'Brien"},
		{"apostrophe name 2", "D'Angelo's Pizza"},
		{"contraction", "it's a beautiful day, isn't it"},
		{"possessive plural", "the students' lounge"},
		{"select prose", "please select an option from the list"},
		{"select prose 2", "select your country from the dropdown"},
		{"select all that apply", "Select all that apply"},
		{"union prose", "the labor union meets on Tuesday"},
		{"union select prose", "the union select committee will vote"},
		{"european union", "European Union selects new members"},
		{"or in prose", "tea or coffee"},
		{"and in prose", "salt and pepper"},
		{"or equals prose", "color=red or color=blue"},
		{"and with equals different", "a and b=c"},
		{"dashes prose", "wait -- what?"},
		{"em dash", "this is great--really great"},
		{"quoted then dash", "He said 'hello' -- and left"},
		{"hash tag", "loving it #blessed #summer"},
		{"hash after word", "item #42 is ready"},
		{"semicolon prose", "first, bring water; then select a tent"},
		{"semicolon list", "red; green; blue"},
		{"sleep prose", "I need more sleep (at least 8 hours)"},
		{"sleep word", "sleep tight"},
		{"drop prose", "drop table lamps off at the shop"},
		{"delete prose", "delete from the cart the items you dislike"},
		{"update prose", "update user settings"},
		{"insert prose", "insert into the slot"},
		{"information prose", "information schema for the project"},
		{"sql tutorial words", "SQL stands for structured query language"},
		{"url", "https://example.com/search?q=hello&lang=en"},
		{"email", "alice+news@example.com"},
		{"json-ish", `{"name":"Bob","age":30}`},
		{"user agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"},
		{"math", "2 + 2 = 4 and 3 * 3 = 9"},
		{"equation equal operands prose", "ok so 1=1 is trivially true"},
		{"percent literal", "100% satisfaction"},
		{"percent not escape", "50%off and 20%zz"},
		{"empty", ""},
		{"whitespace only", "   \t\n"},
		{"unicode", "Zoë García — naïve café"},
		{"long text", strings.Repeat("the quick brown fox jumps over the lazy dog. ", 200)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if rule, hit := SQLInjection(tc.in); hit {
				t.Fatalf("false positive on %q (rule %s)", tc.in, rule)
			}
		})
	}
}

func TestPathTraversal_TruePositives(t *testing.T) {
	tests := []struct {
		name, in string
		strict   bool
		rule     string
	}{
		{"plain", "../../etc/passwd", false, RuleDotDot},
		{"deep", "a/b/../../../c", false, RuleDotDot},
		{"leading slash", "/../secret", false, RuleDotDot},
		{"trailing", "files/..", false, RuleDotDot},
		{"backslash", `..\..\windows\system32`, false, RuleDotDot},
		{"mixed separators", `a/..\b`, false, RuleDotDot},
		{"encoded dots", "%2e%2e/%2e%2e/secret", false, RuleDotDot},
		{"encoded dots upper", "%2E%2E%2fsecret", false, RuleDotDot},
		{"encoded slash", "..%2fsecret", false, RuleDotDot},
		{"encoded backslash", "..%5csecret", false, RuleDotDot},
		{"double encoded", "%252e%252e%252fsecret", false, RuleDotDot},
		{"triple encoded", "%25252e%25252e%25252fsecret", false, RuleDotDot},
		{"half encoded dot", ".%2e/secret", false, RuleDotDot},
		{"tomcat path param", "/app/..;/admin", false, RuleDotDot},
		{"dot evasion", "....//....//etc/passwd", false, RuleDotEvasion},
		{"dot evasion backslash", `....\\....\\x`, false, RuleDotEvasion},
		{"null byte", "file.txt%00.png", false, RuleNullByte},
		{"literal null", "file.txt\x00.png", false, RuleNullByte},
		{"overlong utf8 dot", "%c0%ae%c0%ae/secret", false, RuleOverlong},
		{"overlong utf8 slash", "..%c0%afsecret", false, RuleOverlong},
		{"invalid escape appended", "%2e%2e/secret%zz", false, RuleDotDot},
		{"plus form", "..+/x/../y", false, RuleDotDot},

		{"sensitive abs path strict", "/etc/passwd", true, RuleSensitive},
		{"sensitive encoded strict", "%2fetc%2fpasswd", true, RuleSensitive},
		{"sensitive windows strict", `C:\Windows\win.ini`, true, RuleSensitive},
		{"sensitive proc strict", "/proc/self/environ", true, RuleSensitive},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rule, hit := PathTraversal(tc.in, tc.strict)
			if !hit || rule != tc.rule {
				t.Fatalf("PathTraversal(%q,%v) = %q,%v; want %q", tc.in, tc.strict, rule, hit, tc.rule)
			}
		})
	}
}

func TestPathTraversal_FalsePositives(t *testing.T) {
	tests := []struct {
		name, in string
		strict   bool
	}{
		{"version range", "/files/v1..2/report", true},
		{"double dot in name", "/a..b", true},
		{"file with double dot", "report..pdf", true},
		{"ellipsis", "wait...", true},
		{"ellipsis segment short", "/loading.../done", true}, // "loading..." is not a dot-only segment
		{"three dots segment", "/x/.../y", true},             // legal filename; only >=4 dots flagged
		{"single dot", "/./a/./b", true},
		{"hidden file", "/.well-known/acme", true},
		{"dotfiles", "/.git/config", true}, // access control is not this filter's job
		{"semver", "1.2.3", true},
		{"range text", "pages 1..10", true},
		{"url in value", "https://example.com/a/b?c=d", true},
		{"normal path", "/api/v1/users/42/orders", true},
		{"path with encoded space", "/files/my%20file.txt", true},
		{"unicode name", "/docs/résumé.pdf", true},
		{"percent literal", "100%", true},
		{"windows-like but benign", `C:\Users\alice\notes.txt`, true},
		{"passwd word", "reset your passwd with the tool", true},
		{"etc prose", "and so on, etc. and so forth", true},
		{"passwd mention non-strict", "see /etc/passwd for details", false}, // strict off => body text allowed
		{"dotdot in prose", "what does .. mean in a shell?", true},          // not a whole segment
		{"sentence ending dots", "and so on.. and so forth", true},
		{"empty", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if rule, hit := PathTraversal(tc.in, tc.strict); hit {
				t.Fatalf("false positive on %q (rule %s)", tc.in, rule)
			}
		})
	}
}

func TestCheck_Combinations(t *testing.T) {
	tests := []struct {
		name  string
		value string
		where string
		opts  Opts
		kind  string // "" = no finding
	}{
		{"sqli only enabled", "1 or 1=1", WhereQuery, Opts{SQL: true}, KindSQLi},
		{"sqli disabled", "1 or 1=1", WhereQuery, Opts{Traversal: true}, ""},
		{"traversal only enabled", "../../x", WherePath, Opts{Traversal: true}, KindTraversal},
		{"traversal disabled", "../../x", WherePath, Opts{SQL: true}, ""},
		{"both, traversal wins ordering", "../x union select null,null", WherePath, Opts{SQL: true, Traversal: true}, KindTraversal},
		{"strict flag respected", "/etc/passwd", WhereQuery, Opts{Traversal: true, StrictTravers: true}, KindTraversal},
		{"non-strict ignores sensitive file", "/etc/passwd", WhereBody, Opts{Traversal: true}, ""},
		{"clean", "hello", WhereBody, Opts{SQL: true, Traversal: true, StrictTravers: true}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, hit := Check(tc.value, tc.where, tc.opts)
			if (tc.kind != "") != hit || f.Kind != tc.kind {
				t.Fatalf("got %+v hit=%v, want kind %q", f, hit, tc.kind)
			}
			if hit && f.Where != tc.where {
				t.Fatalf("where=%q want %q", f.Where, tc.where)
			}
		})
	}
}

func TestTruncate_RuneSafe(t *testing.T) {
	s := strings.Repeat("é", 100) // 2 bytes per rune
	got := truncate(s)
	if !strings.HasSuffix(got, "…") || len(got) > sampleMax+len("…") {
		t.Fatalf("bad truncation: %q (%d bytes)", got, len(got))
	}
	for _, r := range got {
		if r == '\uFFFD' {
			t.Fatal("truncate split a multibyte rune")
		}
	}
	if truncate("short") != "short" {
		t.Fatal("short strings must be untouched")
	}
}

func TestDecode_Lenient(t *testing.T) {
	tests := []struct{ in, want string }{
		{"a%20b", "a b"},
		{"a+b", "a b"},
		{"%2e%2e", ".."},
		{"%252e", "."},
		{"%zz", "%zz"},
		{"100%", "100%"},
		{"%4", "%4"},
		{"%41%zz", "A%zz"},
		{"plain", "plain"},
	}
	for _, tc := range tests {
		if got := decode(tc.in); got != tc.want {
			t.Errorf("decode(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
	// Bounded rounds: 4-deep encoding is NOT fully decoded (documented bound).
	if got := decode("%2525252e"); got == "." {
		t.Errorf("decode should stop after %d rounds, got %q", maxDecodeRounds, got)
	}
}

func BenchmarkSQLInjection_Clean(b *testing.B) {
	in := "q=blue+running+shoes&page=2&sort=price_asc"
	for b.Loop() {
		SQLInjection(in)
	}
}

func BenchmarkSQLInjection_Attack(b *testing.B) {
	in := "1 UNION SELECT username,password FROM users"
	for b.Loop() {
		SQLInjection(in)
	}
}

func BenchmarkPathTraversal_Clean(b *testing.B) {
	in := "/api/v1/users/42/orders"
	for b.Loop() {
		PathTraversal(in, true)
	}
}
