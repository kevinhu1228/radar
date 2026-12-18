package main

import (
	"strings"
	"testing"
)

func TestConvert(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule rule
		want []string // substrings of the generated literal
	}{
		{
			name: "word boundary and end replaced",
			rule: rule{ID: "a", Regex: `\b(pul-[a-f0-9]{40})(?:[\x60'"\s;]|\\[nr]|$)`, Keywords: []string{"pul-"}},
			want: []string{"`(?-i:^|\\W|\\\\[nrt]|\\\\u00(?:26|3[ceCE])|(?:\\x1b|\\\\u001[bB])\\[[0-9;:]*m)(pul-[a-f0-9]{40})`),", `literals: []string{"pul-"}`, "wholeToken: true"},
		},
		{
			name: "a case-insensitive token starting with an escape letter in upper case",
			rule: rule{ID: "u", Regex: `(?i)\b(Tok_[a-z0-9]{20})`, Keywords: []string{"tok_"}},
			want: []string{"`(?i)(?-i:^|[^\\w\\\\]|"},
		},
		{
			name: "a token starting with an escape letter: never after a backslash",
			rule: rule{ID: "t", Regex: `\b(tk-us-[a-f0-9]{40})`, Keywords: []string{"tk-us-"}},
			want: []string{"`(?-i:^|[^\\w\\\\]|"},
		},
		{
			name: "no group: the whole rule is the token",
			rule: rule{ID: "b", Regex: `shpat_[a-fA-F0-9]{32}`, Keywords: []string{"shpat_"}},
			want: []string{"(shpat_[a-fA-F0-9]{32})`),"},
		},
		{
			name: "inner groups stop capturing",
			rule: rule{ID: "c", Regex: `\b((HRKU-AA[0-9a-zA-Z_-]{58}))(?:[\x60'"\s;]|\\[nr]|$)`, Keywords: []string{"hrku-aa"}},
			want: []string{"((?:HRKU-AA[0-9a-zA-Z_-]{58}))"},
		},
		{
			name: "a two-byte prefix is a case-sensitive literal",
			rule: rule{ID: "t", Regex: `SK[0-9a-fA-F]{32}`, Keywords: []string{"sk"}},
			want: []string{`literals: []string{"SK"}`},
		},
		{
			name: "a capture that is part of the token: the whole token instead",
			rule: rule{ID: "o", Regex: `dapi[a-f0-9]{32}(-\d)?`, Keywords: []string{"dapi"}},
			want: []string{"(dapi[a-f0-9]{32}(?:-\\d)?)`),"},
		},
		{
			name: "Sentry's end check",
			rule: rule{ID: "s", Regex: `\bsntrys_eyJ[a-z]{10}(?:[^a-zA-Z0-9+/]|\z)`, Keywords: []string{"sntrys_"}},
			want: []string{"(sntrys_eyJ[a-z]{10})`),"},
		},
		{
			name: "an override for a fixed start",
			rule: rule{ID: "aws-amazon-bedrock-api-key-short-lived", Regex: `bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t`, Keywords: []string{"bedrock-api-key-"}},
			want: []string{"(bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9+/]+={0,2})`),"},
		},
		{
			name: "Kubernetes names allowed",
			rule: rule{ID: "gitlab-kubernetes-agent-token", Regex: `glagent-[0-9a-zA-Z_\-]{50}`, Keywords: []string{"glagent-"}},
			want: []string{"allow: []*regexp.Regexp{regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+){2,}$`)"},
		},
		{
			name: "case-insensitive rule: its prefix lower-cased, not its keyword",
			rule: rule{ID: "e", Regex: `(?i)xoxe.xox[bp]-\d-[A-Z0-9]{163,166}`, Keywords: []string{"xoxe.xoxb-", "xoxe.xoxp-"}},
			want: []string{"`(?i)(?-i:^|", `foldLiterals: []string{"xoxe"}`},
		},
		{
			name: "keywords holding another are dropped; allowlists come along",
			rule: rule{ID: "f", Regex: `\b((?:hvs\.[\w-]{90,120}|s\.(?i:[a-z0-9]{24})))(?:[\x60'"\s;]|\\[nr]|$)`, Keywords: []string{"hvs.", "s."}, Entropy: 3.5, Allowlists: []allowlist{{Regexes: []string{`s\.[A-Za-z]{24}`}}}},
			want: []string{`foldLiterals: []string{"s."}`, "minEntropy: 3.5", "allow: []*regexp.Regexp{regexp.MustCompile(`s\\.[A-Za-z]{24}`)"},
		},
		{
			name: "an override drops the legacy Vault branch and its allowlist",
			rule: rule{ID: "vault-service-token", Regex: `\b((?:hvs\.[\w-]{90,120}|s\.(?i:[a-z0-9]{24})))(?:[\x60'"\s;]|\\[nr]|$)`, Keywords: []string{"hvs.", "s."}, Entropy: 3.5, Allowlists: []allowlist{{Regexes: []string{`s\.[A-Za-z]{24}`}}}},
			want: []string{"(hvs\\.[\\w-]{90,120})`),", `literals: []string{"hvs."}`},
		},
		{
			name: "a POSIX class in a rule with groups",
			rule: rule{ID: "p", Regex: `\b(pat[[:alpha:](]{14}(\.)[a-f0-9]{64})\b`, Keywords: []string{"pat"}},
			want: []string{"(pat[[:alpha:](]{14}(?:\\.)[a-f0-9]{64})`),"},
		},
	} {
		got, err := convert(tc.rule)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %s\nlacks %s", tc.name, got, w)
			}
		}
	}
}

func TestConvertRefuses(t *testing.T) {
	for name, r := range map[string]rule{
		"secret group":       {ID: "a", Regex: `(a)(b)`, SecretGroup: 2, Keywords: []string{"ab"}},
		"path allowlist":     {ID: "b", Regex: `abc[0-9]{8}`, Keywords: []string{"abc"}, Allowlists: []allowlist{{Paths: []string{`x`}}}},
		"match target":       {ID: "c", Regex: `abc[0-9]{8}`, Keywords: []string{"abc"}, Allowlists: []allowlist{{RegexTarget: "match", Regexes: []string{`x`}}}},
		"no literal or word": {ID: "d", Regex: `[0-9]{40}`},
		"fixed string":       {ID: "e", Regex: `abc-key-YmVk`, Keywords: []string{"abc-key-"}},
		"own left context":   {ID: "j", Regex: `(?:^|[\\'"\s])([a-z]{3}\dQ~[a-z]{31,34})`, Keywords: []string{"q~"}},
		"unknown end check":  {ID: "f", Regex: `\babc[0-9]{8}(?:[^0-9]|$)`, Keywords: []string{"abc"}},
		"end word boundary":  {ID: "g", Regex: `abc[0-9]{8}(?:x|\b)`, Keywords: []string{"abc"}},
		"short keyword":      {ID: "h", Regex: `[0-9]{40}x`, Keywords: []string{"x"}},
		"non-ASCII prefix":   {ID: "k", Regex: `ébc[0-9]{40}`, Keywords: []string{"bc"}},
		"non-ASCII keyword":  {ID: "i", Regex: `[0-9]{40}é`, Keywords: []string{"é1"}},
		"override mismatch":  {ID: "aws-amazon-bedrock-api-key-short-lived", Regex: `bedrock-api-key-Zm9v`, Keywords: []string{"bedrock"}},
	} {
		if _, err := convert(r); err == nil {
			t.Errorf("%s: converted", name)
		}
	}
}
