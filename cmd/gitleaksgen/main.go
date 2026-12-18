// Command gitleaksgen writes pkg/ai/context/redact_gitleaks.go: the
// provider-token rules radar takes from gitleaks' config/gitleaks.toml.
//
//	make gitleaks-rules GITLEAKS_REF=<commit>
//
// make downloads gitleaks.toml at that commit and pipes it in.
//
// It takes only the rules named in ruleIDs: ones whose token starts with a
// fixed prefix. gitleaks' other rules find a generic value near a keyword
// (twilio ... = 0123abcd...), which in free text redacts ordinary words
// and needs care about where a value ends; radar's own key=value rule
// covers that ground.
//
// Each rule's word boundary at the start becomes radar's, which also
// matches after a JSON escape or a terminal color code, and its end check
// becomes wholeToken: the token is not followed by a word character or
// '-', checked after the match so that the next token's boundary is still
// there to match. The rule's entropy floor and allowlist regexes come
// along. A rule whose end check the generator does not know, or whose
// regex is only a fixed prefix, is refused.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"go/format"
	"log"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"

	"github.com/BurntSushi/toml"
)

// ruleIDs are the gitleaks rules radar uses. Left out, among the
// prefixed ones: tokens radar's own rules already cover (GitHub, GitLab
// personal/deploy/runner/pipeline-trigger, OpenAI, Anthropic API keys,
// Slack, Stripe live/test, SendGrid, npm, Google API keys, AWS key IDs,
// JWTs, private keys; anthropic-admin-api-key is an sk-ant- key);
// flutterwave-public-key, a public key; sourcegraph-access-token and
// facebook-access-token, which match any 40 hex digits or any digits
// before a '|'; clickhouse-cloud-api-secret-key (a hex prefix);
// artifactory-reference-token and grafana-api-key (base64 prefixes, the
// latter of `{"k":"`, which any JSON cursor may start with);
// microsoft-teams-webhook
// (its capture group is not the secret); and the multi-line curl,
// Kubernetes Secret YAML and NuGet rules.
var ruleIDs = []string{
	"1password-secret-key",
	"1password-service-account-token",
	"adobe-client-secret",
	"age-secret-key",
	"airtable-personnal-access-token",
	"alibaba-access-key-id",
	"artifactory-api-key",
	"aws-amazon-bedrock-api-key-long-lived",
	"aws-amazon-bedrock-api-key-short-lived",
	"azure-ad-client-secret",
	"clojars-api-token",
	"cloudflare-origin-ca-key",
	"databricks-api-token",
	"digitalocean-access-token",
	"digitalocean-pat",
	"digitalocean-refresh-token",
	"doppler-api-token",
	"duffel-api-token",
	"dynatrace-api-token",
	"easypost-api-token",
	"easypost-test-api-token",
	"facebook-page-access-token",
	"flutterwave-encryption-key",
	"flutterwave-secret-key",
	"flyio-access-token",
	"frameio-api-token",
	"gitlab-cicd-job-token",
	"gitlab-feature-flag-client-token",
	"gitlab-feed-token",
	"gitlab-incoming-mail-token",
	"gitlab-kubernetes-agent-token",
	"gitlab-oauth-app-secret",
	"gitlab-rrt",
	"gitlab-scim-token",
	"grafana-cloud-api-token",
	"grafana-service-account-token",
	"harness-api-key",
	"hashicorp-tf-api-token",
	"heroku-api-key-v2",
	"huggingface-access-token",
	"huggingface-organization-api-token",
	"infracost-api-token",
	"linear-api-key",
	"maxmind-license-key",
	"notion-api-token",
	"openshift-user-token",
	"perplexity-api-key",
	"planetscale-api-token",
	"planetscale-oauth-token",
	"planetscale-password",
	"postman-api-token",
	"prefect-api-token",
	"pulumi-api-token",
	"pypi-upload-token",
	"readme-api-token",
	"rubygems-api-token",
	"scalingo-api-token",
	"sendinblue-api-token",
	"sentry-org-token",
	"sentry-user-token",
	"shippo-api-token",
	"shopify-access-token",
	"shopify-custom-access-token",
	"shopify-private-app-access-token",
	"shopify-shared-secret",
	"slack-config-access-token",
	"slack-config-refresh-token",
	"square-access-token",
	"twilio-api-key",
	"vault-batch-token",
	"vault-service-token",
}

type config struct {
	Rules []rule `toml:"rules"`
}

type rule struct {
	ID          string      `toml:"id"`
	Regex       string      `toml:"regex"`
	Entropy     float64     `toml:"entropy"`
	SecretGroup int         `toml:"secretGroup"`
	Keywords    []string    `toml:"keywords"`
	Allowlists  []allowlist `toml:"allowlists"`
}

type allowlist struct {
	Condition   string   `toml:"condition"`
	RegexTarget string   `toml:"regexTarget"`
	Regexes     []string `toml:"regexes"`
	Paths       []string `toml:"paths"`
	StopWords   []string `toml:"stopwords"`
	Commits     []string `toml:"commits"`
}

// boundary is where radar lets a token start: the start of the text or
// after a character that is not a letter, digit, '_' or '\\' (a token
// after "\" would start inside a JSON escape: "\tk-us-…"), or right after
// a JSON-escaped line break, tab, '&', '<' or '>' (Go's JSON encoding
// writes the last three as \u0026, \u003c and \u003e), or a terminal
// color code, raw or JSON-escaped. The character before a token is kept.
// It ignores the rule's (?i).
const boundary = `(?-i:^|[^\w\\]|\\[nrt]|\\u00(?:26|3[ceCE])|(?:\x1b|\\u001[bB])\[[0-9;:]*m)`

// boundaryAfterBackslash is boundary and after a '\\', for a token whose
// first letter is not b, f, n, r, t or u: a '\\' before it starts no JSON
// escape, so it is a literal backslash (C:\\\\cache\\\\shpat_… in JSON).
const boundaryAfterBackslash = `(?-i:^|\W|\\[nrt]|\\u00(?:26|3[ceCE])|(?:\x1b|\\u001[bB])\[[0-9;:]*m)`

// gitleaks' end checks, which wholeToken replaces.
var gitleaksEnds = []string{
	`(?:[\x60'"\s;]|\\[nr]|$)`,
	`(?:[\x60'"\s;]|\\[nr]|$|\b)`,
	`(?:[^\w-]|\z)`,
	`(?:[^a-zA-Z0-9+/]|\z)`,
	`\b`,
}

// An override replaces a gitleaks rule's regex, and its allowlist. from
// is the gitleaks regex it replaces: when that changes upstream the
// generator stops.
type override struct{ from, regex string }

var overrides = map[string]override{
	// The key is "bedrock-api-key-" and the base64 of a presigned URL;
	// gitleaks matches only its fixed start. A key has more after it.
	"aws-amazon-bedrock-api-key-short-lived": {
		from:  `bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t`,
		regex: `bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t[A-Za-z0-9+/]+={0,2}`,
	},
	// Only the token: gitleaks' own context took the '\\' of a JSON escape
	// (in "\nAB1Q~…" the n became part of the token) and consumed the
	// character after a secret, so the next one lost its start.
	"azure-ad-client-secret": {
		from:  `(?:^|[\\'"\x60\s>=:(,)])([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})(?:$|[\\'"\x60\s<),])`,
		regex: `([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.-]{31,34})`,
	},
	// Legacy s. tokens (Vault before 1.10) look like a Go method call on a
	// receiver named s (s.ReadUint16LengthPrefixed); only hvs. stays, and
	// with it goes the allowlist, which also matched inside hvs. tokens.
	"vault-service-token": {
		from:  `\b((?:hvs\.[\w-]{90,120}|s\.(?i:[a-z0-9]{24})))(?:[\x60'"\s;]|\\[nr]|$)`,
		regex: `\b(hvs\.[\w-]{90,120})(?:[\x60'"\s;]|\\[nr]|$)`,
	},
}

// kubernetesName is a Kubernetes object name of three parts or more
// (glagent-production-us-east-1-gitlab-agent-674cd5984f-fxjkr).
const kubernetesName = `^[a-z0-9]+(?:-[a-z0-9]+){2,}$`

// extraAllow adds allowlist regexes to a rule, for text radar sees that
// gitleaks' rule would take for a token.
var extraAllow = map[string][]string{
	// Tokens of upper and lower case, digits, '_' and '-' (or hex, with no
	// '-'), whose prefix a Kubernetes name may start with.
	"gitlab-feature-flag-client-token": {kubernetesName},
	"gitlab-feed-token":                {kubernetesName},
	"gitlab-incoming-mail-token":       {kubernetesName},
	"gitlab-kubernetes-agent-token":    {kubernetesName},
	"gitlab-oauth-app-secret":          {kubernetesName},
	"gitlab-scim-token":                {kubernetesName},
	"scalingo-api-token":               {kubernetesName},
	// Tokens of 34 random letters: a CamelCase or single-case name is a
	// code identifier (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.from_pretrained).
	// Random letters are single-case by 1 in 2^33.
	"huggingface-access-token":           {`^hf_(?:(?:[A-Z][a-z]+)+|[a-z]+|[A-Z]+)$`},
	"huggingface-organization-api-token": {`^api_org_(?:(?:[A-Z][a-z]+)+|[a-z]+|[A-Z]+)$`},
	// Tokens of mixed case: in hex of one case, a file's content hash
	// (/assets/ico-9f86d081884c7d659a2feaa0c55ad015.svg).
	"infracost-api-token": {`^ico-(?:[0-9a-f]{32}|[0-9A-F]{32})$`},
	// Tokens of mixed case: in upper-case hex, a UUID or digest.
	"square-access-token": {`^EAAA[0-9A-F-]+$`},
}

func main() {
	in := flag.String("in", "-", "gitleaks config/gitleaks.toml, or - for standard input")
	ref := flag.String("ref", "", "the gitleaks commit it comes from")
	out := flag.String("out", "pkg/ai/context/redact_gitleaks.go", "output file")
	flag.Parse()
	if *ref == "" {
		log.Fatal("usage: gitleaksgen -ref <commit> [-in gitleaks.toml] [-out file]")
	}
	var cfg config
	var err error
	if *in == "-" {
		_, err = toml.NewDecoder(os.Stdin).Decode(&cfg)
	} else {
		_, err = toml.DecodeFile(*in, &cfg)
	}
	if err != nil {
		log.Fatal(err)
	}
	byID := map[string]rule{}
	for _, r := range cfg.Rules {
		byID[r.ID] = r
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, header, *ref)
	b.WriteString("var gitleaksSecretPatterns = []secretPattern{\n")
	for _, id := range ruleIDs {
		r, ok := byID[id]
		if !ok {
			log.Fatalf("%s: no such rule in %s", id, *in)
		}
		p, err := convert(r)
		if err != nil {
			log.Fatalf("%s: %v", id, err)
		}
		b.WriteString(p)
	}
	b.WriteString("}\n")
	src, err := format.Source(b.Bytes())
	if err != nil {
		log.Fatalf("%v\n%s", err, b.Bytes())
	}
	if err := os.WriteFile(*out, src, 0o644); err != nil {
		log.Fatal(err)
	}
}

// convert turns a gitleaks rule into a secretPattern literal whose last
// (only) capture group is the token.
func convert(r rule) (string, error) {
	if r.SecretGroup != 0 {
		return "", fmt.Errorf("secretGroup %d is not supported", r.SecretGroup)
	}
	expr := r.Regex
	o, overridden := overrides[r.ID]
	if overridden {
		if expr != o.from {
			return "", fmt.Errorf("%s's regex is now %s, not %s: check its override", r.ID, expr, o.from)
		}
		expr = o.regex
	}
	fold := ""
	if rest, ok := strings.CutPrefix(expr, "(?i)"); ok {
		fold, expr = "(?i)", rest
	}
	expr = strings.TrimPrefix(expr, `\b`)
	for _, e := range gitleaksEnds {
		if rest, ok := strings.CutSuffix(expr, e); ok {
			expr = rest
			break
		}
	}
	if err := checkTokenOnly(expr); err != nil {
		return "", err
	}
	token, err := tokenExpr(expr)
	if err != nil {
		return "", err
	}
	prefix := literalPrefix(token)
	if !isASCII(prefix) {
		return "", fmt.Errorf("literal prefix %q: the pre-check needs ASCII", prefix)
	}
	// JSON's escape letters are lower case; a rule ignoring case may
	// start with either.
	start := boundary
	if prefix != "" {
		first := rune(prefix[0])
		if fold != "" {
			first = unicode.ToLower(first)
		}
		if !strings.ContainsRune("bfnrtu", first) {
			start = boundaryAfterBackslash
		}
	}
	full := fold + start + token
	re, err := regexp.Compile(full)
	if err != nil {
		return "", err
	}
	if re.NumSubexp() != 1 {
		return "", fmt.Errorf("%d capture groups in %s", re.NumSubexp(), full)
	}

	allow := slices.Clone(extraAllow[r.ID])
	for _, x := range allow {
		if _, err := regexp.Compile(x); err != nil {
			return "", err
		}
	}
	for _, a := range r.Allowlists {
		if overridden {
			break
		}
		if len(a.Paths)+len(a.StopWords)+len(a.Commits) > 0 || (a.RegexTarget != "" && a.RegexTarget != "secret") || (a.Condition != "" && a.Condition != "OR") {
			return "", fmt.Errorf("allowlist %+v is not supported", a)
		}
		for _, x := range a.Regexes {
			if _, err := regexp.Compile(x); err != nil {
				return "", err
			}
			allow = append(allow, x)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "\t// %s\n", r.ID)
	b.WriteString("\t{\n")
	fmt.Fprintf(&b, "\t\tre: regexp.MustCompile(%s),\n", quote(full))
	// The text every token starts with is the literal, compared with
	// lower-cased text when the rule ignores case. Only without one are
	// gitleaks' keywords used: they are a hint, not always in every match
	// (slack-config-access-token's regex has "xoxe.xox" with any character
	// for the '.', its keyword "xoxe.xoxb-").
	if len(prefix) >= 2 && fold == "" {
		fmt.Fprintf(&b, "\t\tliterals: []string{%q},\n", prefix)
	} else if len(prefix) >= 3 {
		fmt.Fprintf(&b, "\t\tfoldLiterals: []string{%q},\n", strings.ToLower(prefix))
	} else {
		if len(r.Keywords) == 0 {
			return "", fmt.Errorf("no literal prefix and no keywords")
		}
		// A keyword holding another adds nothing: text with it has both.
		var kws []string
		for _, k := range r.Keywords {
			k = strings.ToLower(k)
			if len(k) < 2 || !isASCII(k) {
				return "", fmt.Errorf("keyword %q: the pre-check needs two ASCII bytes or more", k)
			}
			if !slices.ContainsFunc(r.Keywords, func(o string) bool {
				o = strings.ToLower(o)
				return o != k && strings.Contains(k, o)
			}) {
				kws = append(kws, k)
			}
		}
		fmt.Fprintf(&b, "\t\tfoldLiterals: %#v,\n", kws)
	}
	b.WriteString("\t\twholeToken: true,\n")
	if r.Entropy > 0 {
		fmt.Fprintf(&b, "\t\tminEntropy: %v,\n", r.Entropy)
	}
	if len(allow) > 0 {
		b.WriteString("\t\tallow: []*regexp.Regexp{")
		for _, x := range allow {
			fmt.Fprintf(&b, "regexp.MustCompile(%s), ", quote(x))
		}
		b.WriteString("},\n")
	}
	b.WriteString("\t},\n")
	return b.String(), nil
}

// checkTokenOnly refuses a regex, its gitleaks end check removed, that
// still ends in an assertion (an end check the generator does not know,
// which would be redacted with the token) or that is only a fixed string
// (the start of a token, not all of it).
func checkTokenOnly(expr string) error {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return err
	}
	if re.Op == syntax.OpLiteral {
		return fmt.Errorf("%s matches only a fixed string", expr)
	}
	first, last := re, re
	if re.Op == syntax.OpConcat {
		first, last = re.Sub[0], re.Sub[len(re.Sub)-1]
	}
	var walk func(*syntax.Regexp) bool
	walk = func(r *syntax.Regexp) bool {
		switch r.Op {
		case syntax.OpBeginText, syntax.OpBeginLine, syntax.OpEndText, syntax.OpEndLine, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
			return true
		}
		return slices.ContainsFunc(r.Sub, walk)
	}
	if walk(first) {
		return fmt.Errorf("%s starts with a context check; it needs an override", expr)
	}
	if walk(last) {
		return fmt.Errorf("%s ends in an end check the generator does not know", expr)
	}
	return nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// tokenExpr makes expr's first capture group, or all of expr when it has
// none, the one capture group, and every other group non-capturing.
func tokenExpr(expr string) (string, error) {
	parsed, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return "", err
	}
	if parsed.MaxCap() == 0 {
		return "(" + expr + ")", nil
	}
	// Keep the source text: rewrite each capturing '(' as '(?:'. A '(' is
	// capturing when it is unescaped, outside a class and not followed by
	// '?'. A group that is the whole token stays its capture; any other
	// (optional, or a part: dapi…(-\d)?) would redact only that part, or
	// nothing, so the whole token becomes the capture instead.
	whole := parsed.Op == syntax.OpCapture
	var b strings.Builder
	first := whole
	inClass := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case c == '\\':
			b.WriteByte(c)
			if i+1 < len(expr) {
				i++
				b.WriteByte(expr[i])
			}
			continue
		case inClass:
			// A POSIX class ([:alnum:]) holds a ']' of its own.
			if c == '[' && i+1 < len(expr) && expr[i+1] == ':' {
				if j := strings.Index(expr[i:], ":]"); j > 0 {
					b.WriteString(expr[i : i+j+2])
					i += j + 1
					continue
				}
			}
			if c == ']' {
				inClass = false
			}
		case c == '[':
			inClass = true
			// A ']' right after '[' or '[^' is a literal.
			if strings.HasPrefix(expr[i+1:], "]") {
				b.WriteString("[]")
				i++
				continue
			}
			if strings.HasPrefix(expr[i+1:], "^]") {
				b.WriteString("[^]")
				i += 2
				continue
			}
		case c == '(' && !strings.HasPrefix(expr[i+1:], "?"):
			if first {
				first = false
			} else {
				b.WriteString("(?:")
				continue
			}
		}
		b.WriteByte(c)
	}
	if !whole {
		return "(" + b.String() + ")", nil
	}
	return b.String(), nil
}

// literalPrefix is the text every match of expr starts with.
func literalPrefix(expr string) string {
	re, err := regexp.Compile(expr)
	if err != nil {
		return ""
	}
	prefix, _ := re.LiteralPrefix()
	return prefix
}

func quote(s string) string {
	if !strings.Contains(s, "`") {
		return "`" + s + "`"
	}
	return fmt.Sprintf("%q", s)
}

const header = `// Code generated by cmd/gitleaksgen from gitleaks config/gitleaks.toml at
// commit %s. DO NOT EDIT.
//
// The rules below are adapted from gitleaks (https://github.com/gitleaks/gitleaks),
// under this license:
//
// MIT License
//
// Copyright (c) 2019 Zachary Rice
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package context

import "regexp"

// gitleaksSecretPatterns are gitleaks' prefixed provider-token rules, as
// cmd/gitleaksgen converts them. A token whose Shannon entropy is under
// minEntropy, or that an allow regex matches, stays.
`
