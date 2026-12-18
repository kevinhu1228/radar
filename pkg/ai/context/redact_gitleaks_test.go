package context

import (
	"strings"
	"testing"
)

// Every rule taken from gitleaks redacts the random tokens it matches, so
// none is left out of the pattern lists or skipped by its literals.
func TestGitleaksRulesRedactTheirTokens(t *testing.T) {
	generated := map[string]bool{}
	for _, p := range gitleaksSecretPatterns {
		generated[p.re.String()] = true
	}
	for i, p := range precheckedPatterns {
		if !generated[p.re.String()] {
			continue
		}
		matched, redacted := 0, 0
		for _, sample := range samplesByPattern[i] {
			loc := p.re.FindStringSubmatchIndex(sample)
			// A token followed by a word character is part of a longer
			// string, which the rule rightly keeps.
			if loc == nil || p.wholeToken && loc[1] < len(sample) && isTokenByte(sample[loc[1]]) {
				continue
			}
			matched++
			// The whole token is gone, not only marked.
			if !strings.Contains(RedactKnownSecrets(sample), sample[loc[2]:loc[3]]) {
				redacted++
			}
		}
		if redacted < matched*3/4 {
			t.Errorf("%s redacted %d of %d matching samples", p.re, redacted, matched)
		}
	}
	if len(gitleaksSecretPatterns) != 71 {
		t.Errorf("%d gitleaks rules, want the 71 cmd/gitleaksgen lists", len(gitleaksSecretPatterns))
	}
}

func TestGitleaksRules(t *testing.T) {
	hex := func(n int) string { return strings.Repeat("0a1b2c3d4e5f6789", n/16+1)[:n] }
	mixed := func(n int) string { return strings.Repeat("Ab1xZq9-Kp3_Wm7Rt5", n/18+1)[:n] }
	vault := "hvs." + mixed(95)
	shopify := "shpat_" + hex(32)
	sentry := "sntrys_eyJpYXQiOjE3MDAwMDAwMDAsInJlZ2lvbl91cmwiOiJodHRwczovL3VzLnNlbnRyeS5pbyJ9_0123456789abcdefGHIJKLMNOPqrstuvwxyz0123454"
	for in, want := range map[string]string{
		// Kept as found: radar's boundary at the start, gitleaks' end check
		// at the end, the entropy floor and the allowlist.
		"token " + vault + " ok":                     "token [REDACTED] ok",
		`{"msg":"vault:\n` + vault + `","n":1}`:      `{"msg":"vault:\n[REDACTED]","n":1}`,
		"\x1b[1;31m" + shopify + "\x1b[0m":           "\x1b[1;31m[REDACTED]\x1b[0m",
		"(" + shopify + ").":                         "([REDACTED]).",
		"x" + shopify:                                "x" + shopify,
		shopify + "g":                                shopify + "g",
		shopify + "-v2":                              shopify + "-v2",
		"hf_" + strings.Repeat("a", 34):              "hf_" + strings.Repeat("a", 34),
		"hf_" + "QXrtYBnmKpLSdfGHjkZAwcVEuiOOplMNqr": "[REDACTED]",
		// Legacy s. Vault tokens look like Go method calls: not taken.
		"vault token s.ab12cd34ef56gh78ij90kl1m in use":          "vault token s.ab12cd34ef56gh78ij90kl1m in use",
		"if !s.ReadUint16LengthPrefixed(&cipherSuites) {":        "if !s.ReadUint16LengthPrefixed(&cipherSuites) {",
		"if err := s.ValidateRfc3339Timestamp(ts); err != nil {": "if err := s.ValidateRfc3339Timestamp(ts); err != nil {",
		// Nor their allowlist, which matched inside hvs. tokens.
		"vault " + "hvs.CAESIJabcDefGhIjKlMnOpQrStUv" + mixed(70) + " ok":               "vault [REDACTED] ok",
		"oc login --server=https://api.x:6443 sha256~" + mixed(43):                      "oc login --server=https://api.x:6443 [REDACTED]",
		"AGE-SECRET-KEY-1" + strings.Repeat("QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L", 2)[:58]: "[REDACTED]",
		// The end is checked, not matched: the next token's boundary stays.
		`{"msg":"` + shopify + `\n` + shopify + `"}`: `{"msg":"[REDACTED]\n[REDACTED]"}`,
		shopify + " " + shopify:                      "[REDACTED] [REDACTED]",
		// After the escapes Go's JSON encoding writes for <, > and &.
		`{"msg":"received \u003c` + shopify + `\u003e"}`: `{"msg":"received \u003c[REDACTED]\u003e"}`,
		`{"u":"/?a=1\u0026` + shopify + `"}`:             `{"u":"/?a=1\u0026[REDACTED]"}`,
		// Sentry's own end check is gitleaks', so it is not redacted too.
		`{"msg":"` + sentry + `","n":1}`: `{"msg":"[REDACTED]","n":1}`,
		sentry + " next":                 "[REDACTED] next",
		// All of a short-lived Bedrock key, not only its fixed start.
		`{"msg":"bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29tLz9BY3Rpb249Q2FsbFdpdGhCZWFyZXJUb2tlbiZWZXJzaW9uPTE="}`: `{"msg":"[REDACTED]"}`,
		// After a JSON-escaped color code.
		`{"msg":"\u001b[31m` + shopify + `\u001b[0m"}`: `{"msg":"\u001b[31m[REDACTED]\u001b[0m"}`,
		// Never from inside a JSON escape (\t then k-us-…).
		`{"msg":"\tk-us-` + mixed(48) + `","n":1}`:                                `{"msg":"\tk-us-` + mixed(48) + `","n":1}`,
		`{"msg":"x tk-us-` + mixed(48) + `","n":1}`:                               `{"msg":"x [REDACTED]","n":1}`,
		`{"msg":"\tk-us-east-1-production-payments-grpc-674cd5984f-fxjkr","n":1}`: `{"msg":"\tk-us-east-1-production-payments-grpc-674cd5984f-fxjkr","n":1}`,
		// The fixed start of a Bedrock key, named in prose, is no key.
		"keys start with bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t (base64)": "keys start with bedrock-api-key-YmVkcm9jay5hbWF6b25hd3MuY29t (base64)",
		// Hashes and UUIDs of a mixed-case token's shape.
		"GET /assets/ico-9f86d081884c7d659a2feaa0c55ad015.svg HTTP/1.1 200": "GET /assets/ico-9f86d081884c7d659a2feaa0c55ad015.svg HTTP/1.1 200",
		"infracost ico-Ab1xZq9Kp3Wm7Rt5Ab1xZq9Kp3Wm7Rt5 ok":                 "infracost [REDACTED] ok",
		"request_id=EAAA4F2B-9C1D-4E8A-B732-1F5E8D6A2C90 status=200":        "request_id=EAAA4F2B-9C1D-4E8A-B732-1F5E8D6A2C90 status=200",
		// A provider's whole token before a generic rule cuts it short.
		"Authorization: Bearer sntrys_eyJpYXQiOjE3MDAwMDAwMDAsInJlZ2lvbl91cmwiOiJodHRwczovL3VzLnNlbnRyeS5pby8ifQ==_0123456789abcdefGHIJKLMNOPqrstuvwxyz0123454": "Authorization: Bearer [REDACTED]",
		// Azure AD's context: a JSON-escaped line break, never its n.
		`{"msg":"\nAB1Q~0a1b2c3d4e5f67890a1b2c3d4e5f6789","n":1}`: `{"msg":"\nAB1Q~0a1b2c3d4e5f67890a1b2c3d4e5f6789","n":1}`,
		`{"m":"x\nabc1Q~` + mixed(32) + `"}`:                      `{"m":"x\n[REDACTED]"}`,
		// A JWT whose signature has a provider token's shape is redacted whole.
		"eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiJ1c2VyIn0.EAAAAbCdEfGhIjKlMnOpQrStUvWxYz0123456789abc": "[REDACTED]",
		// Whole keys before provider rules: a part after '/' or '+' is no token.
		"aws_secret_access_key=Ab1+Cd2/LTAI" + "0123456789abcdefghij+Ef3Gh4Ij":   "aws_secret_access_key=[REDACTED]",
		"AccountKey=Ab1+Cd2/LTAI" + "0123456789abcdefghij+Ef3Gh4Ij5Kl6Mn7==;x=1": "AccountKey=[REDACTED];x=1",
		// After a literal backslash, JSON's \\.
		`{"msg":"C:\\cache\\shpat_` + "0123456789abcdef0123456789abcdef" + `"}`: `{"msg":"C:\\cache\\[REDACTED]"}`,
		// Single-case names after hf_ are identifiers.
		"hf_" + "downloadpretrainedmodelweightsfile": "hf_" + "downloadpretrainedmodelweightsfile",
		// An upper-case hex asset hash is no Infracost token.
		"GET /assets/ico-9F86D081884C7D659A2FEAA0C55AD015.svg HTTP/1.1 200": "GET /assets/ico-9F86D081884C7D659A2FEAA0C55AD015.svg HTTP/1.1 200",
		// Stripe names: radar's own rule takes 16 characters or more.
		"running test sk_test_controller in suite": "running test sk_test_controller in suite",
		// A CamelCase name after hf_ is a code identifier.
		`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.from_pretrained("bert-base-uncased")`: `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.from_pretrained("bert-base-uncased")`,
		// A base64 JSON cursor is no Grafana key.
		"GET /events?cursor=eyJrIjoiMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZiJ9 HTTP/1.1": "GET /events?cursor=eyJrIjoiMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZiJ9 HTTP/1.1",
		// GitLab OAuth secrets are hex, which no Kubernetes name allowlist takes.
		`{"msg":"gloas-0a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f67890a1b2c3d4e5f6789"}`: `{"msg":"[REDACTED]"}`,
		// A Kubernetes name of a GitLab token's shape is a name.
		"Pod glft-api-01-7f8b9c6d-xk2p started":                                             "Pod glft-api-01-7f8b9c6d-xk2p started",
		"Pod tk-us-east-1-prod-pipeline-runner-674cd5984f-xk2p9abcd started":                "Pod tk-us-east-1-prod-pipeline-runner-674cd5984f-xk2p9abcd started",
		"Failed to schedule pod glagent-production-us-east-1-gitlab-agent-674cd5984f-fxjkr": "Failed to schedule pod glagent-production-us-east-1-gitlab-agent-674cd5984f-fxjkr",
		"glagent-" + mixed(50) + " in use":                                                  "[REDACTED] in use",
		// Azure AD client secrets: radar's boundary and end, like every rule.
		"client_credential=" + "abc1Q~" + mixed(32) + " ok":  "client_credential=[REDACTED] ok",
		"abc1Q~" + mixed(32) + " def2Q~" + mixed(32):         "[REDACTED] [REDACTED]",
		"GET /?x=abc1Q~" + mixed(32) + "&y=1":                "GET /?x=[REDACTED]&y=1",
		`{"m":"\u001b[31mabc1Q~` + mixed(32) + `\u001b[0m"}`: `{"m":"\u001b[31m[REDACTED]\u001b[0m"}`,
		"abc1Q~" + mixed(32) + "abcdefghij":                  "abc1Q~" + mixed(32) + "abcdefghij",
		"xabc1Q~" + mixed(32):                                "xabc1Q~" + mixed(32),
	} {
		if got := RedactKnownSecrets(in); got != want {
			t.Errorf("RedactKnownSecrets(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}
