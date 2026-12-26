package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// ---- EASM-WEB-012: API keys and other secrets in public pages and scripts

// secretHit is a secret found in a page. The value itself is never kept: only what kind of secret
// it is, where it is, a masked form (its well-known prefix and length) and a short hash so the same
// secret is recognised on the next scan.
type secretHit struct {
	What, Where, Masked, Hash, Severity string
}

// secretPatterns only match token formats that are secret by themselves and unmistakable, so a
// match is worth a person's attention. Keys that are public by design (Stripe publishable keys,
// Google Maps browser keys restricted by referrer) are left out or rated low.
var secretPatterns = []struct {
	What, Severity string
	Shown          int // leading characters that are the token's public prefix, safe to show
	re             *regexp.Regexp
}{
	{"a private key", "high", 0, regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`)},
	{"an AWS access key ID", "high", 4, regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"a Stripe live secret key", "high", 8, regexp.MustCompile(`\b[rs]k_live_[0-9a-zA-Z]{24,99}\b`)},
	{"a GitHub token", "high", 4, regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b`)},
	{"a Slack token", "high", 5, regexp.MustCompile(`\bxox[abprs]-[0-9A-Za-z-]{10,250}\b`)},
	{"a Slack webhook address", "medium", 33, regexp.MustCompile(`https://hooks\.slack\.com/services/T[0-9A-Z]{6,12}/B[0-9A-Z]{6,12}/[0-9A-Za-z]{20,40}`)},
	{"a SendGrid API key", "high", 3, regexp.MustCompile(`\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b`)},
	{"an OpenAI API key", "high", 8, regexp.MustCompile(`\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,250}\b`)},
	{"an Anthropic API key", "high", 7, regexp.MustCompile(`\bsk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_-]{80,250}\b`)},
	{"a GitLab access token", "high", 6, regexp.MustCompile(`\bglpat-[\w-]{20,64}\b`)},
	{"an npm access token", "high", 4, regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`)},
	{"a PyPI upload token", "high", 5, regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[\w-]{50,1000}`)},
	{"a Docker Hub access token", "high", 9, regexp.MustCompile(`\bdckr_pat_[A-Za-z0-9_-]{27}\b`)},
	{"a Hugging Face token", "high", 3, regexp.MustCompile(`\bhf_[A-Za-z]{34}\b`)},
	{"a Groq API key", "high", 4, regexp.MustCompile(`\bgsk_[A-Za-z0-9]{52}\b`)},
	{"an xAI API key", "high", 4, regexp.MustCompile(`\bxai-[A-Za-z0-9]{80}\b`)},
	{"a Perplexity API key", "high", 5, regexp.MustCompile(`\bpplx-[A-Za-z0-9]{48}\b`)},
	{"an Amazon Bedrock API key", "high", 4, regexp.MustCompile(`\bABSK[A-Za-z0-9+/]{109,269}={0,2}`)},
	{"a DigitalOcean token", "high", 7, regexp.MustCompile(`\bdo[opr]_v1_[a-f0-9]{64}\b`)},
	{"a Databricks token", "high", 4, regexp.MustCompile(`\bdapi[a-f0-9]{32}\b`)},
	{"a HashiCorp Vault token", "high", 4, regexp.MustCompile(`\bhvs\.[\w-]{90,120}\b`)},
	{"a Shopify access token", "high", 6, regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b`)},
	{"a Grafana service account token", "high", 5, regexp.MustCompile(`\bglsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}\b`)},
	{"an Atlassian API token", "high", 6, regexp.MustCompile(`\bATATT3[A-Za-z0-9_=-]{186}`)},
	{"a Postman API key", "high", 5, regexp.MustCompile(`\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b`)},
	{"a Notion token", "high", 4, regexp.MustCompile(`\bntn_[0-9]{11}[A-Za-z0-9]{35}\b`)},
	{"a Linear API key", "high", 8, regexp.MustCompile(`\blin_api_[A-Za-z0-9]{40}\b`)},
	{"a Sentry user token", "high", 7, regexp.MustCompile(`\bsntryu_[a-f0-9]{64}\b`)},
	{"a RubyGems API key", "high", 9, regexp.MustCompile(`\brubygems_[a-f0-9]{48}\b`)},
	{"a 1Password service account token", "high", 4, regexp.MustCompile(`\bops_eyJ[A-Za-z0-9+/]{250,1000}`)},
	{"an Azure Storage account key", "high", 11, regexp.MustCompile(`\bAccountKey=[A-Za-z0-9+/]{86}==`)},
	// Discord's path is enough: an 18-digit number and a 68-character token follow it on every host name it uses.
	{"a Discord webhook address", "medium", 14, regexp.MustCompile(`/api/webhooks/[0-9]{17,20}/[\w-]{60,80}`)},
	{"a Microsoft Teams webhook address", "medium", 8, regexp.MustCompile(`https://[a-z0-9-]{1,60}\.webhook\.office\.com/webhookb2/[a-z0-9@-]{36,80}/IncomingWebhook/[a-z0-9]{32}/[a-z0-9-]{36}`)},
	{"a Google API key (check that it is restricted to your sites and the APIs you use)", "low", 4, regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
}

// pageSecrets finds secrets in one page or script, at most 10.
func pageSecrets(body []byte, where string) []secretHit {
	var out []secretHit
	seen := map[string]bool{}
	text := string(body)
	for _, sp := range secretPatterns {
		for _, v := range sp.re.FindAllString(text, 10) {
			sum := sha256.Sum256([]byte(v))
			h := fmt.Sprintf("%x", sum[:6])
			if seen[h] || len(out) >= 10 {
				continue
			}
			seen[h] = true
			out = append(out, secretHit{What: sp.What, Where: where, Severity: sp.Severity, Hash: h, Masked: maskSecret(v, sp.Shown)})
		}
	}
	return out
}

// maskSecret shows only the token's public, well-known prefix and its length.
func maskSecret(v string, shown int) string {
	if shown <= 0 {
		return "a PEM private key block"
	}
	return fmt.Sprintf("%s… (%d characters)", v[:min(shown, len(v)/3)], len(v))
}

// pageAsset is a page or script and its address.
type pageAsset struct {
	Where string
	Body  []byte
}

// pageAssets returns the home page and up to five of the site's own scripts, for the storage and
// secret checks. Scripts on other hosts are not fetched: they are someone else's.
func (p *Prober) pageAssets(ctx context.Context, wr *WebResult, home []byte) []pageAsset {
	out := []pageAsset{{wr.URL(), home}}
	n := 0
	for _, m := range scriptSrcRe.FindAllSubmatch(home, 50) {
		u, err := url.Parse(string(m[1]))
		if err != nil || u.Path == "" || (u.Host != "" && !strings.EqualFold(u.Hostname(), wr.Host)) || n >= 5 || ctx.Err() != nil {
			continue
		}
		if !strings.HasPrefix(u.Path, "/") {
			u.Path = "/" + u.Path
		}
		n++
		js, err := p.fetchLimit(ctx, wr.Scheme, wr.Host, wr.IP, wr.Port, u.Path, 4<<20)
		if err != nil {
			wr.Partial = true
			continue
		}
		if js.Status != 200 {
			continue
		}
		out = append(out, pageAsset{strings.TrimSuffix(wr.URL(), "/") + u.Path, js.Body})
	}
	return out
}
