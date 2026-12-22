// Package check evaluates the public security posture of a website:
// response headers, cookie flags, TLS and DNS email authentication.
// It only reads what any visitor can see. It does not probe, fuzz or
// attempt to exploit the target.
package check

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Severity ranks a finding. Higher is worse.
type Severity string

const (
	SeverityInfo   Severity = "info"
	SeverityLow    Severity = "low"
	SeverityMedium Severity = "medium"
	SeverityHigh   Severity = "high"
)

// Finding is one observation about the target, good or bad.
type Finding struct {
	ID       string   `json:"id"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Passed   bool     `json:"passed"`
}

// Report is the full result of checking one target.
type Report struct {
	Target    string    `json:"target"`
	FinalURL  string    `json:"final_url"`
	Status    int       `json:"status"`
	CheckedAt time.Time `json:"checked_at"`
	Score     int       `json:"score"` // 0-100
	Grade     string    `json:"grade"` // A-F
	Findings  []Finding `json:"findings"`
}

// Options controls a check run.
type Options struct {
	Timeout time.Duration
	Client  *http.Client // optional, for tests
	// LookupTXT resolves DNS TXT records. Optional, for tests.
	LookupTXT func(ctx context.Context, name string) ([]string, error)
	// LookupDoH resolves record types the stdlib resolver hides (CAA, DS).
	// Optional, for tests. Nil uses Cloudflare DNS-over-HTTPS.
	LookupDoH func(ctx context.Context, name, recordType string) (bool, []string, error)
	// Active enables exposed-file probing. Only use it on sites you own
	// or are authorized to test.
	Active bool
}

const userAgent = "scanit-web-check (+https://github.com/scanitsec/scanit-web-checks)"

// NormalizeTarget accepts "example.com" or a full URL and returns a URL.
// Bare domains default to https.
func NormalizeTarget(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("empty target")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: %w", raw, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("invalid target %q: missing host", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported scheme %q: use http or https", u.Scheme)
	}
	return u, nil
}

// Run checks target and returns a scored report.
func Run(ctx context.Context, target string, opts Options) (*Report, error) {
	u, err := NormalizeTarget(target)
	if err != nil {
		return nil, err
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	baseClient := opts.Client
	if baseClient == nil {
		baseClient = &http.Client{Timeout: opts.Timeout}
	}
	chain := &redirectChain{}
	client := *baseClient
	previousRedirect := client.CheckRedirect
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := chain.checkRedirect(req, via); err != nil {
			return err
		}
		if previousRedirect != nil {
			return previousRedirect(req, via)
		}
		return nil
	}
	lookupTXT := opts.LookupTXT
	if lookupTXT == nil {
		resolver := &net.Resolver{}
		lookupTXT = resolver.LookupTXT
	}

	reqCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	report := &Report{
		Target:    u.String(),
		FinalURL:  resp.Request.URL.String(),
		Status:    resp.StatusCode,
		CheckedAt: time.Now().UTC(),
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	doh := opts.LookupDoH
	if doh == nil && opts.Client == nil {
		doh = dohQuery
	}
	report.Findings = append(report.Findings, checkTransport(resp)...)
	report.Findings = append(report.Findings, checkRedirects(chain, u.String(), report.FinalURL)...)
	report.Findings = append(report.Findings, checkHTTPUpgrade(ctx, baseClient, resp.Request.URL, opts.Timeout)...)
	report.Findings = append(report.Findings, checkTLSDetail(resp.TLS, resp.Request.URL.Hostname())...)
	report.Findings = append(report.Findings, checkHeaders(resp.Header)...)
	report.Findings = append(report.Findings, checkCookies(resp.Cookies(), resp.Request.URL.Scheme == "https")...)
	report.Findings = append(report.Findings, checkDNS(ctx, resp.Request.URL.Hostname(), lookupTXT)...)
	report.Findings = append(report.Findings, checkEmailDNS(ctx, resp.Request.URL.Hostname(), lookupTXT, doh)...)
	report.Findings = append(report.Findings, fingerprint(resp.Header, body)...)
	if opts.Active {
		report.Findings = append(report.Findings, checkExposedFiles(ctx, baseClient, resp.Request.URL, opts.Timeout)...)
	}
	report.Score, report.Grade = Score(report.Findings)
	return report, nil
}

func checkTransport(resp *http.Response) []Finding {
	var out []Finding
	if resp.Request.URL.Scheme != "https" {
		out = append(out, Finding{
			ID: "transport.https", Severity: SeverityHigh, Passed: false,
			Title:  "Site served over plain HTTP",
			Detail: "Traffic can be read and modified in transit. Serve the site over HTTPS and redirect HTTP to it.",
		})
		return out
	}
	out = append(out, Finding{
		ID: "transport.https", Severity: SeverityInfo, Passed: true,
		Title: "HTTPS enabled", Detail: "Final URL uses HTTPS.",
	})
	if resp.TLS != nil {
		version := tls.VersionName(resp.TLS.Version)
		legacy := resp.TLS.Version < tls.VersionTLS12
		sev := SeverityInfo
		if legacy {
			sev = SeverityHigh
		}
		out = append(out, Finding{
			ID: "transport.tls-version", Severity: sev, Passed: !legacy,
			Title:  "TLS version: " + version,
			Detail: map[bool]string{true: "TLS below 1.2 is deprecated and rejected by modern clients.", false: "Modern TLS version negotiated."}[legacy],
		})
		if len(resp.TLS.PeerCertificates) > 0 {
			cert := resp.TLS.PeerCertificates[0]
			days := int(time.Until(cert.NotAfter).Hours() / 24)
			sev, passed := SeverityInfo, true
			detail := fmt.Sprintf("Certificate for %s expires in %d days (%s).", cert.Subject.CommonName, days, cert.NotAfter.Format("2006-01-02"))
			if days < 0 {
				sev, passed = SeverityHigh, false
				detail = "Certificate is expired."
			} else if days < 21 {
				sev, passed = SeverityMedium, false
				detail += " Renew soon to avoid an outage."
			}
			out = append(out, Finding{
				ID: "transport.cert-expiry", Severity: sev, Passed: passed,
				Title: "Certificate expiry", Detail: detail,
			})
		}
	}
	return out
}

type headerRule struct {
	id       string
	header   string
	severity Severity
	title    string
	missing  string
	validate func(value string) (bool, string) // optional value check
}

var headerRules = []headerRule{
	{
		id: "headers.hsts", header: "Strict-Transport-Security", severity: SeverityMedium,
		title:   "Strict-Transport-Security (HSTS)",
		missing: "Browsers may still try plain HTTP first, which allows downgrade attacks. Add HSTS with a max-age of at least 15552000.",
		validate: func(v string) (bool, string) {
			if strings.Contains(strings.ToLower(v), "max-age=0") {
				return false, "HSTS is present but max-age=0 disables it."
			}
			return true, "HSTS present: " + v
		},
	},
	{
		id: "headers.csp", header: "Content-Security-Policy", severity: SeverityMedium,
		title:   "Content-Security-Policy (CSP)",
		missing: "No CSP limits where scripts and resources may load from, so an injection bug becomes full script execution.",
		validate: func(v string) (bool, string) {
			lower := strings.ToLower(v)
			if strings.Contains(lower, "unsafe-inline") && strings.Contains(lower, "script-src") {
				return false, "CSP allows inline scripts (unsafe-inline), which weakens its protection against XSS."
			}
			return true, "CSP present."
		},
	},
	{
		id: "headers.x-content-type-options", header: "X-Content-Type-Options", severity: SeverityLow,
		title:   "X-Content-Type-Options",
		missing: "Browsers may sniff content types and execute uploaded files as script. Set it to nosniff.",
		validate: func(v string) (bool, string) {
			if strings.EqualFold(strings.TrimSpace(v), "nosniff") {
				return true, "Set to nosniff."
			}
			return false, "Present but not nosniff: " + v
		},
	},
	{
		id: "headers.referrer-policy", header: "Referrer-Policy", severity: SeverityLow,
		title:   "Referrer-Policy",
		missing: "Full URLs, which may carry tokens or private paths, can leak to third-party sites through the Referer header.",
	},
	{
		id: "headers.permissions-policy", header: "Permissions-Policy", severity: SeverityLow,
		title:   "Permissions-Policy",
		missing: "Browser features such as camera, microphone and geolocation are not explicitly restricted for this origin.",
	},
}

func checkHeaders(h http.Header) []Finding {
	var out []Finding
	for _, rule := range headerRules {
		value := h.Get(rule.header)
		if value == "" {
			out = append(out, Finding{
				ID: rule.id, Severity: rule.severity, Passed: false,
				Title: rule.title + " missing", Detail: rule.missing,
			})
			continue
		}
		passed, detail := true, rule.title+" present."
		if rule.validate != nil {
			passed, detail = rule.validate(value)
		}
		sev := SeverityInfo
		if !passed {
			sev = rule.severity
		}
		out = append(out, Finding{
			ID: rule.id, Severity: sev, Passed: passed,
			Title: rule.title, Detail: detail,
		})
	}

	// Clickjacking: X-Frame-Options or CSP frame-ancestors.
	csp := strings.ToLower(h.Get("Content-Security-Policy"))
	if h.Get("X-Frame-Options") != "" || strings.Contains(csp, "frame-ancestors") {
		out = append(out, Finding{
			ID: "headers.clickjacking", Severity: SeverityInfo, Passed: true,
			Title: "Clickjacking protection", Detail: "Framing is restricted by X-Frame-Options or CSP frame-ancestors.",
		})
	} else {
		out = append(out, Finding{
			ID: "headers.clickjacking", Severity: SeverityMedium, Passed: false,
			Title:  "Clickjacking protection missing",
			Detail: "The page can be framed by any site, which enables clickjacking. Set X-Frame-Options or CSP frame-ancestors.",
		})
	}

	// Version disclosure helps attackers pick known exploits.
	for _, name := range []string{"Server", "X-Powered-By"} {
		if v := h.Get(name); v != "" && containsVersion(v) {
			out = append(out, Finding{
				ID: "headers.disclosure." + strings.ToLower(name), Severity: SeverityLow, Passed: false,
				Title:  name + " discloses a version",
				Detail: fmt.Sprintf("%s: %s. Version banners help attackers match known vulnerabilities; hide or generalize them.", name, v),
			})
		}
	}
	return out
}

func containsVersion(v string) bool {
	for _, r := range v {
		if r >= '0' && r <= '9' {
			return true
		}
	}
	return false
}

func checkCookies(cookies []*http.Cookie, https bool) []Finding {
	if len(cookies) == 0 {
		return []Finding{{
			ID: "cookies.none", Severity: SeverityInfo, Passed: true,
			Title: "No cookies set", Detail: "The response sets no cookies, so there are no cookie flags to check.",
		}}
	}
	var out []Finding
	for _, c := range cookies {
		var problems []string
		if https && !c.Secure {
			problems = append(problems, "missing Secure, so it can travel over plain HTTP")
		}
		if !c.HttpOnly {
			problems = append(problems, "missing HttpOnly, so JavaScript can read it")
		}
		if c.SameSite == http.SameSiteDefaultMode || c.SameSite == 0 {
			problems = append(problems, "no explicit SameSite, so cross-site sending depends on browser defaults")
		}
		if len(problems) == 0 {
			out = append(out, Finding{
				ID: "cookies." + c.Name, Severity: SeverityInfo, Passed: true,
				Title: "Cookie " + c.Name, Detail: "Secure, HttpOnly and SameSite are set.",
			})
			continue
		}
		out = append(out, Finding{
			ID: "cookies." + c.Name, Severity: SeverityMedium, Passed: false,
			Title:  "Cookie " + c.Name + " flags",
			Detail: "Cookie " + c.Name + " is " + strings.Join(problems, "; ") + ".",
		})
	}
	return out
}

func checkDNS(ctx context.Context, host string, lookupTXT func(ctx context.Context, name string) ([]string, error)) []Finding {
	if host == "" || net.ParseIP(host) != nil {
		return nil
	}
	var out []Finding

	records, _ := lookupTXT(ctx, host)
	if spf := findRecord(records, "v=spf1"); spf != "" {
		weak := strings.Contains(spf, "+all") || strings.Contains(spf, "?all")
		sev, passed := SeverityInfo, true
		detail := "SPF record present: " + spf
		if weak {
			sev, passed = SeverityMedium, false
			detail = "SPF ends in +all or ?all, which authorizes anyone to send mail as this domain: " + spf
		}
		out = append(out, Finding{ID: "dns.spf", Severity: sev, Passed: passed, Title: "SPF record", Detail: detail})
	} else {
		out = append(out, Finding{
			ID: "dns.spf", Severity: SeverityMedium, Passed: false,
			Title:  "SPF record missing",
			Detail: "No SPF record tells receivers which servers may send mail for this domain, which makes spoofing easier.",
		})
	}

	records, _ = lookupTXT(ctx, "_dmarc."+host)
	if dmarc := findRecord(records, "v=dmarc1"); dmarc != "" {
		policy := dmarcPolicy(dmarc)
		sev, passed := SeverityInfo, true
		detail := "DMARC record present with policy p=" + policy + "."
		if policy == "none" || policy == "" {
			sev, passed = SeverityLow, false
			detail = "DMARC is in monitoring mode (p=none), so spoofed mail is reported but still delivered. Move to quarantine or reject."
		}
		out = append(out, Finding{ID: "dns.dmarc", Severity: sev, Passed: passed, Title: "DMARC record", Detail: detail})
	} else {
		out = append(out, Finding{
			ID: "dns.dmarc", Severity: SeverityMedium, Passed: false,
			Title:  "DMARC record missing",
			Detail: "Without DMARC, receivers have no policy for mail that fails SPF/DKIM alignment for this domain.",
		})
	}
	return out
}

func findRecord(records []string, prefix string) string {
	for _, r := range records {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), prefix) {
			return r
		}
	}
	return ""
}

func dmarcPolicy(record string) string {
	for _, part := range strings.Split(record, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(part), "p=") {
			return strings.ToLower(strings.TrimSpace(part[2:]))
		}
	}
	return ""
}

// Score converts findings into a 0-100 score and an A-F grade.
// Only failed findings deduct points, weighted by severity.
func Score(findings []Finding) (int, string) {
	score := 100
	for _, f := range findings {
		if f.Passed {
			continue
		}
		switch f.Severity {
		case SeverityHigh:
			score -= 25
		case SeverityMedium:
			score -= 10
		case SeverityLow:
			score -= 4
		}
	}
	if score < 0 {
		score = 0
	}
	switch {
	case score >= 90:
		return score, "A"
	case score >= 75:
		return score, "B"
	case score >= 60:
		return score, "C"
	case score >= 40:
		return score, "D"
	default:
		return score, "F"
	}
}
