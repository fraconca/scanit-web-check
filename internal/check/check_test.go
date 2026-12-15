package check

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fakeDNS(records map[string][]string) func(ctx context.Context, name string) ([]string, error) {
	return func(_ context.Context, name string) ([]string, error) {
		return records[name], nil
	}
}

func TestNormalizeTarget(t *testing.T) {
	cases := map[string]string{
		"example.com":         "https://example.com",
		"http://example.com":  "http://example.com",
		"https://example.com": "https://example.com",
	}
	for in, want := range cases {
		u, err := NormalizeTarget(in)
		if err != nil {
			t.Fatalf("NormalizeTarget(%q): %v", in, err)
		}
		if u.String() != want {
			t.Errorf("NormalizeTarget(%q) = %q, want %q", in, u.String(), want)
		}
	}
	for _, in := range []string{"", "ftp://example.com", "https://"} {
		if _, err := NormalizeTarget(in); err == nil {
			t.Errorf("NormalizeTarget(%q) should fail", in)
		}
	}
}

func TestRunHardenedSite(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=()")
		http.SetCookie(w, &http.Cookie{
			Name: "session", Value: "x", Secure: true, HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	report, err := Run(context.Background(), srv.URL, Options{
		Client: srv.Client(),
		LookupTXT: fakeDNS(map[string][]string{
			"127.0.0.1": nil, // IP host: DNS checks are skipped
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range report.Findings {
		// The httptest certificate is self-signed by construction.
		if !f.Passed && f.ID != "transport.cert-self-signed" {
			t.Errorf("unexpected failed finding: %s (%s)", f.ID, f.Detail)
		}
	}
	if report.Grade != "B" || report.Score != 75 {
		t.Errorf("score = %d grade = %s, want 75/B (self-signed test cert)", report.Score, report.Grade)
	}
}

func TestRunWeakSite(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49")
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "x"})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	report, err := Run(context.Background(), srv.URL, Options{
		Client:    srv.Client(),
		LookupTXT: fakeDNS(nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	failed := map[string]bool{}
	for _, f := range report.Findings {
		if !f.Passed {
			failed[f.ID] = true
		}
	}
	for _, id := range []string{
		"transport.https", "headers.hsts", "headers.csp",
		"headers.clickjacking", "headers.disclosure.server", "cookies.session",
	} {
		if !failed[id] {
			t.Errorf("expected failed finding %s, got failures %v", id, failed)
		}
	}
	if report.Grade == "A" || report.Score >= 75 {
		t.Errorf("weak site scored %d/%s, want below B", report.Score, report.Grade)
	}
}

func TestCheckDNS(t *testing.T) {
	findings := checkDNS(context.Background(), "example.com", fakeDNS(map[string][]string{
		"example.com":        {"v=spf1 include:_spf.example.com -all"},
		"_dmarc.example.com": {"v=DMARC1; p=none; rua=mailto:dmarc@example.com"},
	}))
	byID := map[string]Finding{}
	for _, f := range findings {
		byID[f.ID] = f
	}
	if !byID["dns.spf"].Passed {
		t.Errorf("SPF should pass: %+v", byID["dns.spf"])
	}
	if byID["dns.dmarc"].Passed {
		t.Errorf("DMARC p=none should not pass: %+v", byID["dns.dmarc"])
	}

	findings = checkDNS(context.Background(), "example.com", fakeDNS(map[string][]string{
		"example.com": {"v=spf1 +all"},
	}))
	for _, f := range findings {
		if f.ID == "dns.spf" && f.Passed {
			t.Errorf("SPF +all should not pass")
		}
		if f.ID == "dns.dmarc" && !strings.Contains(f.Title, "missing") {
			t.Errorf("missing DMARC should be reported, got %+v", f)
		}
	}
}

func TestScore(t *testing.T) {
	score, grade := Score([]Finding{
		{Severity: SeverityHigh, Passed: false},
		{Severity: SeverityMedium, Passed: false},
		{Severity: SeverityLow, Passed: false},
		{Severity: SeverityHigh, Passed: true},
	})
	if score != 61 || grade != "C" {
		t.Errorf("Score = %d/%s, want 61/C", score, grade)
	}
}
