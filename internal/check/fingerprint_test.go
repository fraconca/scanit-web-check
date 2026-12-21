package check

import (
	"net/http"
	"strings"
	"testing"
)

func fingerprintDetail(h http.Header, body string) string {
	findings := fingerprint(h, []byte(body))
	if len(findings) != 1 {
		return ""
	}
	return findings[0].Detail
}

func TestFingerprintMarkers(t *testing.T) {
	cases := []struct {
		name    string
		headers http.Header
		body    string
		want    []string
	}{
		{
			name:    "platform headers",
			headers: http.Header{"Cf-Ray": {"abc-GRU"}, "X-Vercel-Id": {"gru1::x"}},
			want:    []string{"Cloudflare", "Vercel"},
		},
		{
			name:    "session cookie names the framework",
			headers: http.Header{"Set-Cookie": {"laravel_session=secret; Path=/; HttpOnly"}},
			want:    []string{"Laravel"},
		},
		{
			name: "generator with content before name",
			body: `<meta content="Hugo 0.140.0" name="generator">`,
			want: []string{"Generator: Hugo 0.140.0"},
		},
		{
			name: "angular carries its version",
			body: `<app-root ng-version="17.3.0"></app-root>`,
			want: []string{"Angular 17.3.0"},
		},
		{
			name: "modern frameworks by runtime markers",
			body: `<script>window.__NUXT__={}</script><astro-island></astro-island>` +
				`<script>__sveltekit_dev = {}</script>`,
			want: []string{"Nuxt", "Astro", "SvelteKit"},
		},
		{
			name: "wordpress with woocommerce",
			body: `<link href="/wp-content/plugins/woocommerce/assets/css/woocommerce.css">`,
			want: []string{"WordPress", "WooCommerce"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			detail := fingerprintDetail(tc.headers, tc.body)
			for _, want := range tc.want {
				if !strings.Contains(detail, want) {
					t.Errorf("detail %q does not contain %q", detail, want)
				}
			}
			if strings.Contains(detail, "secret") {
				t.Errorf("cookie value leaked into detail: %q", detail)
			}
		})
	}
}

func TestFingerprintIgnoresMereMentions(t *testing.T) {
	// Product names in prose are not stack markers: "revue" is not Vue,
	// an astronaut is not Astro, and writing about Laravel is not
	// running it.
	body := `<p>A revue of astronaut training, and why we left Laravel.</p>`
	detail := fingerprintDetail(http.Header{}, body)
	if !strings.Contains(detail, "No stack markers found") {
		t.Errorf("expected no markers, got %q", detail)
	}
}

func TestFingerprintDeduplicates(t *testing.T) {
	h := http.Header{"X-Drupal-Cache": {"HIT"}}
	body := `<script type="application/json" data-drupal-selector="drupal-settings-json">{}</script>`
	detail := fingerprintDetail(h, body)
	if strings.Count(detail, "Drupal") != 1 {
		t.Errorf("Drupal should be reported once, got %q", detail)
	}
}
