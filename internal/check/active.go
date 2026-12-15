package check

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// exposedPaths are classic files that should never be public. Probing
// them is active testing: it only runs behind --active.
var exposedPaths = []struct {
	path     string
	severity Severity
	why      string
}{
	{"/.env", SeverityHigh, "environment files usually hold database passwords and API keys"},
	{"/.git/config", SeverityHigh, "an exposed .git directory lets anyone reconstruct the source code"},
	{"/wp-config.php.bak", SeverityHigh, "WordPress config backups contain database credentials"},
	{"/backup.zip", SeverityMedium, "site backups often include source code and database dumps"},
	{"/phpinfo.php", SeverityMedium, "phpinfo discloses versions, paths and environment variables"},
	{"/.DS_Store", SeverityLow, ".DS_Store leaks the directory listing of the site"},
}

func checkExposedFiles(ctx context.Context, client *http.Client, base *url.URL, timeout time.Duration) []Finding {
	var out []Finding
	for _, probe := range exposedPaths {
		target := *base
		target.Path = probe.path
		target.RawQuery = ""
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, target.String(), nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", userAgent)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		resp.Body.Close()
		cancel()
		// A 200 with an HTML page is usually a catch-all route, not the file.
		looksLikeFile := resp.StatusCode == http.StatusOK &&
			!strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html")
		if looksLikeFile && len(body) > 0 {
			out = append(out, Finding{
				ID: "exposed" + strings.ReplaceAll(probe.path, "/", "."), Severity: probe.severity, Passed: false,
				Title:  "Exposed file: " + probe.path,
				Detail: fmt.Sprintf("%s answered 200 with %d bytes; %s. Remove it from the web root and rotate anything it contained.", probe.path, len(body), probe.why),
			})
		}
	}
	if len(out) == 0 {
		out = append(out, Finding{
			ID: "exposed.none", Severity: SeverityInfo, Passed: true,
			Title:  "No exposed classic files",
			Detail: "Probed .env, .git/config, wp-config backup, backup.zip, phpinfo.php and .DS_Store; none answered as a public file.",
		})
	}
	return out
}

var generatorRe = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)

// fingerprint identifies the stack from headers and page markers. It is
// informational: knowing the version is what lets a defender match CVEs.
func fingerprint(h http.Header, body []byte) []Finding {
	var tech []string
	add := func(name string) {
		for _, t := range tech {
			if t == name {
				return
			}
		}
		tech = append(tech, name)
	}
	if v := h.Get("Server"); v != "" {
		add("Server: " + v)
	}
	if v := h.Get("X-Powered-By"); v != "" {
		add("X-Powered-By: " + v)
	}
	if v := h.Get("X-Generator"); v != "" {
		add("Generator: " + v)
	}
	page := string(body)
	if m := generatorRe.FindStringSubmatch(page); m != nil {
		add("Generator: " + m[1])
	}
	markers := []struct{ needle, name string }{
		{"wp-content/", "WordPress"},
		{"cdn.shopify.com", "Shopify"},
		{"__NEXT_DATA__", "Next.js"},
		{"data-reactroot", "React"},
		{"ng-version", "Angular"},
		{"vue", "Vue.js"},
		{"/sites/default/files/", "Drupal"},
		{"Joomla!", "Joomla"},
		{"laravel", "Laravel"},
		{"astro", "Astro"},
	}
	lower := strings.ToLower(page)
	for _, marker := range markers {
		if strings.Contains(lower, strings.ToLower(marker.needle)) {
			add(marker.name)
		}
	}
	if len(tech) == 0 {
		return []Finding{{
			ID: "fingerprint.tech", Severity: SeverityInfo, Passed: true,
			Title: "Technology fingerprint", Detail: "No stack markers found in headers or page source.",
		}}
	}
	return []Finding{{
		ID: "fingerprint.tech", Severity: SeverityInfo, Passed: true,
		Title:  "Technology fingerprint",
		Detail: "Detected: " + strings.Join(tech, "; ") + ". Cross-check versions against known CVEs.",
	}}
}
