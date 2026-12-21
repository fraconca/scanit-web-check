package check

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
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
