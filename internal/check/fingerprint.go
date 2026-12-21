package check

import (
	"net/http"
	"regexp"
	"strings"
)

// The generator meta tag appears in both attribute orders in the wild,
// so match name-first and content-first separately.
var (
	generatorNameFirstRe    = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)
	generatorContentFirstRe = regexp.MustCompile(`(?i)<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']`)
	angularVersionRe        = regexp.MustCompile(`(?i)ng-version=["']([0-9][^"']*)["']`)
)

// headerMarkers identify a platform by the mere presence of a response
// header it always sets. The header value itself is not reported: it is
// usually an opaque request id.
var headerMarkers = []struct{ header, name string }{
	{"Cf-Ray", "Cloudflare"},
	{"X-Amz-Cf-Id", "Amazon CloudFront"},
	{"X-Vercel-Id", "Vercel"},
	{"X-Nf-Request-Id", "Netlify"},
	{"X-Drupal-Cache", "Drupal"},
	{"X-Shopid", "Shopify"},
}

// cookieMarkers identify a framework by its default session cookie name,
// read from Set-Cookie. Only the name is matched, never the value.
var cookieMarkers = []struct{ cookie, name string }{
	{"laravel_session", "Laravel"},
	{"PHPSESSID", "PHP"},
	{"JSESSIONID", "Java (servlet container)"},
	{"connect.sid", "Express (Node.js)"},
	{"ASP.NET_SessionId", "ASP.NET"},
}

// bodyMarkers are deliberately specific asset paths and runtime globals,
// not bare product names: a page that merely mentions Vue, Astro or
// Laravel in its text is not running them.
var bodyMarkers = []struct {
	needles []string
	name    string
}{
	{[]string{"wp-content/", "wp-includes/"}, "WordPress"},
	{[]string{"plugins/woocommerce/"}, "WooCommerce"},
	{[]string{"cdn.shopify.com", "myshopify.com"}, "Shopify"},
	{[]string{"__next_data__", "/_next/static/"}, "Next.js"},
	{[]string{"__nuxt__", "/_nuxt/"}, "Nuxt"},
	{[]string{"__sveltekit", "data-sveltekit"}, "SvelteKit"},
	{[]string{"___gatsby"}, "Gatsby"},
	{[]string{"__remixcontext", "__remixmanifest"}, "Remix"},
	{[]string{"astro-island", "data-astro-cid", "/_astro/"}, "Astro"},
	{[]string{"data-reactroot", "data-reactid"}, "React"},
	{[]string{"__vue__", "data-v-app"}, "Vue.js"},
	{[]string{"/sites/default/files/", "drupal-settings-json"}, "Drupal"},
	{[]string{"joomla!"}, "Joomla"},
	{[]string{"magento_", "mage/cookies"}, "Magento"},
}

// fingerprint identifies the stack from headers, cookies and page
// markers. It is informational: knowing the version is what lets a
// defender match CVEs.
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
	for _, marker := range headerMarkers {
		// Skip when the Server banner already says it ("Server:
		// cloudflare" plus Cf-Ray would report Cloudflare twice).
		if h.Get(marker.header) != "" &&
			!strings.EqualFold(strings.TrimSpace(h.Get("Server")), marker.name) {
			add(marker.name)
		}
	}
	for _, cookie := range h.Values("Set-Cookie") {
		name, _, _ := strings.Cut(cookie, "=")
		for _, marker := range cookieMarkers {
			if strings.EqualFold(strings.TrimSpace(name), marker.cookie) {
				add(marker.name)
			}
		}
	}
	page := string(body)
	for _, re := range []*regexp.Regexp{generatorNameFirstRe, generatorContentFirstRe} {
		if m := re.FindStringSubmatch(page); m != nil {
			add("Generator: " + m[1])
			break
		}
	}
	if m := angularVersionRe.FindStringSubmatch(page); m != nil {
		add("Angular " + m[1])
	}
	lower := strings.ToLower(page)
	for _, marker := range bodyMarkers {
		for _, needle := range marker.needles {
			if strings.Contains(lower, needle) {
				add(marker.name)
				break
			}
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
