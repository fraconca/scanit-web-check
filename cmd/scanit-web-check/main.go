// Command scanit-web-check reports the public security posture of a
// website: headers, cookie flags, TLS and DNS email authentication.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/fraconca/scanit-web-check/internal/check"
)

const version = "0.1.0"

func main() {
	var (
		asJSON  = flag.Bool("json", false, "print the report as JSON")
		timeout = flag.Duration("timeout", 10*time.Second, "request timeout")
		showVer = flag.Bool("version", false, "print version and exit")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: scanit-web-check [flags] <domain-or-url>\n\n")
		fmt.Fprintf(os.Stderr, "Checks the public security posture of a website: response headers,\ncookie flags, TLS and DNS email authentication (SPF/DMARC).\n\nFlags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n  scanit-web-check example.com\n  scanit-web-check --json https://example.com\n")
	}
	flag.Parse()

	if *showVer {
		fmt.Println("scanit-web-check v" + version)
		return
	}
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}

	report, err := check.Run(context.Background(), flag.Arg(0), check.Options{Timeout: *timeout})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}
	printText(report)
}

func printText(r *check.Report) {
	fmt.Printf("scanit-web-check: %s\n", r.FinalURL)
	fmt.Printf("Status: %d   Score: %d/100   Grade: %s\n\n", r.Status, r.Score, r.Grade)

	findings := append([]check.Finding(nil), r.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank(findings[i]) > severityRank(findings[j])
	})
	for _, f := range findings {
		mark := "PASS"
		if !f.Passed {
			mark = "FAIL"
		}
		fmt.Printf("[%s] %-6s %s\n       %s\n", mark, f.Severity, f.Title, f.Detail)
	}
}

func severityRank(f check.Finding) int {
	if f.Passed {
		return 0
	}
	switch f.Severity {
	case check.SeverityHigh:
		return 4
	case check.SeverityMedium:
		return 3
	case check.SeverityLow:
		return 2
	default:
		return 1
	}
}
