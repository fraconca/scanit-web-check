// Command scanit-web-check reports the public security posture of a
// website: headers, cookie flags, TLS and DNS email authentication.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/fraconca/scanit-web-check/internal/check"
	"github.com/fraconca/scanit-web-check/internal/report"
)

const version = "0.2.0"

func main() {
	var (
		asJSON    = flag.Bool("json", false, "print the report as JSON")
		timeout   = flag.Duration("timeout", 10*time.Second, "request timeout")
		showVer   = flag.Bool("version", false, "print version and exit")
		failUnder = flag.Int("fail-under", 0, "exit with code 3 when the score is below this threshold (0-100, for CI gates)")
		tui       = flag.Bool("tui", false, "show the interactive dashboard with export menu")
		export    = flag.String("export", "", "export the scan to a file: csv, json or txt")
		output    = flag.String("output", "", "export destination path (default: scanit-<host>-<date>.<format>)")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: scanit-web-check [flags] <domain-or-url>\n\n")
		fmt.Fprintf(os.Stderr, "Checks the public security posture of a website: response headers,\ncookie flags, TLS and DNS email authentication (SPF/DMARC).\n\nFlags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n  scanit-web-check example.com\n  scanit-web-check --json https://example.com\n  scanit-web-check --fail-under 80 example.com\n  scanit-web-check --tui example.com\n  scanit-web-check --export csv example.com\n")
	}
	flag.Parse()

	if *showVer {
		fmt.Println("scanit-web-check v" + version)
		return
	}
	if *failUnder < 0 || *failUnder > 100 {
		fmt.Fprintln(os.Stderr, "error: --fail-under must be between 0 and 100")
		os.Exit(2)
	}
	if *export != "" && !report.ValidFormat(*export) {
		fmt.Fprintln(os.Stderr, "error: --export must be csv, json or txt")
		os.Exit(2)
	}
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}

	rep, err := check.Run(context.Background(), flag.Arg(0), check.Options{Timeout: *timeout})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	switch {
	case *tui:
		runTUI(rep, os.Stdin, os.Stdout)
	case *asJSON:
		if err := report.JSON(os.Stdout, rep); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	default:
		if err := report.Text(os.Stdout, rep); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	}
	if *export != "" {
		path, err := report.Export(rep, *export, *output)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "exported %s\n", path)
	}
	if code := exitCode(rep.Score, *failUnder); code != 0 {
		fmt.Fprintf(os.Stderr, "score %d is below the --fail-under threshold %d\n", rep.Score, *failUnder)
		os.Exit(code)
	}
}

// exitCode returns 3 when a CI threshold is set and the score falls below
// it. A threshold of 0 disables the gate, so plain runs always exit 0
// after a successful check.
func exitCode(score, failUnder int) int {
	if failUnder > 0 && score < failUnder {
		return 3
	}
	return 0
}
