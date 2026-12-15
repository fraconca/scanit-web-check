// Command scanit-web-check reports the public security posture of a
// website: headers, cookie flags, TLS and DNS email authentication.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fraconca/scanit-web-check/internal/check"
	"github.com/fraconca/scanit-web-check/internal/report"
)

const version = "0.3.0"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "update" {
		os.Exit(runUpdate())
	}
	if len(os.Args) > 1 && os.Args[1] == "history" {
		runHistory(os.Args[2:])
		return
	}
	var (
		asJSON      = flag.Bool("json", false, "print the report as JSON")
		timeout     = flag.Duration("timeout", 10*time.Second, "request timeout")
		showVer     = flag.Bool("version", false, "print version and exit")
		failUnder   = flag.Int("fail-under", 0, "exit with code 3 when the score is below this threshold (0-100, for CI gates)")
		tui         = flag.Bool("tui", false, "show the interactive dashboard with export menu (single target)")
		export      = flag.String("export", "", "export the scan to a file: csv, json, txt, html, sarif or junit")
		output      = flag.String("output", "", "export destination path (default: scanit-<host>-<date>.<format>)")
		file        = flag.String("file", "", "read targets from a file, one per line, # comments allowed")
		baseline    = flag.String("baseline", "", "compare against a previous --export json file and show the diff")
		saveHistory = flag.Bool("history", false, "save each scan under ~/.scanit/history/<host>/")
		quiet       = flag.Bool("quiet", false, "only print regressions (with --baseline) or failing targets, for cron")
		concurrency = flag.Int("concurrency", 5, "parallel scans when checking multiple targets")
		active      = flag.Bool("active", false, "also probe classic exposed files (.env, .git/config, backups); only on sites you own or may test")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: scanit-web-check [flags] <domain-or-url> [more targets...]\n       scanit-web-check history <domain>\n       scanit-web-check update\n\n")
		fmt.Fprintf(os.Stderr, "Checks the public security posture of a website: response headers,\ncookie flags, TLS and DNS email authentication (SPF/DMARC).\n\nFlags:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n  scanit-web-check example.com\n  scanit-web-check --tui example.com\n  scanit-web-check --export csv example.com\n  scanit-web-check --file clientes.txt --export csv\n  scanit-web-check --baseline last.json --quiet --file clientes.txt\n  scanit-web-check --history example.com\n  scanit-web-check history example.com\n  scanit-web-check update\n")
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
		fmt.Fprintln(os.Stderr, "error: --export must be csv, json, txt, html, sarif or junit")
		os.Exit(2)
	}
	if *concurrency < 1 {
		fmt.Fprintln(os.Stderr, "error: --concurrency must be at least 1")
		os.Exit(2)
	}
	targets := flag.Args()
	if *file != "" {
		fromFile, err := readTargets(*file)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		targets = append(targets, fromFile...)
	}
	targets = dedupe(targets)
	if len(targets) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	if *tui && len(targets) > 1 {
		fmt.Fprintln(os.Stderr, "error: --tui takes a single target")
		os.Exit(2)
	}

	var baselines map[string]*check.Report
	if *baseline != "" {
		loaded, err := report.LoadReports(*baseline)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		baselines = map[string]*check.Report{}
		for _, b := range loaded {
			baselines[report.HostKey(b.FinalURL)] = b
		}
	}

	reports, failures := scanAll(targets, *timeout, *concurrency, *active)
	for target, err := range failures {
		fmt.Fprintf(os.Stderr, "error: %s: %v\n", target, err)
	}
	if len(reports) == 0 {
		os.Exit(1)
	}

	if *saveHistory {
		for _, r := range reports {
			if _, err := report.SaveHistory(r); err != nil {
				fmt.Fprintln(os.Stderr, "error: saving history:", err)
			}
		}
	}

	regressed := printReports(reports, baselines, *asJSON, *quiet, *tui)

	if *export != "" {
		path, err := report.ExportMany(reports, *export, *output)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "exported %s\n", path)
	}
	for _, r := range reports {
		if code := exitCode(r.Score, *failUnder); code != 0 {
			fmt.Fprintf(os.Stderr, "%s score %d is below the --fail-under threshold %d\n", r.FinalURL, r.Score, *failUnder)
			os.Exit(code)
		}
	}
	if regressed {
		os.Exit(3)
	}
	if len(failures) > 0 {
		os.Exit(1)
	}
}

// printReports renders the batch and reports whether anything regressed
// against the baseline.
func printReports(reports []*check.Report, baselines map[string]*check.Report, asJSON, quiet, tui bool) bool {
	regressed := false
	var diffs []report.Diff
	for _, r := range reports {
		if base, ok := baselines[report.HostKey(r.FinalURL)]; ok {
			d := report.Compare(base, r)
			diffs = append(diffs, d)
			if d.Regressed() {
				regressed = true
			}
		}
	}
	switch {
	case tui:
		runTUI(reports[0], os.Stdin, os.Stdout)
	case asJSON:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if len(reports) == 1 {
			_ = enc.Encode(reports[0])
		} else {
			_ = enc.Encode(reports)
		}
	case quiet:
		if len(diffs) > 0 {
			for _, d := range diffs {
				if d.Regressed() {
					report.TextDiff(os.Stdout, d)
				}
			}
		} else {
			for _, r := range reports {
				for _, f := range r.Findings {
					if !f.Passed {
						fmt.Printf("%s score %d/%s has failing checks\n", r.FinalURL, r.Score, r.Grade)
						break
					}
				}
			}
		}
		return regressed
	default:
		if len(reports) > 1 {
			report.Summary(os.Stdout, reports)
			fmt.Println()
		}
		for i, r := range reports {
			if i > 0 {
				fmt.Println()
			}
			_ = report.Text(os.Stdout, r)
		}
	}
	for _, d := range diffs {
		fmt.Println()
		report.TextDiff(os.Stdout, d)
	}
	return regressed
}

func scanAll(targets []string, timeout time.Duration, concurrency int, active bool) ([]*check.Report, map[string]error) {
	type result struct {
		target string
		rep    *check.Report
		err    error
	}
	jobs := make(chan string)
	results := make(chan result)
	var wg sync.WaitGroup
	for i := 0; i < concurrency && i < len(targets); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				rep, err := check.Run(context.Background(), target, check.Options{Timeout: timeout, Active: active})
				results <- result{target, rep, err}
			}
		}()
	}
	go func() {
		for _, t := range targets {
			jobs <- t
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()
	byTarget := map[string]*check.Report{}
	failures := map[string]error{}
	for res := range results {
		if res.err != nil {
			failures[res.target] = res.err
		} else {
			byTarget[res.target] = res.rep
		}
	}
	var reports []*check.Report
	for _, t := range targets {
		if rep, ok := byTarget[t]; ok {
			reports = append(reports, rep)
		}
	}
	return reports, failures
}

func readTargets(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var targets []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	return targets, scanner.Err()
}

func dedupe(targets []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range targets {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func runHistory(args []string) {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "Usage: scanit-web-check history <domain>")
		os.Exit(2)
	}
	history, err := report.History(args[0])
	if err != nil || len(history) == 0 {
		fmt.Fprintf(os.Stderr, "no history for %s yet; run a scan with --history first\n", args[0])
		os.Exit(1)
	}
	for _, r := range history {
		fmt.Printf("%s  score %3d  grade %s  %s\n",
			r.CheckedAt.Format("2006-01-02 15:04"), r.Score, r.Grade, r.FinalURL)
	}
}

// exitCode returns 3 when a CI threshold is set and the score falls below
// it. A threshold of 0 disables the gate.
func exitCode(score, failUnder int) int {
	if failUnder > 0 && score < failUnder {
		return 3
	}
	return 0
}
