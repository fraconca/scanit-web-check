package main

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	"github.com/fraconca/scanit-web-check/internal/check"
	"github.com/fraconca/scanit-web-check/internal/report"
)

// ANSI colours for the dashboard. The plain text report stays colourless
// so pipes, files and CI logs remain clean.
const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiCyan   = "\x1b[36m"
)

// runTUI shows the dashboard and a small menu to export the scan.
// Input is line based on purpose: it works in every terminal, over SSH
// and on Windows, with no extra dependency.
func runTUI(r *check.Report, in io.Reader, out io.Writer) {
	renderDashboard(out, r)
	scanner := bufio.NewScanner(in)
	for {
		fmt.Fprintf(out, "\n%sExport:%s [1] CSV  [2] JSON  [3] TXT  [q] quit\n> ", ansiBold, ansiReset)
		if !scanner.Scan() {
			fmt.Fprintln(out)
			return
		}
		var format string
		switch strings.ToLower(strings.TrimSpace(scanner.Text())) {
		case "1", "csv":
			format = report.FormatCSV
		case "2", "json":
			format = report.FormatJSON
		case "3", "txt":
			format = report.FormatTXT
		case "q", "quit", "exit", "":
			return
		default:
			fmt.Fprintln(out, "Unknown option, pick 1, 2, 3 or q.")
			continue
		}
		path, err := report.Export(r, format, "")
		if err != nil {
			fmt.Fprintf(out, "%sExport failed:%s %v\n", ansiRed, ansiReset, err)
			continue
		}
		fmt.Fprintf(out, "%sSaved%s %s\n", ansiGreen, ansiReset, path)
	}
}

func renderDashboard(out io.Writer, r *check.Report) {
	const width = 64
	line := strings.Repeat("─", width)
	fmt.Fprintf(out, "\n%s╭%s╮%s\n", ansiCyan, line, ansiReset)
	fmt.Fprintf(out, "%s│%s %sscanit-web-check%s  %s\n", ansiCyan, ansiReset, ansiBold, ansiReset, r.FinalURL)
	fmt.Fprintf(out, "%s│%s Status %d   Checked %s\n", ansiCyan, ansiReset, r.Status, r.CheckedAt.Format("2006-01-02 15:04"))
	fmt.Fprintf(out, "%s│%s\n", ansiCyan, ansiReset)
	fmt.Fprintf(out, "%s│%s %sScore %d/100  Grade %s%s  %s\n",
		ansiCyan, ansiReset, scoreColour(r.Score), r.Score, r.Grade, ansiReset, scoreBar(r.Score, 30))
	fmt.Fprintf(out, "%s╰%s╯%s\n\n", ansiCyan, line, ansiReset)

	passed, failed := 0, 0
	for _, f := range report.Sorted(r) {
		if f.Passed {
			passed++
			fmt.Fprintf(out, "  %s✓%s %-6s %s\n", ansiGreen, ansiReset, f.Severity, f.Title)
		} else {
			failed++
			fmt.Fprintf(out, "  %s✗%s %s%-6s%s %s\n", ansiRed, ansiReset, severityColour(f.Severity), f.Severity, ansiReset, f.Title)
			fmt.Fprintf(out, "      %s%s%s\n", ansiDim, f.Detail, ansiReset)
		}
	}
	fmt.Fprintf(out, "\n  %s%d passed%s   %s%d failed%s\n",
		ansiGreen, passed, ansiReset, ansiRed, failed, ansiReset)
}

func scoreBar(score, width int) string {
	filled := score * width / 100
	return scoreColour(score) + strings.Repeat("█", filled) + ansiDim +
		strings.Repeat("░", width-filled) + ansiReset
}

func scoreColour(score int) string {
	switch {
	case score >= 80:
		return ansiGreen
	case score >= 50:
		return ansiYellow
	default:
		return ansiRed
	}
}

func severityColour(s check.Severity) string {
	switch s {
	case check.SeverityHigh:
		return ansiRed
	case check.SeverityMedium:
		return ansiYellow
	default:
		return ansiDim
	}
}
