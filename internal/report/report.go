// Package report renders a check.Report as text, JSON or CSV and
// exports it to a file, so a scan can be shared or archived.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/scanitsec/scanit-web-checks/internal/check"
)

// Formats supported by Export.
const (
	FormatCSV  = "csv"
	FormatJSON = "json"
	FormatTXT  = "txt"
)

// ValidFormat reports whether format is one Export understands.
func ValidFormat(format string) bool {
	switch strings.ToLower(format) {
	case FormatCSV, FormatJSON, FormatTXT, FormatHTML, FormatSARIF, FormatJUnit:
		return true
	}
	return false
}

// Sorted returns the findings with failures first, worst severity first,
// keeping the original order inside each group.
func Sorted(r *check.Report) []check.Finding {
	findings := append([]check.Finding(nil), r.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank(findings[i]) > severityRank(findings[j])
	})
	return findings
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

// Text writes the human-readable report: header, score and findings.
func Text(w io.Writer, r *check.Report) error {
	if _, err := fmt.Fprintf(w, "scanit-web-check: %s\n", r.FinalURL); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Status: %d   Score: %d/100   Grade: %s   Checked: %s\n\n",
		r.Status, r.Score, r.Grade, r.CheckedAt.Format(time.RFC3339)); err != nil {
		return err
	}
	for _, f := range Sorted(r) {
		mark := "PASS"
		if !f.Passed {
			mark = "FAIL"
		}
		if _, err := fmt.Fprintf(w, "[%s] %-6s %s\n       %s\n", mark, f.Severity, f.Title, f.Detail); err != nil {
			return err
		}
	}
	return nil
}

// JSON writes the report as indented JSON.
func JSON(w io.Writer, r *check.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// CSV writes one row per finding, with the scan context repeated on
// every row so the file stands alone in a spreadsheet.
func CSV(w io.Writer, r *check.Report) error {
	cw := csv.NewWriter(w)
	header := []string{"target", "final_url", "status", "checked_at", "score", "grade",
		"finding_id", "severity", "passed", "title", "detail"}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, f := range Sorted(r) {
		row := []string{
			r.Target, r.FinalURL, strconv.Itoa(r.Status),
			r.CheckedAt.Format(time.RFC3339), strconv.Itoa(r.Score), r.Grade,
			f.ID, string(f.Severity), strconv.FormatBool(f.Passed), f.Title, f.Detail,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// DefaultFilename builds scanit-<host>-<date>.<format> for a report.
func DefaultFilename(r *check.Report, format string) string {
	host := r.Target
	if u, err := url.Parse(r.FinalURL); err == nil && u.Host != "" {
		host = u.Host
	}
	host = strings.Map(func(c rune) rune {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' {
			return c
		}
		return '-'
	}, host)
	ext := strings.ToLower(format)
	if ext == FormatJUnit {
		ext = "xml"
	}
	return fmt.Sprintf("scanit-%s-%s.%s", host, r.CheckedAt.Format("2006-01-02"), ext)
}

// Export writes the report in format to path. An empty path uses
// DefaultFilename in the current directory. It returns the path used.
func Export(r *check.Report, format, path string) (string, error) {
	format = strings.ToLower(format)
	if !ValidFormat(format) {
		return "", fmt.Errorf("unsupported export format %q: use csv, json, txt, html, sarif or junit", format)
	}
	if path == "" {
		path = DefaultFilename(r, format)
	}
	file, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	switch format {
	case FormatCSV:
		err = CSV(file, r)
	case FormatJSON:
		err = JSON(file, r)
	case FormatTXT:
		err = Text(file, r)
	case FormatHTML:
		err = HTML(file, []*check.Report{r})
	case FormatSARIF:
		err = SARIF(file, []*check.Report{r})
	case FormatJUnit:
		err = JUnit(file, []*check.Report{r})
	}
	if err != nil {
		return "", err
	}
	return path, file.Close()
}
