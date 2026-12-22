package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/scanitsec/scanit-web-checks/internal/check"
)

// HostKey normalises a target or final URL to its host, for matching a
// fresh scan against a baseline or a history folder.
func HostKey(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return strings.ToLower(u.Host)
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

// LoadReports reads a baseline file: one report object or an array of
// them, as written by --export json.
func LoadReports(path string) ([]*check.Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var many []*check.Report
	if err := json.Unmarshal(data, &many); err == nil {
		return many, nil
	}
	var one check.Report
	if err := json.Unmarshal(data, &one); err != nil {
		return nil, fmt.Errorf("invalid baseline %s: %w", path, err)
	}
	return []*check.Report{&one}, nil
}

// Diff compares a fresh report against its baseline.
type Diff struct {
	Target     string
	ScoreDelta int
	NewFails   []check.Finding
	Fixed      []check.Finding
	StillFails int
}

// Regressed reports whether the scan got worse: score dropped or a new
// failure appeared.
func (d Diff) Regressed() bool { return d.ScoreDelta < 0 || len(d.NewFails) > 0 }

// Compare diffs current against baseline by finding ID.
func Compare(baseline, current *check.Report) Diff {
	was := map[string]bool{}
	for _, f := range baseline.Findings {
		was[f.ID] = f.Passed
	}
	d := Diff{Target: current.FinalURL, ScoreDelta: current.Score - baseline.Score}
	for _, f := range current.Findings {
		passedBefore, known := was[f.ID]
		switch {
		case !f.Passed && (!known || passedBefore):
			d.NewFails = append(d.NewFails, f)
		case !f.Passed:
			d.StillFails++
		case f.Passed && known && !passedBefore:
			d.Fixed = append(d.Fixed, f)
		}
	}
	return d
}

// TextDiff writes one diff block.
func TextDiff(w io.Writer, d Diff) {
	sign := "+"
	if d.ScoreDelta < 0 {
		sign = ""
	}
	fmt.Fprintf(w, "diff %s: score %s%d, %d new failure(s), %d fixed, %d still failing\n",
		d.Target, sign, d.ScoreDelta, len(d.NewFails), len(d.Fixed), d.StillFails)
	for _, f := range d.NewFails {
		fmt.Fprintf(w, "  NEW   [%s] %s\n", f.Severity, f.Title)
	}
	for _, f := range d.Fixed {
		fmt.Fprintf(w, "  FIXED %s\n", f.Title)
	}
}

// Summary writes the worst-first table for a batch.
func Summary(w io.Writer, reports []*check.Report) {
	sorted := append([]*check.Report(nil), reports...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Score < sorted[j].Score })
	fmt.Fprintf(w, "%-40s %6s %5s %7s\n", "TARGET", "SCORE", "GRADE", "FAILED")
	for _, r := range sorted {
		failed := 0
		for _, f := range r.Findings {
			if !f.Passed {
				failed++
			}
		}
		fmt.Fprintf(w, "%-40s %6d %5s %7d\n", truncate(r.FinalURL, 40), r.Score, r.Grade, failed)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

// ExportMany writes a batch in one file: JSON array, CSV rows for every
// finding of every target, or concatenated text reports.
func ExportMany(reports []*check.Report, format, path string) (string, error) {
	format = strings.ToLower(format)
	if !ValidFormat(format) {
		return "", fmt.Errorf("unsupported export format %q: use csv, json, txt, html, sarif or junit", format)
	}
	if len(reports) == 1 {
		return Export(reports[0], format, path)
	}
	if path == "" {
		ext := format
		if ext == FormatJUnit {
			ext = "xml"
		}
		path = fmt.Sprintf("scanit-batch-%s.%s", time.Now().Format("2006-01-02"), ext)
	}
	file, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	switch format {
	case FormatJSON:
		enc := json.NewEncoder(file)
		enc.SetIndent("", "  ")
		err = enc.Encode(reports)
	case FormatCSV:
		cw := csv.NewWriter(file)
		_ = cw.Write([]string{"target", "final_url", "status", "checked_at", "score", "grade",
			"finding_id", "severity", "passed", "title", "detail"})
		for _, r := range reports {
			for _, f := range Sorted(r) {
				_ = cw.Write([]string{r.Target, r.FinalURL, strconv.Itoa(r.Status),
					r.CheckedAt.Format(time.RFC3339), strconv.Itoa(r.Score), r.Grade,
					f.ID, string(f.Severity), strconv.FormatBool(f.Passed), f.Title, f.Detail})
			}
		}
		cw.Flush()
		err = cw.Error()
	case FormatHTML:
		err = HTML(file, reports)
	case FormatSARIF:
		err = SARIF(file, reports)
	case FormatJUnit:
		err = JUnit(file, reports)
	case FormatTXT:
		for i, r := range reports {
			if i > 0 {
				fmt.Fprintln(file)
			}
			if err = Text(file, r); err != nil {
				break
			}
		}
	}
	if err != nil {
		return "", err
	}
	return path, file.Close()
}

// HistoryDir is ~/.scanit/history unless SCANIT_HOME overrides it.
func HistoryDir() string {
	if home := os.Getenv("SCANIT_HOME"); home != "" {
		return filepath.Join(home, "history")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".scanit", "history")
	}
	return filepath.Join(home, ".scanit", "history")
}

// SaveHistory stores one scan as JSON under history/<host>/<timestamp>.json.
func SaveHistory(r *check.Report) (string, error) {
	dir := filepath.Join(HistoryDir(), HostKey(r.FinalURL))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, r.CheckedAt.Format("2006-01-02T150405")+".json")
	file, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	if err := JSON(file, r); err != nil {
		return "", err
	}
	return path, file.Close()
}

// History lists saved scans for a host, oldest first.
func History(host string) ([]*check.Report, error) {
	dir := filepath.Join(HistoryDir(), HostKey(host))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var reports []*check.Report
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		loaded, err := LoadReports(filepath.Join(dir, e.Name()))
		if err == nil {
			reports = append(reports, loaded...)
		}
	}
	sort.Slice(reports, func(i, j int) bool { return reports[i].CheckedAt.Before(reports[j].CheckedAt) })
	return reports, nil
}
