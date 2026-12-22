package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scanitsec/scanit-web-checks/internal/check"
)

func sampleReport() *check.Report {
	return &check.Report{
		Target:    "example.com",
		FinalURL:  "https://example.com/",
		Status:    200,
		CheckedAt: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC),
		Score:     48,
		Grade:     "D",
		Findings: []check.Finding{
			{ID: "transport.https", Severity: check.SeverityInfo, Title: "HTTPS", Detail: "ok", Passed: true},
			{ID: "headers.csp", Severity: check.SeverityMedium, Title: "CSP missing", Detail: "no header", Passed: false},
		},
	}
}

func TestCSV(t *testing.T) {
	var buf bytes.Buffer
	if err := CSV(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("want header + 2 rows, got %d", len(rows))
	}
	// Failures come first.
	if rows[1][6] != "headers.csp" || rows[1][8] != "false" {
		t.Errorf("first data row = %v, want the CSP failure", rows[1])
	}
	if rows[1][4] != "48" || rows[1][5] != "D" {
		t.Errorf("scan context missing from row: %v", rows[1])
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	var decoded check.Report
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Score != 48 || len(decoded.Findings) != 2 {
		t.Errorf("round trip lost data: %+v", decoded)
	}
}

func TestText(t *testing.T) {
	var buf bytes.Buffer
	if err := Text(&buf, sampleReport()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"Score: 48/100", "[FAIL]", "[PASS]", "CSP missing"} {
		if !strings.Contains(out, want) {
			t.Errorf("text report missing %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "[FAIL]") > strings.Index(out, "[PASS]") {
		t.Errorf("failures should come first:\n%s", out)
	}
}

func TestExport(t *testing.T) {
	dir := t.TempDir()
	for _, format := range []string{"csv", "json", "txt"} {
		path, err := Export(sampleReport(), format, filepath.Join(dir, "scan."+format))
		if err != nil {
			t.Fatalf("export %s: %v", format, err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Size() == 0 {
			t.Errorf("export %s wrote nothing: %v", format, err)
		}
	}
	if _, err := Export(sampleReport(), "pdf", ""); err == nil {
		t.Error("unsupported format should error")
	}
}

func TestDefaultFilename(t *testing.T) {
	got := DefaultFilename(sampleReport(), "CSV")
	want := "scanit-example.com-2026-12-15.csv"
	if got != want {
		t.Errorf("DefaultFilename = %q, want %q", got, want)
	}
}
