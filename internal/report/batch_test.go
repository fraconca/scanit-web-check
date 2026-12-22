package report

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/scanitsec/scanit-web-checks/internal/check"
)

func TestCompare(t *testing.T) {
	base := sampleReport()
	current := sampleReport()
	current.Score = 38
	current.Findings[0].Passed = false // HTTPS broke
	current.Findings[1].Passed = true  // CSP fixed
	d := Compare(base, current)
	if d.ScoreDelta != -10 || len(d.NewFails) != 1 || len(d.Fixed) != 1 || !d.Regressed() {
		t.Errorf("diff = %+v", d)
	}
	same := Compare(base, sampleReport())
	if same.Regressed() || same.StillFails != 1 {
		t.Errorf("unchanged diff = %+v", same)
	}
}

func TestLoadReportsSingleAndArray(t *testing.T) {
	dir := t.TempDir()
	single := filepath.Join(dir, "one.json")
	if _, err := Export(sampleReport(), "json", single); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadReports(single)
	if err != nil || len(loaded) != 1 {
		t.Fatalf("single: %v %d", err, len(loaded))
	}
	batch := filepath.Join(dir, "many.json")
	if _, err := ExportMany([]*check.Report{sampleReport(), sampleReport()}, "json", batch); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadReports(batch)
	if err != nil || len(loaded) != 2 {
		t.Fatalf("array: %v %d", err, len(loaded))
	}
}

func TestHistoryRoundTrip(t *testing.T) {
	t.Setenv("SCANIT_HOME", t.TempDir())
	r := sampleReport()
	if _, err := SaveHistory(r); err != nil {
		t.Fatal(err)
	}
	r2 := sampleReport()
	r2.CheckedAt = r.CheckedAt.Add(24 * time.Hour)
	r2.Score = 60
	if _, err := SaveHistory(r2); err != nil {
		t.Fatal(err)
	}
	history, err := History("example.com")
	if err != nil || len(history) != 2 || history[1].Score != 60 {
		t.Fatalf("history: %v %+v", err, history)
	}
	if _, err := os.Stat(filepath.Join(HistoryDir(), "example.com")); err != nil {
		t.Fatal(err)
	}
}

func TestHostKey(t *testing.T) {
	if HostKey("https://Example.COM/path") != "example.com" {
		t.Error("host key should lowercase the host")
	}
}
