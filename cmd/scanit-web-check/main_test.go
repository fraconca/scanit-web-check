package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExitCode(t *testing.T) {
	cases := []struct {
		score, failUnder, want int
	}{
		{38, 0, 0},   // gate disabled
		{38, 80, 3},  // below threshold
		{80, 80, 0},  // exactly at threshold passes
		{100, 80, 0}, // above threshold
		{0, 1, 3},    // lowest score, lowest gate
	}
	for _, c := range cases {
		if got := exitCode(c.score, c.failUnder); got != c.want {
			t.Errorf("exitCode(%d, %d) = %d, want %d", c.score, c.failUnder, got, c.want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.3.0", "0.3.0", 0},
		{"0.3.1", "0.3.0", 1},
		{"0.2.0", "0.3.0", -1},
		{"1.0.0", "0.9.9", 1},
		{"v0.3.0", "0.3.0", 0},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestLatestVersionFollowsOwnerMove(t *testing.T) {
	// A repository transfer inserts one hop: old owner releases/latest
	// redirects to the new owner's releases/latest, which then redirects
	// to the tag. Update must follow both.
	mux := http.NewServeMux()
	mux.HandleFunc("/old/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/new/releases/latest", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/new/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/new/releases/tag/v9.9.9", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	got, err := latestVersionFrom(srv.Client(), srv.URL+"/old/releases/latest")
	if err != nil {
		t.Fatalf("latestVersionFrom: %v", err)
	}
	if got != "9.9.9" {
		t.Errorf("latestVersionFrom = %q, want 9.9.9", got)
	}
}

func TestVerifyChecksum(t *testing.T) {
	archive := []byte("fake archive")
	sum := sha256.Sum256(archive)
	checksums := hex.EncodeToString(sum[:]) + "  scanit-web-check_linux_amd64.tar.gz\n"
	if err := verifyChecksum(archive, "scanit-web-check_linux_amd64.tar.gz", checksums); err != nil {
		t.Errorf("valid checksum rejected: %v", err)
	}
	if err := verifyChecksum([]byte("tampered"), "scanit-web-check_linux_amd64.tar.gz", checksums); err == nil {
		t.Error("tampered archive accepted")
	}
	if err := verifyChecksum(archive, "scanit-web-check_darwin_arm64.tar.gz", checksums); err == nil {
		t.Error("missing checksum entry accepted")
	}
}
