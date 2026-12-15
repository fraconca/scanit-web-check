package main

import (
	"crypto/sha256"
	"encoding/hex"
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
