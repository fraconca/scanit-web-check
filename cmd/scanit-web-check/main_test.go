package main

import "testing"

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
