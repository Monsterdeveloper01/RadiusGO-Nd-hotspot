package storage_test

import (
	"testing"

	"radius-core/internal/storage"
)

func TestParseDurationToSeconds(t *testing.T) {
	cases := []struct {
		input    string
		expected uint32
	}{
		{"4h", 14400},
		{"1d", 86400},
		{"30m", 1800},
		{"1w", 604800},
		{"1mo", 2592000},
		{"3600", 3600},
		{"", 0},
		{"  2H  ", 7200},
	}

	for _, c := range cases {
		got := storage.ParseDurationToSeconds(c.input)
		if got != c.expected {
			t.Errorf("input %q: expected %d, got %d", c.input, c.expected, got)
		}
	}
}

func TestFormatRateLimit(t *testing.T) {
	// 1. Explicit speed_limit takes precedence
	if got := storage.FormatRateLimit("10M/10M", "5", "5"); got != "10M/10M" {
		t.Errorf("expected 10M/10M, got %q", got)
	}

	// 2. Numeric upload/download
	if got := storage.FormatRateLimit("", "5", "10"); got != "5M/10M" {
		t.Errorf("expected 5M/10M, got %q", got)
	}

	// 3. String with units
	if got := storage.FormatRateLimit("", "512k", "2M"); got != "512K/2M" {
		t.Errorf("expected 512K/2M, got %q", got)
	}

	// 4. Empty
	if got := storage.FormatRateLimit("", "", ""); got != "" {
		t.Errorf("expected empty string, got %q", got)
	}
}

func TestNormalizeMAC(t *testing.T) {
	cases := []struct {
		input    string
		expected string
	}{
		{"44-d9-e7-aa-bb-cc", "44:D9:E7:AA:BB:CC"},
		{"44:d9:e7:aa:bb:cc", "44:D9:E7:AA:BB:CC"},
		{"  44:D9:E7:AA:BB:CC  ", "44:D9:E7:AA:BB:CC"},
		{"", ""},
	}

	for _, c := range cases {
		got := storage.NormalizeMAC(c.input)
		if got != c.expected {
			t.Errorf("input %q: expected %q, got %q", c.input, c.expected, got)
		}
	}
}
