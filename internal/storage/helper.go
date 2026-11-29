package storage

import (
	"regexp"
	"strconv"
	"strings"
)

var durationRegex = regexp.MustCompile(`(?i)^\s*(\d+)\s*([a-z]*)\s*$`)

// ParseDurationToSeconds converts strings like "4h", "1d", "30m", "3600" into seconds.
func ParseDurationToSeconds(durationStr string) uint32 {
	clean := strings.TrimSpace(durationStr)
	if clean == "" {
		return 0
	}

	matches := durationRegex.FindStringSubmatch(clean)
	if len(matches) < 2 {
		return 0
	}

	val, err := strconv.ParseUint(matches[1], 10, 32)
	if err != nil {
		return 0
	}

	unit := ""
	if len(matches) >= 3 {
		unit = strings.ToLower(matches[2])
	}

	switch unit {
	case "m", "min", "mins", "minute", "minutes":
		return uint32(val * 60)
	case "h", "hr", "hrs", "hour", "hours":
		return uint32(val * 3600)
	case "d", "day", "days":
		return uint32(val * 86400)
	case "w", "week", "weeks":
		return uint32(val * 86400 * 7)
	case "mo", "month", "months":
		return uint32(val * 86400 * 30)
	default:
		// Default to raw seconds if no recognized unit
		return uint32(val)
	}
}

// FormatRateLimit formats bandwidth limits for the Mikrotik-Rate-Limit VSA (e.g. "5M/5M")
func FormatRateLimit(speedLimit, uploadLimit, downloadLimit string) string {
	s := strings.TrimSpace(speedLimit)
	if s != "" {
		return s
	}

	up := strings.TrimSpace(uploadLimit)
	down := strings.TrimSpace(downloadLimit)

	if up == "" && down == "" {
		return ""
	}

	normalize := func(v string) string {
		v = strings.TrimSpace(v)
		if v == "" {
			return "0"
		}
		// If purely numeric, append "M" for megabits
		if _, err := strconv.Atoi(v); err == nil {
			return v + "M"
		}
		return strings.ToUpper(v)
	}

	return normalize(up) + "/" + normalize(down)
}

// NormalizeMAC standardizes MAC addresses to uppercase colon-separated format (e.g. "AA:BB:CC:DD:EE:FF")
func NormalizeMAC(mac string) string {
	clean := strings.ToUpper(strings.TrimSpace(mac))
	clean = strings.ReplaceAll(clean, "-", ":")
	clean = strings.ReplaceAll(clean, ".", "")
	return clean
}
