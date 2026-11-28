package radius

import (
	"regexp"
	"strings"
	"sync"
)

var (
	patternRegexCache = make(map[string]*regexp.Regexp)
	patternCacheMu    sync.RWMutex
)

// MatchVoucher checks if a username matches the configured voucher pattern(s).
// Supports:
// 1. Template patterns with '#' representing any alphanumeric character [a-zA-Z0-9]
//    (e.g. "n#d###" matches "n1d842", "nad992", "nKd331", case-insensitively).
// 2. Wildcards '*' (zero or more characters) and '?' (single character).
// 3. Plain prefix (e.g. "go" matches anything starting with "go", case-insensitively).
// 4. Comma-separated multiple patterns (e.g. "n#d###,go").
// If pattern is empty, it returns true (no filtering).
func MatchVoucher(pattern, username string) bool {
	cleanPattern := strings.TrimSpace(pattern)
	if cleanPattern == "" {
		return true
	}

	cleanUser := strings.TrimSpace(username)
	if cleanUser == "" {
		return false
	}

	tokens := strings.Split(cleanPattern, ",")
	for _, token := range tokens {
		t := strings.TrimSpace(token)
		if t == "" {
			continue
		}
		if matchSinglePattern(t, cleanUser) {
			return true
		}
	}

	return false
}

func matchSinglePattern(pat, user string) bool {
	// If pattern contains '#' (alphanumeric placeholder), '?', or '*' (wildcard)
	if strings.ContainsAny(pat, "#?*") {
		re := getOrCreateRegex(pat)
		if re != nil {
			return re.MatchString(user)
		}
	}

	// Plain prefix fallback (case-insensitive)
	return strings.HasPrefix(strings.ToLower(user), strings.ToLower(pat))
}

func getOrCreateRegex(pat string) *regexp.Regexp {
	patternCacheMu.RLock()
	re, exists := patternRegexCache[pat]
	patternCacheMu.RUnlock()
	if exists {
		return re
	}

	patternCacheMu.Lock()
	defer patternCacheMu.Unlock()

	// Double check under write lock
	if re, exists := patternRegexCache[pat]; exists {
		return re
	}

	var sb strings.Builder
	sb.WriteString("^(?i)") // Case-insensitive matching from the beginning

	hasWildcardEnd := false
	for i, r := range pat {
		switch r {
		case '#':
			sb.WriteString("[a-zA-Z0-9]")
		case '?':
			sb.WriteString(".")
		case '*':
			sb.WriteString(".*")
			if i == len(pat)-1 {
				hasWildcardEnd = true
			}
		default:
			sb.WriteString(regexp.QuoteMeta(string(r)))
		}
	}

	// If pattern has a fixed length (e.g. n#d###), anchor to the end ($)
	if !hasWildcardEnd {
		sb.WriteString("$")
	}

	compiled, err := regexp.Compile(sb.String())
	if err != nil {
		return nil
	}

	patternRegexCache[pat] = compiled
	return compiled
}
