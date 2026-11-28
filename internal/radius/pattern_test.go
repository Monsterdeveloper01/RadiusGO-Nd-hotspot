package radius_test

import (
	"testing"

	"radius-core/internal/radius"
)

func TestMatchVoucher_NDPattern(t *testing.T) {
	pattern := "n#d###"

	validCases := []string{
		"n1d842",
		"nad992",
		"nKd331",
		"N1D842",
		"n0d000",
		"nZdXyZ",
		"n8dvip",
	}

	for _, user := range validCases {
		if !radius.MatchVoucher(pattern, user) {
			t.Errorf("expected %s to match pattern %s", user, pattern)
		}
	}

	invalidCases := []string{
		"123456",      // RLRadius numeric voucher
		"rl_voucher",  // RLRadius custom voucher
		"nd1234",      // char 1 is 'd', but pattern requires char 2 to be 'd'
		"n1d84",       // 5 chars (too short)
		"n1d8429",     // 7 chars (too long)
		"admin",       // standard admin username
		"go1234",      // different prefix
		"m1d842",      // first char is 'm', not 'n'
		"n1x842",      // third char is 'x', not 'd'
	}

	for _, user := range invalidCases {
		if radius.MatchVoucher(pattern, user) {
			t.Errorf("expected %s to NOT match pattern %s", user, pattern)
		}
	}
}

func TestMatchVoucher_MultiplePatterns(t *testing.T) {
	pattern := "n#d###, go"

	if !radius.MatchVoucher(pattern, "n1d842") {
		t.Errorf("expected n1d842 to match")
	}
	if !radius.MatchVoucher(pattern, "go1234") {
		t.Errorf("expected go1234 to match")
	}
	if !radius.MatchVoucher(pattern, "goa234") {
		t.Errorf("expected goa234 to match")
	}
	if radius.MatchVoucher(pattern, "123456") {
		t.Errorf("expected 123456 to be rejected")
	}
}

func TestMatchVoucher_WildcardAndPrefix(t *testing.T) {
	// Wildcard test
	if !radius.MatchVoucher("n#d*", "n1d842999") {
		t.Errorf("expected n1d842999 to match wildcard n#d*")
	}

	// Plain prefix test
	if !radius.MatchVoucher("go", "go999") {
		t.Errorf("expected go999 to match prefix go")
	}

	// Empty pattern allows everything
	if !radius.MatchVoucher("", "anything") {
		t.Errorf("expected empty pattern to allow anything")
	}
}
