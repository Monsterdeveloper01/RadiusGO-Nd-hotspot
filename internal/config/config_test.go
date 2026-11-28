package config_test

import (
	"testing"

	"github.com/joho/godotenv"
)

func TestGodotenv_Quotes(t *testing.T) {
	// 1. Quoted string
	envStrQuoted := `VOUCHER_PATTERN="n#d###"`
	envMap, err := godotenv.Unmarshal(envStrQuoted)
	if err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	if envMap["VOUCHER_PATTERN"] != "n#d###" {
		t.Fatalf("expected n#d###, got %q", envMap["VOUCHER_PATTERN"])
	}

	// 2. Unquoted string
	envStrUnquoted := `VOUCHER_PATTERN=n#d###`
	envMap2, err := godotenv.Unmarshal(envStrUnquoted)
	if err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}
	if envMap2["VOUCHER_PATTERN"] != "n#d###" {
		t.Fatalf("expected n#d###, got %q", envMap2["VOUCHER_PATTERN"])
	}
}
