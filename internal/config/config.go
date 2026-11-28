package config

import (
	"log/slog"
	"os"
	"strconv"

	"github.com/joho/godotenv"
)

type Config struct {
	AuthPort       int
	AcctPort       int
	Secret         []byte
	HTTPHost       string
	HTTPPort       int
	APIToken       string
	LogLevel       string
	AllowedNAS     string
	AllowAnyNAS    bool
	VoucherPattern string
	VoucherPrefix  string
}

func Load() *Config {
	// Load .env if present (ignore error if missing, fallback to system env)
	_ = godotenv.Load()

	authPort := getEnvInt("RADIUS_AUTH_PORT", 1812)
	acctPort := getEnvInt("RADIUS_ACCT_PORT", 1813)
	secret := os.Getenv("RADIUS_SECRET")
	if secret == "" {
		secret = "testing123"
	}
	
	httpHost := os.Getenv("HTTP_HOST")
	if httpHost == "" {
		httpHost = "127.0.0.1" // Secure by default: bind to localhost
	}
	httpPort := getEnvInt("HTTP_PORT", 8085)
	apiToken := os.Getenv("HTTP_API_TOKEN")

	logLevel := os.Getenv("LOG_LEVEL")
	if logLevel == "" {
		logLevel = "info"
	}

	allowedNAS := os.Getenv("RADIUS_ALLOWED_NAS")
	allowAnyNAS := true
	if val := os.Getenv("RADIUS_ALLOW_ANY_NAS"); val == "false" || val == "0" {
		allowAnyNAS = false
	}

	voucherPattern := os.Getenv("VOUCHER_PATTERN")
	if voucherPattern == "" {
		voucherPattern = os.Getenv("VOUCHER_PREFIX")
	}
	if voucherPattern == "" {
		voucherPattern = "n#d###"
	}

	return &Config{
		AuthPort:       authPort,
		AcctPort:       acctPort,
		Secret:         []byte(secret),
		HTTPHost:       httpHost,
		HTTPPort:       httpPort,
		APIToken:       apiToken,
		LogLevel:       logLevel,
		AllowedNAS:     allowedNAS,
		AllowAnyNAS:    allowAnyNAS,
		VoucherPattern: voucherPattern,
		VoucherPrefix:  voucherPattern,
	}
}

func getEnvInt(key string, fallback int) int {
	if val := os.Getenv(key); val != "" {
		if n, err := strconv.Atoi(val); err == nil {
			return n
		}
		slog.Warn("Invalid integer in env, using fallback", "key", key, "fallback", fallback)
	}
	return fallback
}
