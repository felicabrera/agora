// Package config loads the API server's configuration from the environment.
//
// Environment rather than a file, for one reason: the values that will be added
// here as the system grows (database DSN, log signing keys) are secrets, and a
// config file is something people commit by accident.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// Config is the API server's runtime configuration.
type Config struct {
	// Addr is the listen address, e.g. ":8080".
	Addr string
	// ReadHeaderTimeout bounds how long a client may take to send its headers.
	// Without it a slowloris client can hold a connection open indefinitely.
	ReadHeaderTimeout time.Duration
	// ShutdownTimeout bounds graceful shutdown.
	ShutdownTimeout time.Duration
	// LogLevel is one of debug, info, warn, error.
	LogLevel string
	// Cedula configures authentication with the identity card.
	Cedula Cedula
}

// Cedula names the two authority certificates the identity card chains to and
// where the revocation list is. With no certificate configured the feature is
// off.
type Cedula struct {
	RootFile          string
	RootFingerprint   string
	IssuerFile        string
	IssuerFingerprint string
	CRLURL            string
}

// Enabled reports whether the certificates are configured.
func (c Cedula) Enabled() bool { return c.RootFile != "" }

// defaultCRLURL is the distribution point in the certification practice
// statement of the Ministerio del Interior authority.
const defaultCRLURL = "http://ca.minterior.gub.uy/crls/ca.crl"

// Load reads the configuration from the environment and applies defaults.
//
// A malformed value is an error, not a fallback. Silently substituting the
// default for an unparseable timeout means an operator who typed `30` instead of
// `30s` gets a server that looks configured and is not, and the only symptom is
// behaviour they did not ask for.
func Load() (*Config, error) {
	var errs []error
	pick := func(key string, def time.Duration) time.Duration {
		d, err := envDuration(key, def)
		if err != nil {
			errs = append(errs, err)
		}
		return d
	}

	c := &Config{
		Addr:              env("AGORA_ADDR", ":8080"),
		ReadHeaderTimeout: pick("AGORA_READ_HEADER_TIMEOUT", 10*time.Second),
		ShutdownTimeout:   pick("AGORA_SHUTDOWN_TIMEOUT", 15*time.Second),
		LogLevel:          env("AGORA_LOG_LEVEL", "info"),
		Cedula: Cedula{
			RootFile:          env("AGORA_CEDULA_ROOT", ""),
			RootFingerprint:   env("AGORA_CEDULA_ROOT_SHA256", ""),
			IssuerFile:        env("AGORA_CEDULA_ISSUER", ""),
			IssuerFingerprint: env("AGORA_CEDULA_ISSUER_SHA256", ""),
			CRLURL:            env("AGORA_CEDULA_CRL_URL", defaultCRLURL),
		},
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) validate() error {
	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("config: AGORA_LOG_LEVEL must be one of debug, info, warn, error; got %q", c.LogLevel)
	}
	if c.Addr == "" {
		return fmt.Errorf("config: AGORA_ADDR must not be empty")
	}
	return c.Cedula.validate()
}

// validate rejects a half configured feature: an operator who set three of the
// four values means to have it on.
func (c Cedula) validate() error {
	set := 0
	for _, v := range []string{c.RootFile, c.RootFingerprint, c.IssuerFile, c.IssuerFingerprint} {
		if v != "" {
			set++
		}
	}
	if set != 0 && set != 4 {
		return errors.New("config: AGORA_CEDULA_ROOT, AGORA_CEDULA_ROOT_SHA256, AGORA_CEDULA_ISSUER and AGORA_CEDULA_ISSUER_SHA256 go together")
	}
	u, err := url.Parse(c.CRLURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("config: AGORA_CEDULA_CRL_URL must be an http or https URL")
	}
	return nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envDuration parses a duration, rejecting anything malformed or non-positive.
// A zero or negative timeout disables the protection it was meant to provide, so
// it is refused rather than applied.
func envDuration(key string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def, fmt.Errorf("config: %s=%q is not a duration (want a form like 10s or 1m): %w", key, v, err)
	}
	if d <= 0 {
		return def, fmt.Errorf("config: %s=%q must be positive; a non-positive timeout disables the limit", key, v)
	}
	return d, nil
}
