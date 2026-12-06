package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/larryf1/jwtoken-tester/v2/internal/keyring"
	"github.com/larryf1/jwtoken-tester/v2/internal/server"
	"github.com/larryf1/jwtoken-tester/v2/internal/tokenfactory"
)

var Version string

type serveConfig struct {
	Listen             string
	Issuer             string
	DefaultTTL         time.Duration
	MaxTTL             time.Duration
	RotationPeriod     time.Duration
	GracePeriod        time.Duration
	Algorithms         string
	RateLimitRPS       float64
	RateLimitBurst     int
	Audience           string
	Scopes             string
	DiscoveryExtraJSON string
	RSABits            int
	AllowNegative      bool
}

type printTokenConfig struct {
	Issuer         string
	DefaultTTL     time.Duration
	MaxTTL         time.Duration
	Algorithms     string
	Claims         string
	Profile        string
	Alg            string
	Headers        string
	RSABits        int
	KID            string
	Typ            string
	CTY            string
	Corrupt        string
	DuplicateClaim string
	HMACSecretFile string
}

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	os.Exit(run(os.Args, os.Stdin, os.Stdout, os.Stderr, logger))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, logger *slog.Logger) int {
	if len(args) < 2 {
		printUsage(stdout)
		return 1
	}

	switch args[1] {
	case "serve":
		runServe(logger, args[2:])
	case "print-token":
		return runPrintToken(logger, args[2:], stdout)
	case "decode":
		return runDecodeCommand(args[2:], stdin, stdout, stderr)
	case "verify":
		return runVerifyCommand(args[2:], stdin, stdout, stderr)
	case "healthcheck":
		runHealthcheck(args[2:])
	case "help", "-h", "--help":
		printUsage(stdout)
	default:
		if _, err := fmt.Fprintf(stderr, "unknown command: %s\n", args[1]); err != nil {
			return 1
		}
		printUsage(stdout)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `jwtoken-tester - ephemeral JWT/JWKS test issuer

Usage:
  jwtoken-tester <command> [flags]

Commands:
  serve         Run the HTTP server (default)
  print-token   Generate a single JWT and print it to stdout
  decode        Decode a JWT header and claims without verifying
  verify        Verify a JWT against a JWKS URL, file, or discovered issuer
  healthcheck   Probe the local server's health endpoint
  help          Show this help

Examples:
  jwtoken-tester serve
  jwtoken-tester serve --listen 0.0.0.0:8080 --issuer https://test.example.com
  jwtoken-tester print-token --sub user-123 --aud my-service --alg RS256
  jwtoken-tester print-token --claims '{"sub":"user-1","roles":["admin"]}'
  jwtoken-tester decode "$ACCESS_TOKEN"
  jwtoken-tester verify --jwks http://127.0.0.1:8080/.well-known/jwks.json "$ACCESS_TOKEN"
  jwtoken-tester verify --issuer http://127.0.0.1:8080 --aud my-service --json "$ACCESS_TOKEN"`)
}

func runServe(logger *slog.Logger, args []string) {
	cfg, err := loadServeConfig(args, os.Stderr)
	if err != nil {
		logger.Error("invalid serve configuration", "error", err)
		os.Exit(1)
	}

	Version = resolveVersion()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	enabledAlgs := parseAlgorithms(cfg.Algorithms)
	ring, err := keyring.New(cfg.GracePeriod, enabledAlgs, keyring.WithRSABits(cfg.RSABits))
	if err != nil {
		logger.Error("initializing key ring", "error", err)
		os.Exit(1)
	}
	ring.StartRotation(ctx, cfg.RotationPeriod, logger)

	discoveryExtra, err := parseDiscoveryExtra(cfg.DiscoveryExtraJSON)
	if err != nil {
		logger.Error("invalid discovery extra metadata", "error", err)
		os.Exit(1)
	}

	factory := tokenfactory.NewFactory(ring, cfg.Issuer, cfg.DefaultTTL, cfg.MaxTTL)
	srv := server.New(ring, factory, cfg.Issuer, Version, cfg.RateLimitRPS, cfg.RateLimitBurst,
		server.WithLogger(logger),
		server.WithAudience(cfg.Audience),
		server.WithScopes(parseScopes(cfg.Scopes)),
		server.WithDiscoveryExtra(discoveryExtra),
		server.WithAllowNegativeTokens(cfg.AllowNegative),
	)
	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		logger.Info("jwtoken-tester listening",
			"addr", cfg.Listen,
			"issuer", cfg.Issuer,
			"default_ttl", cfg.DefaultTTL.String(),
			"max_ttl", cfg.MaxTTL.String(),
			"algorithms", cfg.Algorithms,
			"rate_limit_rps", cfg.RateLimitRPS,
			"rate_limit_burst", cfg.RateLimitBurst,
		)
		logger.Warn("TEST ISSUER ONLY: keys are generated in memory and never persisted; do not expose to production traffic")
		warnIfRemoteBind(logger, cfg.Listen)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server exited unexpectedly", "error", err)
			stop()
		}
	}()

	<-ctx.Done()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
	}
	srv.Close()
	logger.Info("stopped; ephemeral signing keys discarded")
}

// defaultServeConfig resolves every serve setting from the environment. Flags
// parsed by loadServeConfig override these values.
func defaultServeConfig() serveConfig {
	rsaBits, err := strconv.Atoi(envStr("RSA_BITS", "2048"))
	if err != nil {
		rsaBits = -1
	}
	allowNegative, err := strconv.ParseBool(envStr("ALLOW_NEGATIVE_TOKENS", "false"))
	if err != nil {
		allowNegative = false
	}
	return serveConfig{
		Listen:             envStr("LISTEN", "127.0.0.1:8080"),
		Issuer:             envStr("ISSUER", "http://127.0.0.1:8080"),
		DefaultTTL:         envDur("DEFAULT_TTL", time.Hour),
		MaxTTL:             envDur("MAX_TTL", 24*time.Hour),
		RotationPeriod:     envDur("ROTATION_INTERVAL", 30*time.Minute),
		GracePeriod:        envDur("GRACE_PERIOD", 25*time.Hour),
		Algorithms:         envStr("ALGORITHMS", "RS256,ES256,EdDSA"),
		RateLimitRPS:       envFloat("RATE_LIMIT_RPS", 100),
		RateLimitBurst:     envInt("RATE_LIMIT_BURST", 200),
		Audience:           envStr("AUDIENCE", ""),
		Scopes:             envStr("SCOPES", ""),
		DiscoveryExtraJSON: envStr("DISCOVERY_EXTRA_JSON", ""),
		RSABits:            rsaBits,
		AllowNegative:      allowNegative,
	}
}

func registerServeFlags(fs *flag.FlagSet, cfg *serveConfig) {
	fs.StringVar(&cfg.Listen, "listen", cfg.Listen, "address to bind (env LISTEN)")
	fs.StringVar(&cfg.Issuer, "issuer", cfg.Issuer, "external issuer / base URL (env ISSUER)")
	fs.DurationVar(&cfg.DefaultTTL, "default-ttl", cfg.DefaultTTL, "lifetime when exp omitted (env DEFAULT_TTL)")
	fs.DurationVar(&cfg.MaxTTL, "max-ttl", cfg.MaxTTL, "maximum token lifetime, 0 disables cap (env MAX_TTL)")
	fs.DurationVar(&cfg.RotationPeriod, "rotation-interval", cfg.RotationPeriod, "key rotation cadence, 0 disables (env ROTATION_INTERVAL)")
	fs.DurationVar(&cfg.GracePeriod, "grace-period", cfg.GracePeriod, "retired keys stay published this long (env GRACE_PERIOD)")
	fs.StringVar(&cfg.Algorithms, "algorithms", cfg.Algorithms, "comma-separated algorithms to enable: RS256,ES256,EdDSA (env ALGORITHMS)")
	fs.Float64Var(&cfg.RateLimitRPS, "rate-limit-rps", cfg.RateLimitRPS, "requests per second per IP (env RATE_LIMIT_RPS)")
	fs.IntVar(&cfg.RateLimitBurst, "rate-limit-burst", cfg.RateLimitBurst, "burst allowance per IP (env RATE_LIMIT_BURST)")
	fs.StringVar(&cfg.Audience, "audience", cfg.Audience, "aud claim for /oauth/token tokens, empty omits it (env AUDIENCE)")
	fs.StringVar(&cfg.Scopes, "scopes", cfg.Scopes, "comma-separated scopes advertised in discovery (env SCOPES)")
	fs.StringVar(&cfg.DiscoveryExtraJSON, "discovery-extra-json", cfg.DiscoveryExtraJSON, "JSON object merged into discovery metadata (env DISCOVERY_EXTRA_JSON)")
	fs.IntVar(&cfg.RSABits, "rsa-bits", cfg.RSABits, "RSA modulus bits (env RSA_BITS)")
	fs.BoolVar(&cfg.AllowNegative, "allow-negative-tokens", cfg.AllowNegative, "enable negative token controls on /token (env ALLOW_NEGATIVE_TOKENS)")
}

// loadServeConfig parses serve flags over environment defaults and validates
// settings that must fail before the server starts.
func loadServeConfig(args []string, output io.Writer) (serveConfig, error) {
	cfg := defaultServeConfig()
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(output)
	registerServeFlags(fs, &cfg)
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	flagSet := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { flagSet[f.Name] = true })
	if raw := os.Getenv("ALLOW_NEGATIVE_TOKENS"); raw != "" && !flagSet["allow-negative-tokens"] {
		if _, err := strconv.ParseBool(raw); err != nil {
			return cfg, errors.New("ALLOW_NEGATIVE_TOKENS must be a boolean")
		}
	}
	if raw := os.Getenv("RSA_BITS"); raw != "" && !flagSet["rsa-bits"] {
		if _, err := strconv.Atoi(raw); err != nil {
			return cfg, errors.New("RSA_BITS must be an integer")
		}
	}
	if _, err := parseDiscoveryExtra(cfg.DiscoveryExtraJSON); err != nil {
		return cfg, err
	}
	if cfg.RSABits < 1024 {
		return cfg, errors.New("RSA_BITS must be an integer of at least 1024")
	}
	for _, alg := range parseAlgorithms(cfg.Algorithms) {
		if alg == "HS256" {
			return cfg, errors.New("HS256 is not supported by serve")
		}
		if alg == "none" {
			return cfg, errors.New("none is not a supported serve algorithm")
		}
	}
	return cfg, nil
}

// parseDiscoveryExtra validates DISCOVERY_EXTRA_JSON as a JSON object. An empty
// value disables the additive metadata escape hatch.
func parseDiscoveryExtra(raw string) (map[string]any, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var extra map[string]any
	if err := json.Unmarshal([]byte(raw), &extra); err != nil {
		return nil, fmt.Errorf("DISCOVERY_EXTRA_JSON must be a JSON object: %w", err)
	}
	if extra == nil {
		return nil, errors.New("DISCOVERY_EXTRA_JSON must be a JSON object, not null")
	}
	return extra, nil
}

func parseScopes(raw string) []string {
	var scopes []string
	for _, part := range strings.Split(raw, ",") {
		if scope := strings.TrimSpace(part); scope != "" {
			scopes = append(scopes, scope)
		}
	}
	return scopes
}

// resolveVersion returns the version baked in at build time. Builds without
// -ldflags fall back to the Semrel-maintained VERSION file, then to Go build
// metadata. It never returns a "dev" placeholder.
func resolveVersion() string {
	if v := strings.TrimSpace(Version); v != "" && v != "dev" {
		return v
	}
	if versionBytes, err := os.ReadFile("VERSION"); err == nil {
		if v := strings.TrimSpace(string(versionBytes)); v != "" {
			return v
		}
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := strings.TrimPrefix(info.Main.Version, "v"); v != "" && v != "(devel)" {
			return v
		}
		if revision := vcsRevision(info); revision != "" {
			return "0.0.0-" + revision
		}
	}
	return "0.0.0-unknown"
}

func vcsRevision(info *debug.BuildInfo) string {
	var revision string
	var modified bool
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value
		case "vcs.modified":
			modified = setting.Value == "true"
		}
	}
	if revision == "" {
		return ""
	}
	if len(revision) > 7 {
		revision = revision[:7]
	}
	if modified {
		revision += "-dirty"
	}
	return revision
}

func runPrintToken(logger *slog.Logger, args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("print-token", flag.ExitOnError)
	rsaBits := 2048
	if raw := os.Getenv("RSA_BITS"); raw != "" {
		parsed, parseErr := strconv.Atoi(raw)
		if parseErr != nil {
			if !hasFlag(args, "rsa-bits") {
				logger.Error("invalid RSA_BITS", "error", "must be an integer")
				return 1
			}
		} else {
			rsaBits = parsed
		}
	}

	cfg := printTokenConfig{
		Issuer:     envStr("ISSUER", "http://127.0.0.1:8080"),
		DefaultTTL: envDur("DEFAULT_TTL", time.Hour),
		MaxTTL:     envDur("MAX_TTL", 24*time.Hour),
		Algorithms: envStr("ALGORITHMS", "RS256,ES256,EdDSA"),
		RSABits:    rsaBits,
	}

	fs.StringVar(&cfg.Issuer, "issuer", cfg.Issuer, "issuer URL for token (env ISSUER)")
	fs.DurationVar(&cfg.DefaultTTL, "default-ttl", cfg.DefaultTTL, "default token lifetime (env DEFAULT_TTL)")
	fs.DurationVar(&cfg.MaxTTL, "max-ttl", cfg.MaxTTL, "maximum token lifetime, 0 disables cap (env MAX_TTL)")
	fs.StringVar(&cfg.Algorithms, "algorithms", cfg.Algorithms, "comma-separated algorithms to enable (env ALGORITHMS)")
	fs.IntVar(&cfg.RSABits, "rsa-bits", cfg.RSABits, "RSA modulus bits (env RSA_BITS)")
	fs.StringVar(&cfg.KID, "kid", "", "protected key ID (env none)")
	fs.StringVar(&cfg.Typ, "typ", "JWT", "protected typ header")
	fs.StringVar(&cfg.CTY, "cty", "", "protected cty header")
	fs.StringVar(&cfg.Corrupt, "corrupt", "", "negative token defect: signature, payload, header, truncate, duplicate_claims")
	fs.StringVar(&cfg.DuplicateClaim, "duplicate-claim", "", "claim name to duplicate")
	fs.StringVar(&cfg.HMACSecretFile, "hmac-secret-file", "", "file containing the HS256 shared secret (or HMAC_SECRET env)")
	fs.StringVar(&cfg.Claims, "claims", "", `JSON object with custom claims (e.g. '{"sub":"user-1","roles":["admin"]}')`)
	fs.StringVar(&cfg.Profile, "profile", "", "claim profile: entra-id, auth0, keycloak, okta, cognito, or generic-oauth2")
	fs.StringVar(&cfg.Alg, "alg", "RS256", "signing algorithm: enabled asymmetric algorithm, HS256, or none")
	fs.StringVar(&cfg.Headers, "headers", "", `JSON object with extra JOSE headers`)

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if cfg.RSABits < 1024 {
		logger.Error("invalid RSA_BITS", "error", "must be at least 1024")
		return 1
	}

	enabledAlgs := parseAlgorithms(cfg.Algorithms)
	if len(enabledAlgs) == 0 {
		logger.Error("no algorithms enabled")
		return 1
	}

	ring, err := keyring.New(cfg.MaxTTL, enabledAlgs, keyring.WithRSABits(cfg.RSABits))
	if err != nil {
		logger.Error("initializing key ring", "error", err)
		return 1
	}

	factory := tokenfactory.NewFactory(ring, cfg.Issuer, cfg.DefaultTTL, cfg.MaxTTL)
	secret := []byte(os.Getenv("HMAC_SECRET"))
	if cfg.HMACSecretFile != "" {
		secret, err = os.ReadFile(cfg.HMACSecretFile)
		if err != nil {
			logger.Error("reading HMAC secret file", "error", err)
			return 1
		}
	}
	if len(secret) > 0 {
		factory.SetHMACSecret(secret)
	}

	var claims map[string]any
	if cfg.Claims != "" {
		if err := json.Unmarshal([]byte(cfg.Claims), &claims); err != nil {
			logger.Error("parsing claims", "error", err)
			return 1
		}
	}

	var headers map[string]any
	if cfg.Headers != "" {
		if err := json.Unmarshal([]byte(cfg.Headers), &headers); err != nil {
			logger.Error("parsing headers", "error", err)
			return 1
		}
	}

	resp, err := factory.Mint(&tokenfactory.Request{
		Profile: cfg.Profile,
		Claims:  claims,
		Alg:     cfg.Alg,
		Headers: headers,
		KID:     cfg.KID, Typ: cfg.Typ, CTY: cfg.CTY, Corrupt: cfg.Corrupt, DuplicateClaim: cfg.DuplicateClaim, AllowNegative: true,
	})
	if err != nil {
		logger.Error("minting token", "error", err)
		return 1
	}

	if _, err := fmt.Fprintln(stdout, resp.AccessToken); err != nil {
		logger.Error("writing token", "error", err)
		return 1
	}
	return 0
}

func hasFlag(args []string, name string) bool {
	for _, arg := range args {
		if arg == "--"+name || strings.HasPrefix(arg, "--"+name+"=") {
			return true
		}
	}
	return false
}

// runHealthcheck probes the local /healthz endpoint. It exists so a container
// healthcheck can use the statically linked binary instead of requiring curl or
// wget, which distroless images do not provide.
func runHealthcheck(args []string) {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)

	url := fs.String("url", "", "health endpoint URL (default derived from LISTEN)")
	timeout := fs.Duration("timeout", 3*time.Second, "probe timeout")

	if err := fs.Parse(args); err != nil {
		return
	}

	target := *url
	if target == "" {
		target = healthcheckURL(envStr("LISTEN", "127.0.0.1:8080"))
	}

	client := &http.Client{Timeout: *timeout}
	resp, err := client.Get(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck: %s returned %s\n", target, resp.Status)
		os.Exit(1)
	}
}

func healthcheckURL(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://127.0.0.1:8080/healthz"
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz"
}

func envStr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envDur(key string, def time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return def
	}
	return d
}

func envFloat(key string, def float64) float64 {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return def
	}
	return f
}

func envInt(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	i, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return i
}

func parseAlgorithms(s string) []keyring.Algorithm {
	var algs []keyring.Algorithm
	for _, part := range strings.Split(s, ",") {
		alg := strings.TrimSpace(part)
		if alg == "" {
			continue
		}
		algs = append(algs, keyring.Algorithm(alg))
	}
	return algs
}

func warnIfRemoteBind(logger *slog.Logger, addr string) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	switch host {
	case "", "localhost", "127.0.0.1", "::1":
		return
	}
	logger.Warn("binding a non-loopback address exposes this test issuer on the network", "host", host)
}
