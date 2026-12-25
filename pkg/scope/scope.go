package scope

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	stdpath "path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// ErrScopeNotFound is returned when no scope.yaml candidate file exists on disk.
var ErrScopeNotFound = errors.New("no scope.yaml found")

var slugRegex = regexp.MustCompile(`[^a-z0-9_-]+`)

// SanitizeSlug normalizes and confines a slug to safe alphanumeric, underscore, and dash characters,
// stripping URL schemes and path or query segments.
func SanitizeSlug(input string) string {
	lower := strings.ToLower(strings.TrimSpace(input))
	lower = strings.TrimPrefix(lower, "https://")
	lower = strings.TrimPrefix(lower, "http://")
	if idx := strings.IndexAny(lower, "/?#"); idx != -1 {
		lower = lower[:idx]
	}
	clean := slugRegex.ReplaceAllString(lower, "_")
	return strings.Trim(clean, "_")
}

// ScaffoldTargetScope generates a clean, hardened per-target scope.yaml
// under reports/<targetSlug>/scope.yaml if one does not already exist.
func ScaffoldTargetScope(rootDir, targetSlug, initialTarget string) (string, error) {
	if rootDir == "" || targetSlug == "" {
		return "", fmt.Errorf("rootDir and targetSlug are required")
	}
	targetSlug = SanitizeSlug(targetSlug)
	if targetSlug == "" {
		return "", fmt.Errorf("invalid targetSlug")
	}
	targetDir := filepath.Join(rootDir, "reports", targetSlug)
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create target reports directory: %w", err)
	}

	scopePath := filepath.Join(targetDir, "scope.yaml")
	if _, err := os.Stat(scopePath); err == nil {
		// File already exists; return existing path
		return scopePath, nil
	}

	_, host, _, _, _ := NormalizeTarget(initialTarget)
	targetWildcard := ""
	if host != "" {
		targetWildcard = fmt.Sprintf("*.%s", host)
	}

	var sb strings.Builder
	sb.WriteString("# Cybermes Target Scope Definition\n")
	sb.WriteString(fmt.Sprintf("target_slug: %q\n", targetSlug))
	sb.WriteString(fmt.Sprintf("name: %q\n", fmt.Sprintf("%s Engagement Scope", targetSlug)))
	sb.WriteString("dynamic_target_override: false\n\n")
	sb.WriteString("targets:\n")
	if targetWildcard != "" {
		sb.WriteString(fmt.Sprintf("  - %q\n", targetWildcard))
	}
	if initialTarget != "" {
		sb.WriteString(fmt.Sprintf("  - %q\n", initialTarget))
	}
	sb.WriteString("\nout_of_scope:\n")
	sb.WriteString("  - \"*.gov\"\n")
	sb.WriteString("  - \"*.mil\"\n")
	sb.WriteString("  - \"*.edu\"\n")
	sb.WriteString("  - \"*/logout\"\n")
	sb.WriteString("  - \"*/delete-account\"\n")

	if err := os.WriteFile(scopePath, []byte(sb.String()), 0644); err != nil {
		return "", fmt.Errorf("failed to write scaffold scope file: %w", err)
	}

	return scopePath, nil
}

// TestingAccount represents an authorized test account defined in scope.yaml.
type TestingAccount struct {
	Role     string `yaml:"role" json:"role"`
	Username string `yaml:"username" json:"username"`
	TokenEnv string `yaml:"token_env" json:"token_env"`
}

// ScopeConfig represents target scope definitions from scope.yaml.
//
// Two schema flavors are supported and merged:
//   - in_scope / out_of_scope (granular rule lists used by per-target files)
//   - targets (program-level allowlist used by the root scope.yaml)
type ScopeConfig struct {
	Name                  string           `yaml:"name" json:"name"`
	TargetSlug            string           `yaml:"target_slug" json:"target_slug"`
	DynamicTargetOverride bool             `yaml:"dynamic_target_override" json:"dynamic_target_override"`
	InScope               []string         `yaml:"in_scope" json:"in_scope"`
	OutOfScope            []string         `yaml:"out_of_scope" json:"out_of_scope"`
	Targets               []string         `yaml:"targets" json:"targets"`
	AllowIPs              *bool            `yaml:"allow_ips" json:"allow_ips,omitempty"`
	MaxRequests           int              `yaml:"max_requests" json:"max_requests"`
	NoiseProfile          string           `yaml:"noise_profile" json:"noise_profile,omitempty"`
	Restricted            map[string]bool  `yaml:"restricted" json:"restricted,omitempty"`
	TestingAccounts       []TestingAccount `yaml:"testing_accounts" json:"testing_accounts,omitempty"`
}

// NoiseProfileLimits maps a scope noise_profile ("off", "quiet", "balanced", "aggressive")
// to uniform (defaultRate, maxRate) requests-per-second caps across all active tools.
func NoiseProfileLimits(profile string) (defaultRate int, maxRate int) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "off":
		return 0, 0
	case "quiet":
		return 2, 5
	case "aggressive":
		return 25, 50
	default: // "balanced" or unset
		return 10, 25
	}
}

// EffectiveRateLimits returns the uniform (defaultRate, maxRate) caps for this scope config.
func (c *ScopeConfig) EffectiveRateLimits() (defaultRate int, maxRate int) {
	if c == nil {
		return NoiseProfileLimits("balanced")
	}
	return NoiseProfileLimits(c.NoiseProfile)
}

// IsUnrestricted reports whether the scope allows all targets without whitelist
// restrictions (either via dynamic_target_override: true or wildcard targets: ["*"]).
// A nil config is never considered unrestricted.
func (c *ScopeConfig) IsUnrestricted() bool {
	if c == nil {
		return false
	}
	if c.DynamicTargetOverride {
		return true
	}
	for _, t := range c.EffectiveInScope() {
		if strings.TrimSpace(t) == "*" {
			return true
		}
	}
	return false
}

// EffectiveInScope merges InScope and Targets into a single allowlist.
// A "*" entry acts as an allow-all wildcard (out_of_scope rules are still
// evaluated first, so explicit exclusions always win).
func (c *ScopeConfig) EffectiveInScope() []string {
	if c == nil {
		return nil
	}
	merged := make([]string, 0, len(c.InScope)+len(c.Targets))
	merged = append(merged, c.InScope...)
	merged = append(merged, c.Targets...)
	return merged
}

// IsSensitiveDomain returns true if host belongs to protected government, military, or academic TLDs.
func IsSensitiveDomain(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if hHost, _, err := net.SplitHostPort(h); err == nil {
		h = hHost
	}
	return strings.HasSuffix(h, ".gov") || strings.HasSuffix(h, ".mil") || strings.HasSuffix(h, ".edu")
}

// ValidationResult contains the outcome of a target scope evaluation.
type ValidationResult struct {
	Allowed    bool   `json:"allowed"`
	Target     string `json:"target"`
	Host       string `json:"host"`
	Port       string `json:"port,omitempty"`
	Path       string `json:"path,omitempty"`
	MatchedBy  string `json:"matched_by,omitempty"`
	Reason     string `json:"reason"`
	ScopeFound bool   `json:"scope_found"`
}

// ParseScopeYAML parses raw YAML bytes into a ScopeConfig.
func ParseScopeYAML(data []byte) (*ScopeConfig, error) {
	var cfg ScopeConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse scope YAML: %w", err)
	}
	return &cfg, nil
}

// ParseScopeFile reads and parses a scope configuration file.
func ParseScopeFile(filePath string) (*ScopeConfig, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read scope file '%s': %w", filePath, err)
	}
	return ParseScopeYAML(data)
}

// FindScopeConfig locates the appropriate scope.yaml file for a target.
// It searches in reports/<targetSlug>/scope.yaml, then root/scope.yaml.
func FindScopeConfig(rootDir string, targetSlug string) (*ScopeConfig, string, error) {
	candidates := make([]string, 0, 4)
	if targetSlug != "" && rootDir != "" {
		candidates = append(candidates,
			filepath.Join(rootDir, "reports", targetSlug, "scope.yaml"),
			filepath.Join(rootDir, "reports", targetSlug, "scope.yml"),
		)
	}
	if rootDir != "" {
		candidates = append(candidates,
			filepath.Join(rootDir, "scope.yaml"),
			filepath.Join(rootDir, "scope.yml"),
		)
	}

	for _, path := range candidates {
		fi, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, path, fmt.Errorf("cannot access scope config at '%s': %w", path, err)
		}
		if !fi.IsDir() {
			cfg, err := ParseScopeFile(path)
			if err != nil {
				return nil, path, fmt.Errorf("malformed scope config at '%s': %w", path, err)
			}
			return cfg, path, nil
		}
	}

	return nil, "", fmt.Errorf("%w for target '%s'", ErrScopeNotFound, targetSlug)
}

// NormalizeTarget parses and normalizes a target input (URL, domain, or IP:Port).
func NormalizeTarget(rawTarget string) (scheme, host, port, path string, err error) {
	target := strings.TrimSpace(rawTarget)
	if target == "" {
		return "", "", "", "", fmt.Errorf("target string is empty")
	}

	if !strings.Contains(target, "://") {
		target = "http://" + target
	}

	u, err := url.Parse(target)
	if err != nil {
		return "", "", "", "", fmt.Errorf("invalid target URL: %w", err)
	}

	scheme = strings.ToLower(u.Scheme)
	host = u.Hostname()
	port = u.Port()
	rawPath := u.EscapedPath()
	if rawPath == "" {
		rawPath = u.Path
	}
	unescaped, err := url.PathUnescape(rawPath)
	if err != nil {
		return "", "", "", "", fmt.Errorf("invalid percent-encoding in target path: %w", err)
	}
	path = unescaped
	if path == "" {
		path = "/"
	} else {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		path = stdpath.Clean(path)
	}

	return scheme, strings.ToLower(host), port, path, nil
}

// isIPLiteral reports whether host is a standard or non-canonical IP literal
// (IPv4/IPv6, IPv6 with zone ID, integer IPv4, hex/octal dotted IPv4).
func isIPLiteral(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	// IPv6 with zone ID (e.g. fe80::1%eth0 or fe80::1%25eth0)
	if idx := strings.Index(h, "%"); idx > 0 {
		if net.ParseIP(h[:idx]) != nil {
			return true
		}
	}
	// Single numeric/hex/octal IPv4 (e.g. 2130706433, 0x7f000001)
	if _, err := strconv.ParseUint(h, 0, 32); err == nil {
		return true
	}
	// Dotted non-canonical IPv4 (e.g. 0177.0.0.1, 0x7f.0.0.1)
	parts := strings.Split(h, ".")
	if len(parts) >= 2 && len(parts) <= 4 {
		allNum := true
		for _, p := range parts {
			if p == "" {
				allNum = false
				break
			}
			if _, err := strconv.ParseUint(p, 0, 32); err != nil {
				allNum = false
				break
			}
		}
		if allNum {
			return true
		}
	}
	return false
}

// ValidateTarget checks whether a given target is permitted under the ScopeConfig rules.
func ValidateTarget(rawTarget string, cfg *ScopeConfig) ValidationResult {
	if cfg == nil {
		// If no scope is defined, by default we consider operator targets authorized under AGENTS.md rule 2.1
		_, host, port, path, err := NormalizeTarget(rawTarget)
		if err != nil {
			return ValidationResult{
				Allowed:    false,
				Target:     rawTarget,
				Reason:     fmt.Sprintf("Invalid target format: %v", err),
				ScopeFound: false,
			}
		}
		if IsSensitiveDomain(host) {
			return ValidationResult{
				Allowed:    false,
				Target:     rawTarget,
				Host:       host,
				Port:       port,
				Path:       path,
				Reason:     fmt.Sprintf("Target '%s' is a protected sensitive domain (.gov/.mil/.edu) and cannot be targeted under fallback authorization", rawTarget),
				ScopeFound: false,
			}
		}
		return ValidationResult{
			Allowed:    true,
			Target:     rawTarget,
			Host:       host,
			Port:       port,
			Path:       path,
			Reason:     "No scope file loaded; target permitted under Direct Operator Authorization (AGENTS.md).",
			ScopeFound: false,
		}
	}

	scheme, host, port, path, err := NormalizeTarget(rawTarget)
	if err != nil {
		return ValidationResult{
			Allowed:    false,
			Target:     rawTarget,
			Reason:     fmt.Sprintf("Invalid target format: %v", err),
			ScopeFound: true,
		}
	}

	// 0. Check explicit allow_ips: false policy
	if cfg.AllowIPs != nil && !*cfg.AllowIPs && isIPLiteral(host) {
		return ValidationResult{
			Allowed:    false,
			Target:     rawTarget,
			Host:       host,
			Port:       port,
			Path:       path,
			MatchedBy:  "allow_ips: false",
			Reason:     fmt.Sprintf("Target '%s' uses raw IP '%s' which is prohibited by allow_ips: false", rawTarget, host),
			ScopeFound: true,
		}
	}

	// 1. Check Out-of-Scope rules first (Strict Exclusion)
	for _, outRule := range cfg.OutOfScope {
		outRule = strings.TrimSpace(outRule)
		if outRule == "" {
			continue
		}
		if matchesRule(scheme, host, port, path, rawTarget, outRule) {
			return ValidationResult{
				Allowed:    false,
				Target:     rawTarget,
				Host:       host,
				Port:       port,
				Path:       path,
				MatchedBy:  "out_of_scope: " + outRule,
				Reason:     fmt.Sprintf("Target '%s' is explicitly OUT OF SCOPE (matched rule '%s')", rawTarget, outRule),
				ScopeFound: true,
			}
		}
	}

	// 1b. If DynamicTargetOverride is enabled, allow any target that passed out-of-scope check
	if cfg.DynamicTargetOverride {
		return ValidationResult{
			Allowed:    true,
			Target:     rawTarget,
			Host:       host,
			Port:       port,
			Path:       path,
			MatchedBy:  "dynamic_target_override: true",
			Reason:     fmt.Sprintf("Target '%s' is IN SCOPE (Dynamic Target Override enabled; passed out-of-scope check)", rawTarget),
			ScopeFound: true,
		}
	}

	// 2. Check effective in-scope rules (in_scope merged with targets).
	effective := cfg.EffectiveInScope()
	if len(effective) == 0 {
		if len(cfg.OutOfScope) > 0 {
			return ValidationResult{
				Allowed:    true,
				Target:     rawTarget,
				Host:       host,
				Port:       port,
				Path:       path,
				Reason:     "In-scope list is empty; target passed out-of-scope check.",
				ScopeFound: true,
			}
		}
		return ValidationResult{
			Allowed:    false,
			Target:     rawTarget,
			Host:       host,
			Port:       port,
			Path:       path,
			Reason:     "Scope configuration contains no defined in-scope, targets, or out-of-scope rules.",
			ScopeFound: true,
		}
	}

	for _, inRule := range effective {
		inRule = strings.TrimSpace(inRule)
		if inRule == "" {
			continue
		}
		if inRule == "*" {
			return ValidationResult{
				Allowed:    true,
				Target:     rawTarget,
				Host:       host,
				Port:       port,
				Path:       path,
				MatchedBy:  "in_scope: *",
				Reason:     fmt.Sprintf("Target '%s' is IN SCOPE (wildcard '*' allowlist; passed out-of-scope check)", rawTarget),
				ScopeFound: true,
			}
		}
		if matchesRule(scheme, host, port, path, rawTarget, inRule) {
			return ValidationResult{
				Allowed:    true,
				Target:     rawTarget,
				Host:       host,
				Port:       port,
				Path:       path,
				MatchedBy:  "in_scope: " + inRule,
				Reason:     fmt.Sprintf("Target '%s' is IN SCOPE (matched rule '%s')", rawTarget, inRule),
				ScopeFound: true,
			}
		}
	}

	// 3. Not matched in in-scope list
	return ValidationResult{
		Allowed:    false,
		Target:     rawTarget,
		Host:       host,
		Port:       port,
		Path:       path,
		Reason:     fmt.Sprintf("Target '%s' (host: %s) does not match any allowed in-scope pattern. To authorize, add to scope.yaml, scaffold reports/%s/scope.yaml, or enable dynamic_target_override.", rawTarget, host, SanitizeSlug(rawTarget)),
		ScopeFound: true,
	}
}

// effectivePort resolves empty port to protocol defaults (80 for http, 443 for https).
func effectivePort(scheme, port string) string {
	if port != "" {
		return port
	}
	switch strings.ToLower(scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

// matchesRule evaluates host, port, path, or rawTarget against a single rule pattern.
func matchesRule(scheme, host, port, path, rawTarget, rule string) bool {
	origRule := strings.TrimSpace(rule)
	rule = strings.ToLower(origRule)
	host = strings.ToLower(host)
	normPath := strings.ToLower(path)
	origRaw := strings.TrimSpace(rawTarget)

	// Global wildcard: matches any target.
	if rule == "*" {
		return true
	}

	// Wildcard host + path suffix matching (e.g. */logout, */delete-account)
	if strings.HasPrefix(rule, "*/") {
		suffix := strings.TrimPrefix(rule, "*")
		if normPath == suffix || strings.HasPrefix(normPath, suffix+"/") {
			return true
		}
	}

	// CIDR check (e.g. 192.168.1.0/24)
	if strings.Contains(rule, "/") && !strings.Contains(rule, "://") {
		if _, ipNet, err := net.ParseCIDR(rule); err == nil {
			if ip := net.ParseIP(host); ip != nil {
				return ipNet.Contains(ip)
			}
		}
	}

	// Direct IP check
	if ip := net.ParseIP(host); ip != nil && ip.String() == rule {
		return true
	}

	// Full URL or Path match
	if strings.Contains(rule, "://") {
		rScheme, rHost, rPort, rPath, err := NormalizeTarget(rule)
		if err == nil {
			effPort := effectivePort(scheme, port)
			effRPort := effectivePort(rScheme, rPort)
			portMatch := (rPort == "" || port == rPort || effPort == effRPort)
			if host == rHost && portMatch {
				if rPath == "/" || strings.HasPrefix(normPath, strings.ToLower(rPath)) {
					return true
				}
			}
		}
	} else if strings.HasPrefix(rule, "/") {
		if strings.HasPrefix(normPath, rule) {
			return true
		}
	}

	// Wildcard subdomain matching (e.g. *.example.com)
	if strings.HasPrefix(rule, "*.") {
		rootDomain := strings.TrimPrefix(rule, "*.")
		if host == rootDomain || strings.HasSuffix(host, "."+rootDomain) {
			return true
		}
	}

	// Exact host or domain match
	if host == rule {
		return true
	}

	// Host + Port match (e.g. example.com:8080 or 127.0.0.1:8888)
	if port != "" && fmt.Sprintf("%s:%s", host, port) == rule {
		return true
	}
	if effPort := effectivePort(scheme, port); effPort != "" && fmt.Sprintf("%s:%s", host, effPort) == rule {
		return true
	}

	// Regex fallback: supports /pattern/ (with regex metacharacters) or ^... / ...$ anchors.
	// Preserves original case so regex classes like \D, \S, \W, \B are not corrupted.
	var regexPattern string
	if strings.HasPrefix(origRule, "^") || strings.HasSuffix(origRule, "$") {
		regexPattern = origRule
	} else if strings.HasPrefix(origRule, "/") && strings.HasSuffix(origRule, "/") && len(origRule) > 2 {
		inner := origRule[1 : len(origRule)-1]
		if strings.ContainsAny(inner, `\.+*?[]()|^$`) {
			regexPattern = inner
		}
	}
	if regexPattern != "" {
		if re, err := regexp.Compile(regexPattern); err == nil {
			if re.MatchString(origRaw) || re.MatchString(host) {
				return true
			}
		}
	}

	return false
}
