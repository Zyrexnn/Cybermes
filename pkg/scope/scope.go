package scope

import (
	"context"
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
	Allowed               map[string]bool  `yaml:"allowed" json:"allowed,omitempty"`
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

// Resolver abstracts DNS IP resolution for deterministic testing and DNS pinning.
type Resolver interface {
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

// ResolvedTarget holds the result of validating a target URL/host plus its resolved IPs.
type ResolvedTarget struct {
	Host    string   `json:"host"`
	IPs     []net.IP `json:"ips,omitempty"`
	Allowed bool     `json:"allowed"`
	Rule    string   `json:"rule,omitempty"`
	Reason  string   `json:"reason"`
}

var neverListCIDRs []*net.IPNet
var (
	nat64Prefix       *net.IPNet
	nat64LocalPrefix  *net.IPNet
	sixToFourPrefix   *net.IPNet
	teredoPrefix      *net.IPNet
	v4CompatPrefix    *net.IPNet
)

func init() {
	rawCIDRs := []string{
		"0.0.0.0/8",          // unspecified
		"10.0.0.0/8",         // RFC1918
		"100.64.0.0/10",      // CGNAT (includes Alibaba metadata 100.100.100.200)
		"127.0.0.0/8",        // IPv4 loopback
		"168.63.129.16/32",   // Azure wireserver / metadata
		"169.254.0.0/16",     // IPv4 link-local & AWS/GCP/Azure IMDS (169.254.169.254)
		"172.16.0.0/12",      // RFC1918
		"192.168.0.0/16",     // RFC1918
		"224.0.0.0/4",        // IPv4 multicast
		"240.0.0.0/4",        // IPv4 reserved
		"::/128",             // IPv6 unspecified
		"::1/128",            // IPv6 loopback
		"fc00::/7",           // IPv6 ULA
		"fe80::/10",          // IPv6 link-local
		"ff00::/8",           // IPv6 multicast
	}
	for _, c := range rawCIDRs {
		_, ipNet, err := net.ParseCIDR(c)
		if err == nil {
			neverListCIDRs = append(neverListCIDRs, ipNet)
		}
	}
	_, nat64Prefix, _ = net.ParseCIDR("64:ff9b::/96")
	_, nat64LocalPrefix, _ = net.ParseCIDR("64:ff9b:1::/48")
	_, sixToFourPrefix, _ = net.ParseCIDR("2002::/16")
	_, teredoPrefix, _ = net.ParseCIDR("2001::/32")
	_, v4CompatPrefix, _ = net.ParseCIDR("::/96")
}

func isIPv4NeverList(v4 net.IP) bool {
	if v4 == nil {
		return true
	}
	for _, cidr := range neverListCIDRs {
		if cidr.Contains(v4) {
			return true
		}
	}
	return false
}

// IsNeverListIP reports whether ip falls into loopback, RFC1918, link-local,
// CGNAT, cloud metadata, multicast, reserved, or IPv6 transition/embedded forbidden IPv4 ranges
// (NAT64 64:ff9b::/96 & 64:ff9b:1::/48, 6to4 2002::/16, Teredo 2001::/32, deprecated ::/96).
func IsNeverListIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return isIPv4NeverList(v4)
	}
	for _, cidr := range neverListCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return true
	}
	// Well-known NAT64 (64:ff9b::/96) and local-use NAT64 (64:ff9b:1::/48)
	if (nat64Prefix != nil && nat64Prefix.Contains(ip16)) || (nat64LocalPrefix != nil && nat64LocalPrefix.Contains(ip16)) {
		return isIPv4NeverList(net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]))
	}
	// 6to4 (2002::/16): embedded IPv4 in bytes 2..5
	if sixToFourPrefix != nil && sixToFourPrefix.Contains(ip16) {
		return isIPv4NeverList(net.IPv4(ip16[2], ip16[3], ip16[4], ip16[5]))
	}
	// Teredo (2001::/32): bitwise-inverted embedded IPv4 in bytes 12..15
	if teredoPrefix != nil && teredoPrefix.Contains(ip16) {
		return isIPv4NeverList(net.IPv4(^ip16[12], ^ip16[13], ^ip16[14], ^ip16[15]))
	}
	// Deprecated IPv4-compatible IPv6 (::/96, excluding ::/128 and ::1/128 already matched above)
	if v4CompatPrefix != nil && v4CompatPrefix.Contains(ip16) {
		return isIPv4NeverList(net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]))
	}
	return false
}

// isIPExplicitlyAllowlisted returns true ONLY when cfg explicitly names this IP,
// a matching CIDR, or localhost in EffectiveInScope (wildcards "*" and dynamic_target_override do NOT qualify).
func isIPExplicitlyAllowlisted(ip net.IP, host string, cfg *ScopeConfig) bool {
	if cfg == nil || ip == nil {
		return false
	}
	if cfg.AllowIPs != nil && !*cfg.AllowIPs {
		return false
	}
	for _, rule := range cfg.EffectiveInScope() {
		r := strings.ToLower(strings.TrimSpace(rule))
		if r == "" || r == "*" {
			continue
		}
		if strings.Contains(r, "://") {
			if _, rHost, _, _, err := NormalizeTarget(r); err == nil {
				r = rHost
			}
		} else if h, _, err := net.SplitHostPort(r); err == nil {
			r = h
		}
		if r == "localhost" && ip.IsLoopback() && strings.EqualFold(host, "localhost") {
			return true
		}
		if strings.Contains(r, "/") {
			if _, ipNet, err := net.ParseCIDR(r); err == nil && ipNet.Contains(ip) {
				return true
			}
		}
		if parsed := net.ParseIP(r); parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}

// CheckActionPolicy enforces scope.yaml `restricted:` and `allowed:` policies for a given HTTP method and action category.
func CheckActionPolicy(cfg *ScopeConfig, method, action string) (bool, string) {
	if cfg == nil {
		return true, ""
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	act := strings.ToLower(strings.TrimSpace(action))

	if cfg.Restricted != nil {
		if cfg.Restricted["destructive_actions"] && (m == "DELETE" || act == "destructive" || act == "delete") {
			return false, "action blocked by scope policy: restricted.destructive_actions is enabled (DELETE/destructive operations prohibited)"
		}
		if cfg.Restricted["denial_of_service"] && (act == "dos" || act == "denial_of_service" || act == "flood") {
			return false, "action blocked by scope policy: restricted.denial_of_service is enabled"
		}
		if cfg.Restricted["mass_targeting"] && (act == "mass_targeting" || act == "mass_scan") {
			return false, "action blocked by scope policy: restricted.mass_targeting is enabled"
		}
		if act != "" && cfg.Restricted[act] {
			return false, fmt.Sprintf("action '%s' blocked by scope policy: restricted.%s is enabled", act, act)
		}
	}

	if cfg.Allowed != nil && act != "" {
		if permitted, exists := cfg.Allowed[act]; exists && !permitted {
			return false, fmt.Sprintf("action '%s' blocked by scope policy: allowed.%s is false", act, act)
		}
	}

	return true, ""
}

// ValidateRequest validates both target scope rules AND restricted/allowed action policies.
func ValidateRequest(rawTarget, method, action string, cfg *ScopeConfig) ValidationResult {
	res := ValidateTarget(rawTarget, cfg)
	if !res.Allowed {
		return res
	}
	if ok, reason := CheckActionPolicy(cfg, method, action); !ok {
		res.Allowed = false
		res.MatchedBy = "policy"
		res.Reason = reason
	}
	return res
}

// ResolveAndValidate evaluates scope rules, resolves DNS once via resolver (default net.DefaultResolver),
// checks every resolved IP against out_of_scope and the SSRF never-list, and returns pinned IPs.
func ResolveAndValidate(ctx context.Context, rawTarget string, cfg *ScopeConfig, resolver Resolver) ResolvedTarget {
	val := ValidateTarget(rawTarget, cfg)
	if !val.Allowed {
		return ResolvedTarget{
			Host:    val.Host,
			Allowed: false,
			Rule:    val.MatchedBy,
			Reason:  val.Reason,
		}
	}
	host := val.Host
	if host == "" {
		return ResolvedTarget{Allowed: false, Reason: "empty host"}
	}

	var ips []net.IP
	if parsedIP := net.ParseIP(host); parsedIP != nil {
		ips = []net.IP{parsedIP}
	} else {
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		resolved, err := resolver.LookupIP(ctx, "ip", host)
		if err != nil {
			return ResolvedTarget{
				Host:    host,
				Allowed: false,
				Rule:    "dns_lookup_error",
				Reason:  fmt.Sprintf("DNS resolution failed for '%s': %v", host, err),
			}
		}
		if len(resolved) == 0 {
			return ResolvedTarget{
				Host:    host,
				Allowed: false,
				Rule:    "dns_no_records",
				Reason:  fmt.Sprintf("DNS resolution returned no IPs for '%s'", host),
			}
		}
		ips = resolved
	}

	// Validate every resolved IP against out_of_scope and never-list CIDRs
	for _, ip := range ips {
		ipStr := ip.String()
		if cfg != nil {
			for _, outRule := range cfg.OutOfScope {
				outRule = strings.TrimSpace(outRule)
				if outRule == "" {
					continue
				}
				if matchesRule("http", ipStr, "", "/", ipStr, outRule) {
					return ResolvedTarget{
						Host:    host,
						Allowed: false,
						Rule:    "out_of_scope_ip: " + outRule,
						Reason:  fmt.Sprintf("Resolved IP %s for host '%s' matches out_of_scope rule '%s'", ipStr, host, outRule),
					}
				}
			}
		}
		if IsNeverListIP(ip) && !isIPExplicitlyAllowlisted(ip, host, cfg) {
			return ResolvedTarget{
				Host:    host,
				Allowed: false,
				Rule:    "never_list_ip",
				Reason:  fmt.Sprintf("Resolved IP %s for host '%s' is blocked by SSRF never-list (loopback/private/metadata/reserved)", ipStr, host),
			}
		}
	}

	return ResolvedTarget{
		Host:    host,
		IPs:     ips,
		Allowed: true,
		Rule:    val.MatchedBy,
		Reason:  val.Reason,
	}
}
