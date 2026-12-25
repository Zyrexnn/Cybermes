package mcp

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"cybermes/pkg/scope"
)

// RequestBudget tracks per-target outbound request counts against scope.yaml max_requests.
type RequestBudget struct {
	mu     sync.Mutex
	counts map[string]int
}

// NewRequestBudget creates an initialized, thread-safe RequestBudget tracker.
func NewRequestBudget() *RequestBudget {
	return &RequestBudget{
		counts: make(map[string]int),
	}
}

// Allow consumes one request from targetSlug's budget if maxRequests > 0 and below limit.
// When maxRequests <= 0, the budget is unbounded and always allowed.
func (b *RequestBudget) Allow(targetSlug string, maxRequests int) (used int, allowed bool) {
	if b == nil {
		return 0, true
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	cur := b.counts[targetSlug]
	if maxRequests > 0 && cur >= maxRequests {
		return cur, false
	}
	cur++
	b.counts[targetSlug] = cur
	return cur, true
}

// resolveAuthProfile resolves an auth profile name (matching Role or Username in scope.yaml testing_accounts)
// to an Authorization header using the configured TokenEnv environment variable.
// It never embeds token values into error messages.
func resolveAuthProfile(cfg *scope.ScopeConfig, profileName string) (headerName, headerValue, tokenEnv string, err error) {
	name := strings.TrimSpace(profileName)
	if name == "" {
		return "", "", "", fmt.Errorf("auth_profile name cannot be empty")
	}
	if cfg == nil || len(cfg.TestingAccounts) == 0 {
		return "", "", "", fmt.Errorf("no testing_accounts configured in scope.yaml for auth_profile %q", name)
	}

	var matched *scope.TestingAccount
	for i := range cfg.TestingAccounts {
		acc := &cfg.TestingAccounts[i]
		if strings.EqualFold(strings.TrimSpace(acc.Role), name) || strings.EqualFold(strings.TrimSpace(acc.Username), name) {
			matched = acc
			break
		}
	}
	if matched == nil {
		return "", "", "", fmt.Errorf("auth_profile %q not found in scope.yaml testing_accounts", name)
	}

	envKey := strings.TrimSpace(matched.TokenEnv)
	if envKey == "" {
		return "", "", "", fmt.Errorf("auth_profile %q has no token_env configured", name)
	}

	token := strings.TrimSpace(os.Getenv(envKey))
	if token == "" {
		return "", "", envKey, fmt.Errorf("environment variable %s is not set for auth_profile %q", envKey, name)
	}

	// Preserve explicit auth scheme (e.g. "Basic ...", "Bearer ...", "Token ...") if already supplied.
	if strings.Contains(token, " ") {
		return "Authorization", token, envKey, nil
	}
	return "Authorization", "Bearer " + token, envKey, nil
}
