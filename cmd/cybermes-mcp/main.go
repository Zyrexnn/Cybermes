package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cybermes/pkg/httpguard"
	"cybermes/pkg/mcp"
	"cybermes/pkg/scope"
)

func main() {
	var (
		workspaceFlag     = flag.String("workspace", "", "Path to the Cybermes repository root directory (default: auto-detect)")
		versionFlag       = flag.Bool("version", false, "Print Cybermes MCP server version and exit")
		validateScopeFlag = flag.String("validate-scope", "", "Validate a single target URL/host against fail-closed scope.yaml and DNS never-list, write scope_audit.log, and exit 0 (allowed) or 2 (blocked)")
		targetSlugFlag    = flag.String("target-slug", "", "Optional target slug used with --validate-scope")
	)
	flag.StringVar(workspaceFlag, "w", "", "Path to Cybermes repository root (shorthand)")
	flag.BoolVar(versionFlag, "v", false, "Print version (shorthand)")
	flag.Parse()

	if *versionFlag {
		fmt.Printf("Cybermes MCP Server v%s\n", mcp.ServerVersion)
		os.Exit(0)
	}

	rootDir := *workspaceFlag
	if rootDir == "" {
		rootDir = mcp.FindProjectRoot("")
	}

	validateRequested := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "validate-scope" {
			validateRequested = true
		}
	})
	if validateRequested {
		os.Exit(runValidateScopeCLI(rootDir, *validateScopeFlag, *targetSlugFlag))
	}

	// Direct all diagnostics to stderr; stdout is reserved for MCP JSON-RPC protocol
	logger := log.New(os.Stderr, "[cybermes-mcp] ", log.LstdFlags)

	cfg := mcp.Config{
		RootDir: rootDir,
		Version: mcp.ServerVersion,
	}

	server, err := mcp.NewServer(cfg)
	if err != nil {
		logger.Fatalf("Failed to initialize Cybermes MCP server: %v", err)
	}

	logger.Printf("Cybermes MCP Server v%s initialized (Workspace: %s)", cfg.Version, server.Config().RootDir)
	logger.Printf("Listening for JSON-RPC 2.0 requests over stdio...")

	if err := server.ServeStdio(); err != nil {
		logger.Fatalf("Server terminated with error: %v", err)
	}
}

func runValidateScopeCLI(rootDir, target, explicitSlug string) int {
	target = strings.TrimSpace(target)
	if target == "" {
		fmt.Fprintln(os.Stderr, "Scope Guard Violation: empty target passed to --validate-scope")
		return 2
	}
	slug := strings.TrimSpace(explicitSlug)
	if slug == "" {
		slug = scope.SanitizeSlug(target)
	} else {
		slug = scope.SanitizeSlug(slug)
	}

	writeAudit := func(allowed bool, rule, reason string) {
		if slug == "" || rootDir == "" {
			return
		}
		auditDir := filepath.Join(rootDir, "reports", slug)
		if err := os.MkdirAll(auditDir, 0755); err != nil {
			return
		}
		decision := "BLOCKED"
		if allowed {
			decision = "ALLOWED"
		}
		safeTarget := target
		if u, err := url.Parse(strings.TrimSpace(target)); err == nil && u.Scheme != "" && u.Host != "" {
			u.User = nil
			u.RawQuery = ""
			u.Fragment = ""
			safeTarget = u.String()
		}
		line := fmt.Sprintf("%s | %s | target=%s | rule=%s | reason=%s\n",
			time.Now().UTC().Format(time.RFC3339), decision, safeTarget,
			strings.ReplaceAll(rule, "\n", " "), strings.ReplaceAll(reason, "\n", " "))
		if f, err := os.OpenFile(filepath.Join(auditDir, "scope_audit.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600); err == nil {
			_, _ = f.WriteString(line)
			_ = f.Close()
		}
	}

	cfg, _, err := scope.FindScopeConfig(rootDir, slug)
	if err != nil || cfg == nil {
		msg := "no scope config loaded"
		if err != nil {
			msg = err.Error()
		}
		writeAudit(false, "scope_load_error", msg)
		fmt.Fprintf(os.Stderr, "Scope Guard Violation: %s\n", msg)
		return 2
	}

	if _, maxRate := cfg.EffectiveRateLimits(); maxRate == 0 {
		msg := "noise_profile is set to 'off'; active execution is disabled"
		writeAudit(false, "noise_profile: off", msg)
		fmt.Fprintf(os.Stderr, "Scope Guard Violation: %s\n", msg)
		return 2
	}

	reqVal := scope.ValidateRequest(target, "GET", "reconnaissance", cfg)
	if !reqVal.Allowed {
		writeAudit(false, reqVal.MatchedBy, reqVal.Reason)
		fmt.Fprintf(os.Stderr, "Scope Guard Violation: %s\n", reqVal.Reason)
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res := scope.ResolveAndValidate(ctx, target, cfg, nil)
	writeAudit(res.Allowed, res.Rule, res.Reason)
	if !res.Allowed {
		fmt.Fprintf(os.Stderr, "Scope Guard Violation: %s\n", res.Reason)
		return 2
	}

	budget := httpguard.NewBudget(rootDir)
	if used, ok := budget.Allow(slug, cfg.MaxRequests); !ok {
		msg := fmt.Sprintf("request budget exceeded (%d/%d)", used, cfg.MaxRequests)
		writeAudit(false, "max_requests", msg)
		fmt.Fprintf(os.Stderr, "Request Budget Exceeded: %s\n", msg)
		return 2
	}

	fmt.Fprintf(os.Stdout, "ALLOWED: %s\n", res.Reason)
	return 0
}
