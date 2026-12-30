package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"cybermes/pkg/oob"
	"github.com/mark3labs/mcp-go/mcp"
)

type exportCurlResponse struct {
	ArtifactPath string `json:"artifact_path"`
	Method       string `json:"method"`
	URL          string `json:"url"`
	CurlCommand  string `json:"curl_command"`
}

type oobHelperResponse = oob.OfflineMarker

var (
	redactedEnvRe = regexp.MustCompile(`^\[REDACTED:([A-Za-z_][A-Za-z0-9_]*)\]$`)
)

func (s *Server) registerPoCTools() {
	exportCurlTool := mcp.NewTool(
		"cybermes_export_curl",
		mcp.WithDescription("Export a saved raw HTTP artifact from recon/ as a shell-escaped curl command for report reproduction. Preserves redacted credential placeholders (e.g. $USER_A_TOKEN) and never reads or leaks real secret values."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
		mcp.WithString(
			"artifact_path",
			mcp.Required(),
			mcp.Description("Workspace-relative path to a saved raw HTTP artifact under recon/ (e.g. 'recon/example_com/http_123.txt')."),
		),
		mcp.WithString(
			"scheme",
			mcp.Description("Optional URL scheme override ('https' or 'http'). Defaults to 'http' for localhost/127.0.0.1 and 'https' otherwise."),
			mcp.Enum("https", "http"),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'markdown' (default) or 'json'."),
			mcp.Enum("markdown", "json"),
			mcp.DefaultString("markdown"),
		),
	)

	oobHelperTool := mcp.NewTool(
		"cybermes_oob_helper",
		mcp.WithDescription("Generate unique RFC 1123 offline out-of-band correlation markers and callback endpoints (default, zero network calls), or optionally poll an operator-authorized interactsh-compatible live endpoint when mode='live' and allow_live=true."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(false),
		mcp.WithOpenWorldHintAnnotation(true),
		mcp.WithString(
			"callback_url",
			mcp.Description("Operator-controlled webhook or callback listener URL/host (required in offline mode)."),
		),
		mcp.WithString(
			"mode",
			mcp.Description("Operation mode: 'offline' (default, zero network requests) or 'live' (requires allow_live=true and poll_url)."),
			mcp.Enum("offline", "live"),
			mcp.DefaultString("offline"),
		),
		mcp.WithBoolean(
			"allow_live",
			mcp.Description("Explicit operator opt-in required to send network poll requests in mode='live' (default: false)."),
			mcp.DefaultBool(false),
		),
		mcp.WithString(
			"poll_url",
			mcp.Description("Interactsh-compatible HTTP poll endpoint URL for mode='live'."),
		),
		mcp.WithString(
			"label",
			mcp.Description("Optional short alphanumeric label to include in the correlation marker."),
		),
		mcp.WithString(
			"format",
			mcp.Description("Output format: 'json' (default) or 'markdown'."),
			mcp.Enum("json", "markdown"),
			mcp.DefaultString("json"),
		),
	)

	s.mcpServer.AddTool(exportCurlTool, s.handleExportCurl)
	s.mcpServer.AddTool(oobHelperTool, s.handleOOBHelper)
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func formatSafeCurlHeader(key, val string) string {
	valTrim := strings.TrimSpace(val)
	if m := redactedEnvRe.FindStringSubmatch(valTrim); len(m) == 2 {
		envName := m[1]
		if strings.EqualFold(key, "Authorization") {
			return fmt.Sprintf("%s: Bearer $%s", key, envName)
		}
		return fmt.Sprintf("%s: $%s", key, envName)
	}
	if strings.EqualFold(key, "Authorization") {
		return fmt.Sprintf("%s: Bearer $AUTH_TOKEN", key)
	}
	if strings.EqualFold(key, "Proxy-Authorization") {
		return fmt.Sprintf("%s: Basic $PROXY_AUTH", key)
	}
	if strings.EqualFold(key, "Cookie") {
		return fmt.Sprintf("%s: $SESSION_COOKIE", key)
	}
	if strings.EqualFold(key, "X-API-Key") {
		return fmt.Sprintf("%s: $API_KEY", key)
	}
	if strings.EqualFold(key, "X-Auth-Token") {
		return fmt.Sprintf("%s: $AUTH_TOKEN", key)
	}
	if strings.EqualFold(key, "X-Access-Token") {
		return fmt.Sprintf("%s: $ACCESS_TOKEN", key)
	}
	if strings.EqualFold(valTrim, "[REDACTED]") {
		return fmt.Sprintf("%s: $REDACTED_VALUE", key)
	}
	return fmt.Sprintf("%s: %s", key, valTrim)
}

func (s *Server) handleExportCurl(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	rawPath := strings.TrimSpace(request.GetString("artifact_path", ""))
	if rawPath == "" {
		return mcp.NewToolResultError("artifact_path parameter is required"), nil
	}
	if filepath.IsAbs(rawPath) {
		return mcp.NewToolResultError("artifact_path must be relative to workspace root under recon/"), nil
	}

	cleanRel := filepath.Clean(rawPath)
	absPath := filepath.Join(s.cfg.RootDir, cleanRel)
	reconBase := filepath.Join(s.cfg.RootDir, "recon")
	if !isSafeSubpath(reconBase, absPath) {
		return mcp.NewToolResultError(fmt.Sprintf("Access Denied: artifact_path %q must reside under recon/ without symlink escape", rawPath)), nil
	}

	fi, err := os.Stat(absPath)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Artifact not found: %v", err)), nil
	}
	if !fi.Mode().IsRegular() {
		return mcp.NewToolResultError("Artifact path must point to a regular file"), nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to open artifact: %v", err)), nil
	}
	defer f.Close()

	const maxSize = 16 * 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("Failed to read artifact: %v", err)), nil
	}
	if len(data) > maxSize {
		return mcp.NewToolResultError("Artifact exceeds 16 MB safety limit"), nil
	}

	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	reqSection := normalized
	if idx := strings.Index(normalized, "\n--- RESPONSE ---\n"); idx >= 0 {
		reqSection = normalized[:idx]
	} else if idx := strings.Index(normalized, "--- RESPONSE ---\n"); idx >= 0 {
		reqSection = normalized[:idx]
	}

	headPart, bodyPart, hasBody := strings.Cut(reqSection, "\n\n")
	lines := strings.Split(headPart, "\n")
	if len(lines) == 0 {
		return mcp.NewToolResultError("Artifact does not contain a valid HTTP request line"), nil
	}

	reqFields := strings.Fields(strings.TrimSpace(lines[0]))
	if len(reqFields) < 2 {
		return mcp.NewToolResultError("Artifact does not start with a valid '<METHOD> <URI>' HTTP request line"), nil
	}
	method := strings.ToUpper(reqFields[0])
	if !allowedHTTPMethods[method] {
		return mcp.NewToolResultError(fmt.Sprintf("Invalid HTTP method %q in artifact request line", reqFields[0])), nil
	}
	reqURI := reqFields[1]

	host := ""
	type headerKV struct{ k, v string }
	var headers []headerKV
	for _, line := range lines[1:] {
		if k, v, ok := strings.Cut(line, ":"); ok {
			key := strings.TrimSpace(k)
			val := strings.TrimSpace(v)
			if strings.EqualFold(key, "Host") {
				host = val
				continue
			}
			if key != "" {
				headers = append(headers, headerKV{k: key, v: val})
			}
		}
	}

	targetURL := reqURI
	if !strings.HasPrefix(strings.ToLower(reqURI), "http://") && !strings.HasPrefix(strings.ToLower(reqURI), "https://") {
		if host == "" {
			return mcp.NewToolResultError("Artifact request is missing Host header"), nil
		}
		scheme := strings.ToLower(strings.TrimSpace(request.GetString("scheme", "")))
		if scheme == "" {
			lowerHost := strings.ToLower(host)
			if strings.HasPrefix(lowerHost, "127.0.0.1") || strings.HasPrefix(lowerHost, "localhost") || strings.HasPrefix(lowerHost, "[::1]") {
				scheme = "http"
			} else {
				scheme = "https"
			}
		}
		if !strings.HasPrefix(reqURI, "/") {
			reqURI = "/" + reqURI
		}
		targetURL = fmt.Sprintf("%s://%s%s", scheme, host, reqURI)
	}

	parts := []string{"curl", "-X", method, shellSingleQuote(targetURL)}
	for _, h := range headers {
		parts = append(parts, "-H", shellSingleQuote(formatSafeCurlHeader(h.k, h.v)))
	}
	if hasBody {
		trimmedBody := strings.TrimSuffix(bodyPart, "\n")
		if trimmedBody != "" {
			parts = append(parts, "--data-raw", shellSingleQuote(trimmedBody))
		}
	}

	curlCmd := strings.Join(parts, " ")
	out := exportCurlResponse{
		ArtifactPath: filepath.ToSlash(cleanRel),
		Method:       method,
		URL:          targetURL,
		CurlCommand:  curlCmd,
	}

	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "markdown")))
	if format == "json" {
		b, _ := json.MarshalIndent(out, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("# 🔁 Replay Command (`%s`)\n\n", out.ArtifactPath))
	sb.WriteString("```bash\n")
	sb.WriteString(out.CurlCommand)
	sb.WriteString("\n```\n")
	sb.WriteString("\n_Credentials remain redacted as environment placeholders (`$ENV_VAR`); export them locally before replaying._\n")
	return mcp.NewToolResultText(sb.String()), nil
}

func (s *Server) handleOOBHelper(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	mode := strings.ToLower(strings.TrimSpace(request.GetString("mode", "offline")))
	format := strings.ToLower(strings.TrimSpace(request.GetString("format", "json")))

	if mode == "live" {
		allowLive := request.GetBool("allow_live", false)
		pollURL := strings.TrimSpace(request.GetString("poll_url", ""))
		res, err := oob.PollLive(ctx, oob.LiveOptions{
			PollURL:   pollURL,
			AllowLive: allowLive,
			Timeout:   10 * time.Second,
		})
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("Live OOB Error: %v", err)), nil
		}
		if format == "markdown" {
			var sb strings.Builder
			sb.WriteString("# 📡 Live OOB Poll Results\n\n")
			sb.WriteString(fmt.Sprintf("- **Poll URL**: `%s`\n", res.PollURL))
			sb.WriteString(fmt.Sprintf("- **Total Interactions**: `%d`\n", res.TotalHits))
			for _, hit := range res.Interactions {
				sb.WriteString(fmt.Sprintf("- `%s` | id=`%s` | remote=`%s` | time=`%s`\n", hit.Protocol, hit.UniqueID, hit.RemoteAddress, hit.Timestamp))
			}
			return mcp.NewToolResultText(sb.String()), nil
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		return mcp.NewToolResultText(string(b)), nil
	}

	rawCallback := strings.TrimSpace(request.GetString("callback_url", ""))
	label := request.GetString("label", "")
	out, err := oob.GenerateOffline(rawCallback, label)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	if format == "markdown" {
		var sb strings.Builder
		sb.WriteString("# 📡 Offline OOB Correlation Marker\n\n")
		sb.WriteString(fmt.Sprintf("- **Marker**: `%s`\n", out.Marker))
		sb.WriteString(fmt.Sprintf("- **HTTP Callback URL**: `%s`\n", out.CallbackHTTP))
		if out.CallbackDNS != "" {
			sb.WriteString(fmt.Sprintf("- **DNS Label**: `%s`\n", out.CallbackDNS))
		}
		sb.WriteString(fmt.Sprintf("- **Correlation Header**: `%s`\n", out.CorrelationHeader))
		sb.WriteString("- **Outbound Network Sent**: `false` (offline generator only)\n")
		return mcp.NewToolResultText(sb.String()), nil
	}

	b, _ := json.MarshalIndent(out, "", "  ")
	return mcp.NewToolResultText(string(b)), nil
}
