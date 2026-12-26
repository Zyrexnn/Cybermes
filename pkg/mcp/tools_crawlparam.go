package mcp

import (
	"context"
	"net/url"
	"strings"
	"time"

	"cybermes/pkg/fuzz"
	"cybermes/pkg/httpguard"
	"cybermes/pkg/stream"
)

// mineParamsOnEndpoints runs hidden-parameter discovery over crawl-discovered URLs.
// Non-http(s) entries (mailto:, javascript:, data:) are skipped, and maxEndpoints
// bounds the work so a large crawl cannot fan out unbounded requests.
func (s *Server) mineParamsOnEndpoints(ctx context.Context, guard *httpguard.Guard, endpoints, params []string, maxEndpoints int) ([]fuzz.ParamFinding, error) {
	if len(params) == 0 {
		return nil, nil
	}
	if maxEndpoints <= 0 {
		maxEndpoints = 3
	}
	var found []fuzz.ParamFinding
	used := 0
	for _, raw := range endpoints {
		if ctx.Err() != nil {
			break
		}
		if used >= maxEndpoints {
			break
		}
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		if err := guard.ValidateURL(ctx, u.String()); err != nil {
			continue
		}
		used++
		res, dErr := fuzz.DiscoverParams(ctx, fuzz.DiscoverParamsOptions{
			BaseURL:      u,
			ParamWords:   params,
			RateLimit:    10,
			Probe:        fuzz.NewProbeFunc(ctx, fuzz.FuzzOptions{HTTPClient: guard.Client(20 * time.Second)}),
			URLValidator: func(vCtx context.Context, nextURL string) error { return guard.ValidateURL(vCtx, nextURL) },
		})
		if dErr != nil {
			continue
		}
		found = append(found, res.Found...)
	}
	return found, nil
}

// topEndpointURLs converts crawl endpoint labels into absolute URLs for probing.
func topEndpointURLs(endpoints []stream.ScoredLine, base string) []string {
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil
	}
	var out []string
	for _, ep := range endpoints {
		text := strings.TrimSpace(ep.Text)
		if text == "" {
			continue
		}
		u, err := url.Parse(text)
		if err != nil {
			continue
		}
		out = append(out, baseURL.ResolveReference(u).String())
	}
	return out
}
