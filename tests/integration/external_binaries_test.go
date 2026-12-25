//go:build integration

package integration

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"cybermes/pkg/crawl"
	"cybermes/pkg/fuzz"
	"cybermes/pkg/nmap"
	"cybermes/pkg/probe"
	"cybermes/pkg/subdomain"
)

func TestIntegration_KatanaCrawlLocalhost(t *testing.T) {
	if crawl.FindKatanaBinary("") == "" {
		t.Skip("katana binary not installed")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><body><a href="/api/health">health</a></body></html>`)
	})
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, `{"ok":true}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, err := crawl.CrawlTarget(ctx, crawl.CrawlOptions{
		TargetURL:    srv.URL,
		Depth:        2,
		MaxEndpoints: 20,
		Timeout:      20 * time.Second,
		PreferKatana: true,
		OutputDir:    t.TempDir(),
	})
	if err != nil {
		t.Fatalf("CrawlTarget with katana failed: %v", err)
	}
	if !strings.Contains(strings.ToLower(res.EngineUsed), "katana") {
		t.Errorf("expected katana engine, got %q", res.EngineUsed)
	}
	if res.TotalEndpointsFound == 0 {
		t.Errorf("expected at least 1 endpoint discovered, got 0")
	}
}

func TestIntegration_HttpxProbeLocalhost(t *testing.T) {
	if probe.FindHttpxBinary("") == "" {
		t.Skip("httpx binary not installed")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><head><title>Cybermes Probe Smoke</title></head><body>ok</body></html>`)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, err := probe.ProbeTarget(ctx, probe.ProbeOptions{
		TargetURL:   srv.URL,
		Timeout:     15 * time.Second,
		PreferHttpx: true,
	})
	if err != nil {
		t.Fatalf("ProbeTarget with httpx failed: %v", err)
	}
	if !strings.Contains(strings.ToLower(res.EngineUsed), "httpx") {
		t.Errorf("expected httpx engine, got %q", res.EngineUsed)
	}
	if res.StatusCode != http.StatusOK {
		t.Errorf("expected status 200, got %d", res.StatusCode)
	}
}

func TestIntegration_FfufFuzzLocalhost(t *testing.T) {
	if fuzz.FindFfufBinary("") == "" {
		t.Skip("ffuf binary not installed")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "healthy")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	wl := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(wl, []byte("health\nmissing-endpoint-xyz\n"), 0600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, err := fuzz.FuzzEndpoints(ctx, fuzz.FuzzOptions{
		TargetURL:    srv.URL,
		WordlistPath: wl,
		StatusCodes:  []int{200},
		Timeout:      15 * time.Second,
		PreferFfuf:   true,
	})
	if err != nil {
		t.Fatalf("FuzzEndpoints with ffuf failed: %v", err)
	}
	if !strings.Contains(strings.ToLower(res.EngineUsed), "ffuf") {
		t.Errorf("expected ffuf engine, got %q", res.EngineUsed)
	}
	found := false
	for _, m := range res.Matches {
		if strings.Contains(m.URL, "/health") || strings.Contains(m.Path, "health") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected /health match in ffuf results, got %+v", res.Matches)
	}
}

func TestIntegration_NmapLocalhost(t *testing.T) {
	if _, err := exec.LookPath("nmap"); err != nil {
		t.Skip("nmap binary not installed")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, err := nmap.ScanTarget(ctx, nmap.NmapOptions{
		Target:               "127.0.0.1",
		Ports:                portStr,
		Timeout:              20 * time.Second,
		PreferNmap:           true,
		SkipServiceDetection: true,
	})
	if err != nil {
		t.Fatalf("ScanTarget with nmap failed: %v", err)
	}
	if !strings.Contains(strings.ToLower(res.EngineUsed), "nmap") {
		t.Errorf("expected nmap engine, got %q", res.EngineUsed)
	}
	found := false
	for _, p := range res.OpenPorts {
		if p.Port == port && strings.EqualFold(p.State, "open") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected port %d open, got %+v", port, res.OpenPorts)
	}
}

func TestIntegration_SubfinderVersion(t *testing.T) {
	bin := subdomain.FindSubfinderBinary("")
	if bin == "" {
		t.Skip("subfinder binary not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-version").CombinedOutput()
	if err != nil {
		t.Fatalf("subfinder -version failed: %v\n%s", err, string(out))
	}
}

func TestIntegration_NucleiVersion(t *testing.T) {
	bin, err := exec.LookPath("nuclei")
	if err != nil {
		t.Skip("nuclei binary not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "-version").CombinedOutput()
	if err != nil {
		t.Fatalf("nuclei -version failed: %v\n%s", err, string(out))
	}
}
