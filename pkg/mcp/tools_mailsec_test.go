package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

type fakeMailTXT map[string][]string

func (f fakeMailTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if v, ok := f[name]; ok {
		return v, nil
	}
	return nil, os.ErrNotExist
}

func TestEmailSecurity_ReportsSPFDmarcAndDkim(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"acme.test\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	s.mailsecResolver = fakeMailTXT{
		"acme.test":                    {"v=spf1 include:_spf.acme.test -all"},
		"_dmarc.acme.test":             {"v=DMARC1; p=none"},
		"default._domainkey.acme.test": {"v=DKIM1; k=rsa; p=abc123"},
	}
	res, err := s.handleEmailSecurity(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_email_security",
		Arguments: map[string]any{
			"domain":      "acme.test",
			"target_slug": "mail_acme",
			"format":      "json",
		},
	}})
	if err != nil || res.IsError {
		t.Fatalf("handleEmailSecurity failed: err=%v res=%+v", err, res)
	}
	txt, _ := mcp.AsTextContent(res.Content[0])
	var out struct {
		Domain string `json:"domain"`
		SPF    struct {
			Present bool `json:"present"`
		} `json:"spf"`
		DMARC struct {
			Present bool   `json:"present"`
			Policy  string `json:"policy"`
			Weak    bool   `json:"weak"`
		} `json:"dmarc"`
		Findings  []string `json:"findings"`
		SavedPath string   `json:"saved_path"`
	}
	if err := json.Unmarshal([]byte(txt.Text), &out); err != nil {
		t.Fatalf("json: %v\n%s", err, txt.Text)
	}
	if !out.SPF.Present {
		t.Errorf("expected SPF present, got %+v", out.SPF)
	}
	if !out.DMARC.Present || out.DMARC.Policy != "none" || !out.DMARC.Weak {
		t.Errorf("expected p=none DMARC flagged weak, got %+v", out.DMARC)
	}
	if len(out.Findings) == 0 {
		t.Error("expected findings for p=none DMARC")
	}
	if out.SavedPath == "" {
		t.Error("expected saved_path")
	}
}

func TestEmailSecurity_ScopeGuardBlocksOutOfScopeDomain(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "scope.yaml"), []byte("targets:\n  - \"acme.test\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(Config{RootDir: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.handleEmailSecurity(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "cybermes_email_security",
		Arguments: map[string]any{
			"domain":      "evil.example.com",
			"target_slug": "mail_acme",
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("expected out-of-scope domain to be rejected, got %+v", res)
	}
}
