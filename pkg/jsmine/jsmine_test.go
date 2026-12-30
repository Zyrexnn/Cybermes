package jsmine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sampleBundle = `var c={fetch("/api/internal/v2/export",u),base:"/rest/users"};
getConfig(){return{endpoint:"/api/v1/admin/config",key:"AKIAIOSFODNN7EXAMPLE"}}
//# sourceMappingURL=app.a1b2c3.js.map`

var sampleSourceMap = `{"version":3,"sources":["../src/app/config.ts","../src/app/secret-key.ts"],"sourcesContent":["export const cfg={env:'prod'}","export const KEY='` + "sk_" + "live_" + "51H8xYzABCDEFGHijklmnopQR" + `'"],"names":["cfg","KEY"]}`

func TestMine_ExtractsEndpointsAndSecretsFromBundle(t *testing.T) {
	res, _ := Mine([]byte(sampleBundle), "https://acme.test/static/app.js")
	if len(res.Endpoints) == 0 {
		t.Fatal("expected endpoints to be extracted")
	}
	want := map[string]bool{"/api/internal/v2/export": false, "/rest/users": false, "/api/v1/admin/config": false}
	for _, e := range res.Endpoints {
		if _, ok := want[e.Path]; ok {
			want[e.Path] = true
		}
	}
	for p, ok := range want {
		if !ok {
			t.Errorf("expected endpoint %q to be found, got %+v", p, res.Endpoints)
		}
	}
	if len(res.Secrets) == 0 {
		t.Fatal("expected the AWS key in the bundle to be reported as a secret")
	}
	if res.Secrets[0].Pattern != "AWS_ACCESS_KEY" {
		t.Errorf("expected AWS_ACCESS_KEY finding, got %+v", res.Secrets[0])
	}
	if len(res.SourceMaps) != 1 || !strings.HasSuffix(res.SourceMaps[0], "app.a1b2c3.js.map") {
		t.Errorf("expected sourceMappingURL reference, got %+v", res.SourceMaps)
	}
}

func TestMine_IgnoresCommonFalsePositives(t *testing.T) {
	res, _ := Mine([]byte(`var x="/static/logo.png";var y="image/svg+xml";`), "https://acme.test/")
	for _, e := range res.Endpoints {
		if strings.HasSuffix(e.Path, ".png") || strings.Contains(e.Path, "svg") {
			t.Errorf("static assets are not API endpoints, got %+v", e)
		}
	}
	if len(res.Secrets) != 0 {
		t.Errorf("expected no secrets, got %+v", res.Secrets)
	}
}

func TestParseSourceMap_ExposesOriginalSourcesAndContent(t *testing.T) {
	sm, err := ParseSourceMap([]byte(sampleSourceMap))
	if err != nil {
		t.Fatalf("ParseSourceMap failed: %v", err)
	}
	if len(sm.Sources) != 2 {
		t.Errorf("expected 2 sources, got %+v", sm.Sources)
	}
	if len(sm.SourcesContent) != 2 || !strings.Contains(sm.SourcesContent[1], "sk_live_") {
		t.Errorf("expected original source content to be exposed, got %+v", sm.SourcesContent)
	}
	if len(sm.Secrets) == 0 {
		t.Error("expected the Stripe-style key inside sourcesContent to be reported")
	}
}

func TestParseSourceMap_RejectsInvalidJSON(t *testing.T) {
	if _, err := ParseSourceMap([]byte(`{not json`)); err == nil {
		t.Fatal("expected invalid JSON to be rejected")
	}
}

func TestMine_RejectsOversizedInput(t *testing.T) {
	big := strings.Repeat("a", maxBundleBytes+1)
	if _, err := Mine([]byte(big), "https://acme.test/"); err == nil {
		t.Fatal("expected oversized bundle to be rejected")
	}
}

func TestMineFile_ReadsLocalBundle(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "app.js")
	if err := os.WriteFile(p, []byte(sampleBundle), 0644); err != nil {
		t.Fatal(err)
	}
	res, err := MineFile(p, "https://acme.test/static/app.js")
	if err != nil {
		t.Fatalf("MineFile failed: %v", err)
	}
	if len(res.Endpoints) == 0 {
		t.Error("expected endpoints from local file")
	}
}
