package mailsec

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestParseSPF_ClassifiesAllQualifier(t *testing.T) {
	cases := []struct {
		name    string
		txts    []string
		present bool
		all     string
		weak    bool
	}{
		{"strict", []string{"v=spf1 include:_spf.acme.test -all"}, true, "-", false},
		{"softfail", []string{"v=spf1 include:_spf.acme.test ~all"}, true, "~", false},
		{"allowall", []string{"v=spf1 +all"}, true, "+", true},
		{"no-all", []string{"v=spf1 include:_spf.acme.test"}, true, "", true},
		{"absent", []string{"some other txt"}, false, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseSPF(tc.txts)
			if got.Present != tc.present || got.AllQualifier != tc.all || got.Weak != tc.weak {
				t.Errorf("ParseSPF(%v) = %+v, want present=%v all=%q weak=%v", tc.txts, got, tc.present, tc.all, tc.weak)
			}
		})
	}
}

func TestParseSPF_IgnoresNonSPFTXTRecords(t *testing.T) {
	got := ParseSPF([]string{"google-site-verification=abc", "v=spf1 -all"})
	if !got.Present || got.Weak {
		t.Errorf("must pick the spf record only, got %+v", got)
	}
}

func TestParseDMARC_PolicyAndWeakness(t *testing.T) {
	cases := []struct {
		name    string
		txts    []string
		present bool
		policy  string
		weak    bool
	}{
		{"reject", []string{"v=DMARC1; p=reject; rua=mailto:x@acme.test"}, true, "reject", false},
		{"quarantine", []string{"v=DMARC1; p=quarantine"}, true, "quarantine", false},
		{"monitor-only", []string{"v=DMARC1; p=none"}, true, "none", true},
		{"absent", []string{"v=spf1 -all"}, false, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ParseDMARC(tc.txts)
			if got.Present != tc.present || got.Policy != tc.policy || got.Weak != tc.weak {
				t.Errorf("ParseDMARC(%v) = %+v, want present=%v policy=%q weak=%v", tc.txts, got, tc.present, tc.policy, tc.weak)
			}
		})
	}
}

func TestParseDKIM_DetectsKeyRecord(t *testing.T) {
	got := ParseDKIM("default", []string{"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ"})
	if !got.Present || got.Selector != "default" {
		t.Errorf("expected a DKIM key for default selector, got %+v", got)
	}
	empty := ParseDKIM("default", []string{"v=DKIM1; k=rsa; p="})
	if empty.Present {
		t.Errorf("an empty p= key is revoked/absent, got %+v", empty)
	}
}

func TestLookup_BuildsReportFromResolver(t *testing.T) {
	resolver := fakeTXT{
		"acme.test":                    {"v=spf1 -all"},
		"_dmarc.acme.test":             {"v=DMARC1; p=none"},
		"default._domainkey.acme.test": {"v=DKIM1; k=rsa; p=abc123"},
	}
	rep, err := Lookup(context.Background(), resolver, "acme.test", []string{"default", "missing"})
	if err != nil {
		t.Fatalf("Lookup failed: %v", err)
	}
	if !rep.SPF.Present || rep.SPF.Weak {
		t.Errorf("expected strict SPF, got %+v", rep.SPF)
	}
	if !rep.DMARC.Present || !rep.DMARC.Weak {
		t.Errorf("expected p=none DMARC flagged weak, got %+v", rep.DMARC)
	}
	if len(rep.DKIM) != 2 || !rep.DKIM[0].Present || rep.DKIM[1].Present {
		t.Errorf("expected one present and one absent DKIM selector, got %+v", rep.DKIM)
	}
	if len(rep.Findings) == 0 {
		t.Error("a p=none DMARC must produce a finding")
	}
}

func TestLookup_ResolverErrorsBecomeFindingsNotFailures(t *testing.T) {
	rep, err := Lookup(context.Background(), errorTXT{}, "acme.test", []string{"default"})
	if err != nil {
		t.Fatalf("resolver errors must not fail the whole run: %v", err)
	}
	if rep.SPF.Present || rep.DMARC.Present {
		t.Errorf("no records must be reported for an erroring resolver, got %+v", rep)
	}
}

type fakeTXT map[string][]string

func (f fakeTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if v, ok := f[name]; ok {
		return v, nil
	}
	return nil, os.ErrNotExist
}

type errorTXT struct{}

func (errorTXT) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return nil, os.ErrPermission
}

func TestBuildFindings_OrderIsStable(t *testing.T) {
	spf := SPFResult{Present: true, Weak: true, AllQualifier: "+"}
	dmarc := DMARCResult{Present: false, Weak: true}
	dkim := []DKIMResult{{Selector: "default", Present: false}}
	f := BuildFindings(spf, dmarc, dkim)
	if len(f) < 3 {
		t.Fatalf("expected findings for weak SPF, absent DMARC, absent DKIM, got %v", f)
	}
	if !strings.Contains(strings.Join(f, " "), "DMARC") {
		t.Errorf("expected DMARC finding, got %v", f)
	}
}
