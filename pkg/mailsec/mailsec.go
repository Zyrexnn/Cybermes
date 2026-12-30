// Package mailsec assesses email authentication posture (SPF, DMARC, DKIM) from
// public DNS TXT records — a fast, non-intrusive source of medium findings.
package mailsec

import (
	"context"
	"strings"
)

// TXTResolver resolves TXT records for a name.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// SPFResult summarizes the SPF record for a domain.
type SPFResult struct {
	Present      bool   `json:"present"`
	Record       string `json:"record,omitempty"`
	AllQualifier string `json:"all_qualifier,omitempty"`
	Weak         bool   `json:"weak"`
}

// DMARCResult summarizes the DMARC policy for a domain.
type DMARCResult struct {
	Present bool   `json:"present"`
	Record  string `json:"record,omitempty"`
	Policy  string `json:"policy,omitempty"`
	Weak    bool   `json:"weak"`
}

// DKIMResult reports whether a selector publishes a usable key.
type DKIMResult struct {
	Selector string `json:"selector"`
	Present  bool   `json:"present"`
}

// Report is the full email-security posture for one domain.
type Report struct {
	Domain   string       `json:"domain"`
	SPF      SPFResult    `json:"spf"`
	DMARC    DMARCResult  `json:"dmarc"`
	DKIM     []DKIMResult `json:"dkim"`
	Findings []string     `json:"findings"`
}

// ParseSPF reads the v=spf1 record and classifies its terminal "all" qualifier.
// "+all" and a missing "all" both leave the domain open to spoofing.
func ParseSPF(txts []string) SPFResult {
	var res SPFResult
	for _, t := range txts {
		record := strings.TrimSpace(t)
		if !strings.HasPrefix(strings.ToLower(record), "v=spf1") {
			continue
		}
		res.Present = true
		res.Record = record
		fields := strings.Fields(record)
		res.AllQualifier = allQualifier(fields)
		// "-" (hard fail) and "~" (softfail) both reject unlisted senders in practice;
		// only "+all" or a missing all mechanism leaves the domain open.
		switch res.AllQualifier {
		case "-", "~":
			res.Weak = false
		default:
			res.Weak = true
		}
		return res
	}
	res.Weak = true
	return res
}

// allQualifier finds the terminal "all" mechanism and returns its qualifier
// ("-", "~", "+", "?"), or "" when there is no all mechanism.
func allQualifier(fields []string) string {
	for _, f := range fields {
		lower := strings.ToLower(f)
		if lower == "all" {
			return "+"
		}
		if strings.HasSuffix(lower, "all") && len(lower) == 4 {
			q := lower[0]
			if strings.ContainsAny(string(q), "-~+?") {
				return string(q)
			}
		}
	}
	return ""
}

// ParseDMARC reads the v=DMARC1 record and extracts its policy. p=none monitors
// without enforcing, so spoofed mail is still delivered.
func ParseDMARC(txts []string) DMARCResult {
	for _, t := range txts {
		record := strings.TrimSpace(t)
		if !strings.Contains(strings.ToUpper(record), "V=DMARC1") {
			continue
		}
		res := DMARCResult{Present: true, Record: record}
		for _, part := range strings.Split(record, ";") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(strings.ToLower(part), "p=") {
				res.Policy = strings.ToLower(strings.TrimSpace(part[2:]))
			}
		}
		switch res.Policy {
		case "reject", "quarantine":
			res.Weak = false
		default:
			res.Weak = true
		}
		return res
	}
	return DMARCResult{Weak: true}
}

// ParseDKIM reports whether a selector publishes a usable public key.
// A record with an empty p= tag is a revoked key, not a working one.
func ParseDKIM(selector string, txts []string) DKIMResult {
	res := DKIMResult{Selector: selector}
	for _, t := range txts {
		record := strings.TrimSpace(t)
		lower := strings.ToLower(record)
		if !strings.Contains(lower, "v=dkim1") && !strings.Contains(lower, "p=") {
			continue
		}
		for _, part := range strings.Split(record, ";") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(strings.ToLower(part), "p=") {
				if strings.TrimSpace(part[2:]) != "" {
					res.Present = true
				}
				return res
			}
		}
	}
	return res
}

// commonSelectors are tried when the caller does not name DKIM selectors.
var commonSelectors = []string{"default", "google", "selector1", "selector2", "k1", "mail", "dkim"}

// Lookup builds a full report. Resolver errors are treated as "record absent"
// rather than aborting, so one dead lookup does not hide the other findings.
func Lookup(ctx context.Context, resolver TXTResolver, domain string, selectors []string) (*Report, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	rep := &Report{Domain: domain}
	if len(selectors) == 0 {
		selectors = commonSelectors
	}

	spfTXT, _ := resolver.LookupTXT(ctx, domain)
	rep.SPF = ParseSPF(spfTXT)

	dmarcTXT, _ := resolver.LookupTXT(ctx, "_dmarc."+domain)
	rep.DMARC = ParseDMARC(dmarcTXT)

	for _, sel := range selectors {
		txts, _ := resolver.LookupTXT(ctx, sel+"._domainkey."+domain)
		rep.DKIM = append(rep.DKIM, ParseDKIM(sel, txts))
	}

	rep.Findings = BuildFindings(rep.SPF, rep.DMARC, rep.DKIM)
	return rep, nil
}

// BuildFindings turns the parsed records into human-readable findings, in a stable order.
func BuildFindings(spf SPFResult, dmarc DMARCResult, dkim []DKIMResult) []string {
	var findings []string
	switch {
	case !spf.Present:
		findings = append(findings, "No SPF record published: anyone can spoof this domain's envelope sender")
	case spf.Weak && spf.AllQualifier == "+":
		findings = append(findings, "SPF ends with '+all', which permits every sender")
	case spf.Weak:
		findings = append(findings, "SPF has no strict 'all' mechanism ('-all'), so unlisted senders are not rejected")
	}

	switch {
	case !dmarc.Present:
		findings = append(findings, "No DMARC record published: receivers have no policy for spoofed mail")
	case dmarc.Policy == "none":
		findings = append(findings, "DMARC policy is p=none (monitor only): spoofed mail is still delivered")
	case dmarc.Weak:
		findings = append(findings, "DMARC record has no enforcing policy (p=reject or p=quarantine)")
	}

	anyDKIM := false
	for _, d := range dkim {
		if d.Present {
			anyDKIM = true
			break
		}
	}
	if !anyDKIM {
		findings = append(findings, "No DKIM key found for the tested selectors: message integrity cannot be verified")
	}
	return findings
}
