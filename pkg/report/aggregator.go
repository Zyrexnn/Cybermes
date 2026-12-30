package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type CoverageEntry struct {
	VulnClass    string `json:"vuln_class"`
	Endpoint     string `json:"endpoint"`
	Role         string `json:"role,omitempty"`
	Status       string `json:"status"`
	Notes        string `json:"notes,omitempty"`
	EvidencePath string `json:"evidence_path,omitempty"`
	UpdatedAt    string `json:"updated_at"`
}

type SummaryData struct {
	Target          string            `json:"target"`
	ScanTime        string            `json:"scan_time"`
	TotalFindings   int               `json:"total_findings"`
	SeveritySummary map[string]int    `json:"severity_summary"`
	Findings        []*FindingMeta    `json:"findings"`
	Coverage        []CoverageEntry   `json:"coverage,omitempty"`
	PoCs            []string          `json:"pocs"`
	EvidenceFiles   []string          `json:"evidence_files"`
	ReconNotes      *string           `json:"recon_notes"`
}

// LoadCoverage reads coverage.json from targetDir if present.
func LoadCoverage(targetDir string) ([]CoverageEntry, error) {
	covPath := filepath.Join(targetDir, "coverage.json")
	data, err := os.ReadFile(covPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var entries []CoverageEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	return entries, nil
}

// UpsertCoverage atomically inserts or updates a coverage ledger entry keyed by (vuln_class, endpoint, role).
func UpsertCoverage(targetDir string, entry CoverageEntry) ([]CoverageEntry, error) {
	coverageMu.Lock()
	defer coverageMu.Unlock()

	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return nil, err
	}
	entries, err := LoadCoverage(targetDir)
	if err != nil {
		return nil, err
	}
	entry.VulnClass = strings.ToLower(strings.TrimSpace(entry.VulnClass))
	entry.Endpoint = strings.TrimSpace(entry.Endpoint)
	entry.Role = strings.ToLower(strings.TrimSpace(entry.Role))
	entry.Status = strings.ToLower(strings.TrimSpace(entry.Status))
	if entry.UpdatedAt == "" {
		entry.UpdatedAt = time.Now().Format(time.RFC3339)
	}

	updated := false
	for i := range entries {
		if strings.EqualFold(entries[i].VulnClass, entry.VulnClass) &&
			strings.TrimSpace(entries[i].Endpoint) == entry.Endpoint &&
			strings.EqualFold(strings.TrimSpace(entries[i].Role), entry.Role) {
			entries[i] = entry
			updated = true
			break
		}
	}
	if !updated {
		entries = append(entries, entry)
	}

	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].VulnClass != entries[j].VulnClass {
			return entries[i].VulnClass < entries[j].VulnClass
		}
		if entries[i].Endpoint != entries[j].Endpoint {
			return entries[i].Endpoint < entries[j].Endpoint
		}
		return entries[i].Role < entries[j].Role
	})

	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(targetDir, "coverage.json"), data, 0644); err != nil {
		return nil, err
	}
	return entries, nil
}

func AggregateTarget(targetDir string) (*SummaryData, error) {
	findingsDir := filepath.Join(targetDir, "findings")
	pocsDir := filepath.Join(targetDir, "pocs")
	evidenceDir := filepath.Join(targetDir, "evidence")
	targetName := filepath.Base(targetDir)

	var findings []*FindingMeta
	if entries, err := os.ReadDir(findingsDir); err == nil {
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := strings.ToLower(e.Name())
			if !strings.HasSuffix(name, ".md") || name == "summary.md" || name == "readme.md" {
				continue
			}
			meta, err := ParseFindingFile(filepath.Join(findingsDir, e.Name()))
			if err == nil {
				findings = append(findings, meta)
			}
		}
	}

	sort.SliceStable(findings, func(i, j int) bool {
		wI := severityWeights[findings[i].Severity]
		wJ := severityWeights[findings[j].Severity]
		if wI != wJ {
			return wI < wJ
		}
		return findings[i].Title < findings[j].Title
	})

	var pocs []string
	if entries, err := os.ReadDir(pocsDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				pocs = append(pocs, e.Name())
			}
		}
	}
	sort.Strings(pocs)

	var evidence []string
	if entries, err := os.ReadDir(evidenceDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				evidence = append(evidence, e.Name())
			}
		}
	}
	sort.Strings(evidence)

	sevSummary := map[string]int{
		"CRITICAL":      0,
		"HIGH":          0,
		"MEDIUM":        0,
		"LOW":           0,
		"INFORMATIONAL": 0,
	}
	for _, f := range findings {
		if _, ok := sevSummary[f.Severity]; ok {
			sevSummary[f.Severity]++
		}
	}

	var reconNotes *string
	reconPath := filepath.Join(evidenceDir, "recon_notes.md")
	if _, err := os.Stat(reconPath); err == nil {
		rn := "evidence/recon_notes.md"
		reconNotes = &rn
	}

	coverage, _ := LoadCoverage(targetDir)

	summaryData := &SummaryData{
		Target:          targetName,
		ScanTime:        time.Now().Format("2006-01-02 15:04:05"),
		TotalFindings:   len(findings),
		SeveritySummary: sevSummary,
		Findings:        findings,
		Coverage:        coverage,
		PoCs:            pocs,
		EvidenceFiles:   evidence,
		ReconNotes:      reconNotes,
	}

	metaFile := filepath.Join(targetDir, "metadata.json")
	metaBytes, err := json.MarshalIndent(summaryData, "", "  ")
	if err == nil {
		_ = writeFileAtomic(metaFile, metaBytes, 0644)
	}

	summaryFile := filepath.Join(targetDir, "SUMMARY.md")
	existingBytes, _ := os.ReadFile(summaryFile)
	customContent := ExtractCustomSections(string(existingBytes))

	if err := GenerateSummaryMD(targetDir, summaryData, customContent); err != nil {
		return nil, err
	}

	// Always generate interactive report.html dashboard
	_, _ = GenerateHTMLDashboard(targetDir, summaryData)

	return summaryData, nil
}

// AggregateTargetWithPDF aggregates findings, generates SUMMARY.md, metadata.json, report.html, and optionally REPORT_<target>.pdf
func AggregateTargetWithPDF(targetDir string, generatePDF bool) (*SummaryData, *ReportArtifacts, error) {
	summaryData, err := AggregateTarget(targetDir)
	if err != nil {
		return nil, nil, err
	}
	artifacts, err := GenerateFullReport(targetDir, summaryData, generatePDF)
	return summaryData, artifacts, err
}

func GenerateSummaryMD(targetDir string, data *SummaryData, customContent string) error {
	var sb strings.Builder

	sb.WriteString(fmt.Sprintf("# 🛡️ Security Assessment Summary: `%s`\n\n", data.Target))
	sb.WriteString(fmt.Sprintf("- **Generated At**: %s\n", data.ScanTime))
	sb.WriteString(fmt.Sprintf("- **Total Confirmed Findings**: %d\n", data.TotalFindings))
	sb.WriteString(fmt.Sprintf("- **Severity Breakdown**: 🔴 Critical: %d | 🟠 High: %d | 🟡 Medium: %d | 🔵 Low: %d | ⚪ Info: %d\n\n",
		data.SeveritySummary["CRITICAL"],
		data.SeveritySummary["HIGH"],
		data.SeveritySummary["MEDIUM"],
		data.SeveritySummary["LOW"],
		data.SeveritySummary["INFORMATIONAL"],
	))
	sb.WriteString("---\n\n## 📑 Findings Matrix\n\n")
	sb.WriteString("| Severity | Title / Vulnerability | Proof Strength | CVSS v3.1 | CWE | Affected Endpoint | Report Link |\n")
	sb.WriteString("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")

	if len(data.Findings) == 0 {
		sb.WriteString("| - | *No confirmed vulnerabilities reported* | - | - | - | - | - |\n")
	} else {
		for _, f := range data.Findings {
			badge := f.Severity
			switch f.Severity {
			case "CRITICAL":
				badge = "🔴 `CRITICAL`"
			case "HIGH":
				badge = "🟠 `HIGH`"
			case "MEDIUM":
				badge = "🟡 `MEDIUM`"
			case "LOW":
				badge = "🔵 `LOW`"
			case "INFORMATIONAL":
				badge = "⚪ `INFO`"
			default:
				badge = fmt.Sprintf("`%s`", f.Severity)
			}
			verifStatus := f.VerificationStatus
			if verifStatus == "" {
				verifStatus = "unverified"
			}
			proofStr := fmt.Sprintf("PoE %d/4 (`%s`)", f.PoELevel, verifStatus)
			link := fmt.Sprintf("[%s](%s)", f.FileName, f.RelativePath)
			sb.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s | `%s` | %s |\n",
				badge, f.Title, proofStr, f.CVSS, f.CWE, f.Endpoint, link))
		}
	}

	if len(data.Coverage) > 0 {
		sb.WriteString("\n---\n\n## 📊 Testing Coverage Ledger\n\n")
		sb.WriteString("| Vuln Class | Endpoint | Status | Notes |\n")
		sb.WriteString("| :--- | :--- | :--- | :--- |\n")
		for _, c := range data.Coverage {
			notes := c.Notes
			if notes == "" {
				notes = "-"
			}
			sb.WriteString(fmt.Sprintf("| `%s` | `%s` | `%s` | %s |\n", c.VulnClass, c.Endpoint, c.Status, notes))
		}
	}

	sb.WriteString("\n---\n\n## 🧪 Proof of Concept Scripts (`pocs/`)\n\n")
	if len(data.PoCs) > 0 {
		for _, poc := range data.PoCs {
			sb.WriteString(fmt.Sprintf("- [`pocs/%s`](pocs/%s)\n", poc, poc))
		}
	} else {
		sb.WriteString("- *No standalone PoC scripts attached.*\n")
	}

	sb.WriteString("\n## 📁 Evidence & Recon Notes (`evidence/`)\n\n")
	if data.ReconNotes != nil {
		sb.WriteString(fmt.Sprintf("- 📝 **[Reconnaissance & Informational Notes](%s)**\n", *data.ReconNotes))
	}
	if len(data.EvidenceFiles) > 0 {
		for _, ev := range data.EvidenceFiles {
			sb.WriteString(fmt.Sprintf("- [`evidence/%s`](evidence/%s)\n", ev, ev))
		}
	} else {
		sb.WriteString("- *No visual or trace evidence attached.*\n")
	}

	if customContent != "" {
		sb.WriteString("\n---\n\n")
		sb.WriteString(customContent)
		sb.WriteString("\n")
	}

	sb.WriteString("\n")

	summaryPath := filepath.Join(targetDir, "SUMMARY.md")
	return writeFileAtomic(summaryPath, []byte(sb.String()), 0644)
}

func AggregateAll(reportsDir string) ([]*SummaryData, error) {
	entries, err := os.ReadDir(reportsDir)
	if err != nil {
		return nil, err
	}
	var results []*SummaryData
	for _, e := range entries {
		if e.IsDir() {
			targetDir := filepath.Join(reportsDir, e.Name())
			summary, err := AggregateTarget(targetDir)
			if err == nil {
				results = append(results, summary)
			}
		}
	}
	return results, nil
}
