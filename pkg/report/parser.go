package report

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	frontmatterRe     = regexp.MustCompile(`(?s)^---\s*\n(.*?)\n---`)
	fmTitleRe         = regexp.MustCompile(`(?m)^title:\s*['"]?(.+?)['"]?$`)
	fmSeverityRe      = regexp.MustCompile(`(?mi)^severity:\s*['"]?([A-Za-z]+)['"]?$`)
	fmMethodRe        = regexp.MustCompile(`(?mi)^method:\s*['"]?([A-Za-z]+)['"]?$`)
	fmVulnClassRe     = regexp.MustCompile(`(?mi)^vuln_class:\s*['"]?([A-Za-z0-9_\-]+)['"]?$`)
	fmPoELevelRe      = regexp.MustCompile(`(?mi)^poe_level:\s*['"]?(\d+)['"]?$`)
	fmVerifStatusRe   = regexp.MustCompile(`(?mi)^verification_status:\s*['"]?([A-Za-z0-9_\-]+)['"]?$`)
	fmArtifactPathRe  = regexp.MustCompile(`(?mi)^artifact_path:\s*['"]?(.+?)['"]?$`)
	fmArtifactSHARe   = regexp.MustCompile(`(?mi)^artifact_sha256:\s*['"]?([A-Fa-f0-9]+)['"]?$`)
	fmConfRationaleRe = regexp.MustCompile(`(?mi)^confidence_rationale:\s*['"]?(.+?)['"]?$`)
	fmCounterevRe     = regexp.MustCompile(`(?mi)^counterevidence:\s*['"]?(.+?)['"]?$`)
	headingTitleRe    = regexp.MustCompile(`(?m)^#\s+(?:(?:Vulnerability Report|Finding|Vuln):\s*)?(?:\[[A-Z]+\]\s*[-:]?\s*)?(?:[0-9]+\.\s*)?(.+)$`)

	tableSevRe = regexp.MustCompile(`(?i)\|\s*\*{0,2}(?:Severity|Severity Rating|Risk Level)\*{0,2}\s*\|\s*[\x60*]?([A-Za-z]+)`)
	kvSevRe    = regexp.MustCompile(`(?i)(?:Severity|Severity Rating|Risk Level)\*{0,2}\s*[:=]\s*[\x60*]?([A-Za-z]+)`)

	tableCvssRe = regexp.MustCompile(`(?i)\|\s*\*{0,2}CVSS(?:\s*v?3(?:\.1)?)?(?:\s*Score)?\*{0,2}\s*\|\s*[\x60*]?([0-9\.]+(?:\s*\([^\)\|\n]+\))?)`)
	kvCvssRe    = regexp.MustCompile(`(?i)CVSS(?:\s*v?3(?:\.1)?)?(?:\s*Score)?\*{0,2}\s*[:=]\s*[\x60*]?([0-9\.]+(?:\s*\([^\)\|\n]+\))?)`)

	tableCweRe = regexp.MustCompile(`(?i)\|\s*\*{0,2}CWE\*{0,2}\s*\|\s*[\x60*]?((?:CWE-)?\d+[^|*\n\x60]*)`)
	kvCweRe    = regexp.MustCompile(`(?i)CWE\*{0,2}\s*[:=]\s*[\x60*]?((?:CWE-)?\d+[^|*\n\x60]*)`)

	tableEpRe = regexp.MustCompile(`(?i)\|\s*\*{0,2}(?:Affected Endpoint|Affected Asset|Target|Endpoint|URL/Host|URL)\*{0,2}\s*\|\s*[\x60*]?([^|*\n\x60]+)`)
	kvEpRe    = regexp.MustCompile(`(?i)(?:Affected Endpoint|Affected Asset|Target|Endpoint|URL/Host|URL)\*{0,2}\s*[:=]\s*[\x60*]?([^|*\n\x60]+)`)

	prefixSevRe = regexp.MustCompile(`(?i)^(?:\[)?(CRITICAL|HIGH|MEDIUM|LOW|INFO|INFORMATIONAL)(?:\])?[-_]`)
)

var severityWeights = map[string]int{
	"CRITICAL":      1,
	"HIGH":          2,
	"MEDIUM":        3,
	"LOW":           4,
	"INFORMATIONAL": 5,
	"UNKNOWN":       6,
}

type FindingMeta struct {
	FileName            string `json:"file_name"`
	RelativePath        string `json:"relative_path"`
	Title               string `json:"title"`
	Severity            string `json:"severity"`
	Method              string `json:"method,omitempty"`
	VulnClass           string `json:"vuln_class,omitempty"`
	CVSS                string `json:"cvss"`
	CWE                 string `json:"cwe"`
	Endpoint            string `json:"endpoint"`
	PoELevel            int    `json:"poe_level"`
	VerificationStatus  string `json:"verification_status"`
	ArtifactPath        string `json:"artifact_path,omitempty"`
	ArtifactSHA256      string `json:"artifact_sha256,omitempty"`
	ConfidenceRationale string `json:"confidence_rationale,omitempty"`
	Counterevidence     string `json:"counterevidence,omitempty"`
	LastModified        string `json:"last_modified"`
}

func CleanExtractedValue(val string) string {
	return strings.Trim(strings.TrimSpace(val), "`*_")
}

// ValidateFindingFilename enforces clean snake_case severity filenames without brackets
// and rejects informational findings from being stored as standalone finding markdown files.
func ValidateFindingFilename(filename string) error {
	trimmed := strings.TrimSpace(filename)
	if trimmed == "" {
		return fmt.Errorf("finding filename cannot be empty")
	}

	base := filepath.Base(trimmed)
	if base == "." || base == "/" || base == "\\" {
		return fmt.Errorf("invalid finding filename %q", trimmed)
	}

	if strings.ContainsAny(base, "[]") {
		return fmt.Errorf("finding filename %q contains brackets; use snake_case like high_vuln_name.md", base)
	}

	lower := strings.ToLower(base)
	if strings.HasPrefix(lower, "info_") || strings.HasPrefix(lower, "informational_") {
		return fmt.Errorf("informational finding %q must be grouped into evidence/recon_notes.md", base)
	}

	return nil
}

func ParseFindingFile(filePath string) (*FindingMeta, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	content := strings.ReplaceAll(string(data), "\r\n", "\n")
	filename := filepath.Base(filePath)

	var title string
	fmM := frontmatterRe.FindStringSubmatch(content)
	if len(fmM) > 1 {
		fmTitleM := fmTitleRe.FindStringSubmatch(fmM[1])
		if len(fmTitleM) > 1 {
			title = strings.TrimSpace(fmTitleM[1])
		}
	}
	if title == "" {
		hTitleM := headingTitleRe.FindStringSubmatch(content)
		if len(hTitleM) > 1 {
			title = strings.TrimSpace(hTitleM[1])
		} else {
			title = strings.ReplaceAll(strings.ReplaceAll(strings.TrimSuffix(filename, ".md"), "_", " "), "-", " ")
		}
	}

	var severity string
	if len(fmM) > 1 {
		fmSevM := fmSeverityRe.FindStringSubmatch(fmM[1])
		if len(fmSevM) > 1 {
			severity = strings.ToUpper(strings.TrimSpace(fmSevM[1]))
		}
	}
	if severity == "" {
		if m := tableSevRe.FindStringSubmatch(content); len(m) > 1 {
			severity = strings.ToUpper(strings.TrimSpace(m[1]))
		} else if m := kvSevRe.FindStringSubmatch(content); len(m) > 1 {
			severity = strings.ToUpper(strings.TrimSpace(m[1]))
		} else if m := prefixSevRe.FindStringSubmatch(filename); len(m) > 1 {
			severity = strings.ToUpper(m[1])
		} else {
			severity = "UNKNOWN"
		}
	}

	if severity == "INFO" || severity == "NOTE" {
		severity = "INFORMATIONAL"
	}
	if _, ok := severityWeights[severity]; !ok {
		severity = "UNKNOWN"
	}

	var cvss string
	if m := tableCvssRe.FindStringSubmatch(content); len(m) > 1 {
		cvss = CleanExtractedValue(m[1])
	} else if m := kvCvssRe.FindStringSubmatch(content); len(m) > 1 {
		cvss = CleanExtractedValue(m[1])
	} else {
		cvss = "N/A"
	}

	var cwe string
	if m := tableCweRe.FindStringSubmatch(content); len(m) > 1 {
		raw := CleanExtractedValue(m[1])
		if strings.HasPrefix(strings.ToUpper(raw), "CWE-") {
			cwe = raw
		} else {
			cwe = "CWE-" + raw
		}
	} else if m := kvCweRe.FindStringSubmatch(content); len(m) > 1 {
		raw := CleanExtractedValue(m[1])
		if strings.HasPrefix(strings.ToUpper(raw), "CWE-") {
			cwe = raw
		} else {
			cwe = "CWE-" + raw
		}
	} else {
		cwe = "N/A"
	}

	var endpoint string
	if m := tableEpRe.FindStringSubmatch(content); len(m) > 1 {
		endpoint = CleanExtractedValue(m[1])
	} else if m := kvEpRe.FindStringSubmatch(content); len(m) > 1 {
		endpoint = CleanExtractedValue(m[1])
	} else {
		endpoint = "N/A"
	}

	poeLevel := 0
	verificationStatus := "unverified"
	var method, vulnClass, artifactPath, artifactSHA256, confidenceRationale, counterevidence string
	if len(fmM) > 1 {
		fmBlock := fmM[1]
		if m := fmMethodRe.FindStringSubmatch(fmBlock); len(m) > 1 {
			method = strings.ToUpper(strings.TrimSpace(m[1]))
		}
		if m := fmVulnClassRe.FindStringSubmatch(fmBlock); len(m) > 1 {
			vulnClass = strings.ToLower(strings.TrimSpace(m[1]))
		}
		if m := fmPoELevelRe.FindStringSubmatch(fmBlock); len(m) > 1 {
			if lvl, err := strconv.Atoi(strings.TrimSpace(m[1])); err == nil && lvl >= 0 && lvl <= 4 {
				poeLevel = lvl
			}
		}
		if m := fmVerifStatusRe.FindStringSubmatch(fmBlock); len(m) > 1 {
			verificationStatus = strings.TrimSpace(m[1])
		}
		if m := fmArtifactPathRe.FindStringSubmatch(fmBlock); len(m) > 1 {
			artifactPath = strings.TrimSpace(m[1])
		}
		if m := fmArtifactSHARe.FindStringSubmatch(fmBlock); len(m) > 1 {
			artifactSHA256 = strings.TrimSpace(m[1])
		}
		if m := fmConfRationaleRe.FindStringSubmatch(fmBlock); len(m) > 1 {
			confidenceRationale = strings.TrimSpace(m[1])
		}
		if m := fmCounterevRe.FindStringSubmatch(fmBlock); len(m) > 1 {
			counterevidence = strings.TrimSpace(m[1])
		}
	}

	if method == "" && endpoint != "" && endpoint != "N/A" {
		extractedMethod, _ := ExtractMethodAndEndpoint("", endpoint)
		if extractedMethod != "" {
			method = extractedMethod
		}
	}

	info, _ := os.Stat(filePath)
	modTime := time.Now().Format("2006-01-02 15:04:05")
	if info != nil {
		modTime = info.ModTime().Format("2006-01-02 15:04:05")
	}

	return &FindingMeta{
		FileName:            filename,
		RelativePath:        "findings/" + filename,
		Title:               title,
		Severity:            severity,
		Method:              method,
		VulnClass:           vulnClass,
		CVSS:                cvss,
		CWE:                 cwe,
		Endpoint:            endpoint,
		PoELevel:            poeLevel,
		VerificationStatus:  verificationStatus,
		ArtifactPath:        artifactPath,
		ArtifactSHA256:      artifactSHA256,
		ConfidenceRationale: confidenceRationale,
		Counterevidence:     counterevidence,
		LastModified:        modTime,
	}, nil
}

func ExtractCustomSections(existingContent string) string {
	if existingContent == "" {
		return ""
	}
	customPattern := regexp.MustCompile(`(?si)(##\s+(?:Verified Working Controls|Executive Narrative|Recommendations|Priority Action Items|Attack Path Narrative).*)$`)
	m := customPattern.FindStringSubmatch(existingContent)
	if len(m) > 1 {
		return strings.TrimSpace(m[1])
	}
	return ""
}
