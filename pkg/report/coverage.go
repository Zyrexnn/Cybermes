package report

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

var coverageMu sync.Mutex

// FrontierCell represents one untested (vuln_class, endpoint, role) grid cell.
type FrontierCell struct {
	VulnClass string `json:"vuln_class"`
	Endpoint  string `json:"endpoint"`
	Role      string `json:"role"`
}

// CoverageFrontier summarizes the testing coverage grid and remaining open cells.
type CoverageFrontier struct {
	TotalCells        int            `json:"total_cells"`
	CoveredCells      int            `json:"covered_cells"`
	OpenCount         int            `json:"open_count"`
	CompletionPercent float64        `json:"completion_percent"`
	GateReady         bool           `json:"gate_ready"`
	OpenCells         []FrontierCell `json:"open_cells"`
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// ListFindingsReadOnly reads and sorts confirmed findings under targetDir/findings
// without writing SUMMARY.md, metadata.json, or report.html (strictly read-only, F-17 / OQ-05).
func ListFindingsReadOnly(targetDir string) ([]*FindingMeta, error) {
	findingsDir := filepath.Join(targetDir, "findings")
	var findings []*FindingMeta
	entries, err := os.ReadDir(findingsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []*FindingMeta{}, nil
		}
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if !strings.HasSuffix(name, ".md") || name == "summary.md" || name == "readme.md" {
			continue
		}
		meta, parseErr := ParseFindingFile(filepath.Join(findingsDir, e.Name()))
		if parseErr == nil {
			findings = append(findings, meta)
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
	if findings == nil {
		findings = []*FindingMeta{}
	}
	return findings, nil
}

// ComputeCoverageFrontier builds the vuln_class × endpoint × role grid and returns
// every cell not yet recorded in coverage.json.
func ComputeCoverageFrontier(targetDir string, endpoints, vulnClasses, roles []string) (*CoverageFrontier, error) {
	entries, err := LoadCoverage(targetDir)
	if err != nil {
		return nil, err
	}

	if len(vulnClasses) == 0 {
		vulnClasses = []string{"idor", "auth_bypass", "sqli", "xss", "ssrf"}
	}
	if len(roles) == 0 {
		roles = []string{"default"}
	}

	// Deduplicate inputs while preserving deterministic sorted order
	normSet := func(in []string, lower bool) []string {
		seen := make(map[string]bool)
		var out []string
		for _, v := range in {
			s := strings.TrimSpace(v)
			if lower {
				s = strings.ToLower(s)
			}
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
		sort.Strings(out)
		return out
	}

	epList := normSet(endpoints, false)
	vcList := normSet(vulnClasses, true)
	roleList := normSet(roles, true)

	covered := make(map[string]bool)
	for _, e := range entries {
		vc := strings.ToLower(strings.TrimSpace(e.VulnClass))
		ep := strings.TrimSpace(e.Endpoint)
		role := strings.ToLower(strings.TrimSpace(e.Role))
		if role == "" {
			role = "default"
		}
		covered[fmt.Sprintf("%s|%s|%s", vc, ep, role)] = true
		if role == "default" {
			// Legacy role-less coverage entries satisfy default role
			covered[fmt.Sprintf("%s|%s|", vc, ep)] = true
		}
	}

	var openCells []FrontierCell
	total := len(vcList) * len(epList) * len(roleList)
	coveredCount := 0

	for _, ep := range epList {
		for _, vc := range vcList {
			for _, role := range roleList {
				key := fmt.Sprintf("%s|%s|%s", vc, ep, role)
				if covered[key] {
					coveredCount++
				} else {
					openCells = append(openCells, FrontierCell{
						VulnClass: vc,
						Endpoint:  ep,
						Role:      role,
					})
				}
			}
		}
	}
	if openCells == nil {
		openCells = []FrontierCell{}
	}

	pct := 100.0
	if total > 0 {
		pct = float64(coveredCount) * 100.0 / float64(total)
	}

	return &CoverageFrontier{
		TotalCells:        total,
		CoveredCells:      coveredCount,
		OpenCount:         len(openCells),
		CompletionPercent: pct,
		GateReady:         total > 0 && len(openCells) == 0,
		OpenCells:         openCells,
	}, nil
}
