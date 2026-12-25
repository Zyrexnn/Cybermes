package search

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

const indexCacheVersion = 2

var indexFileMu sync.Mutex

// DirFingerprint captures lightweight file-tree state for mtime/rename-based cache invalidation.
type DirFingerprint struct {
	FileCount   int    `json:"file_count"`
	MaxMtimeNs  int64  `json:"max_mtime_ns"`
	TotalSize   int64  `json:"total_size"`
	EntriesHash string `json:"entries_hash"`
}

// IndexedFileRecord is the JSON-serializable representation of an indexed knowledge file.
type IndexedFileRecord struct {
	Path      string `json:"path"`
	NameLower string `json:"name_lower"`
	RelLower  string `json:"rel_lower"`
}

// PersistedIndex stores both knowledge and skills index caches in .cybermes/cache/index.json.
type PersistedIndex struct {
	Version        int                 `json:"version"`
	KnowledgeDir   string              `json:"knowledge_dir,omitempty"`
	KnowledgeFP    DirFingerprint      `json:"knowledge_fp"`
	KnowledgeFiles []IndexedFileRecord `json:"knowledge_files,omitempty"`
	SkillsDir      string              `json:"skills_dir,omitempty"`
	SkillsFP       DirFingerprint      `json:"skills_fp"`
	Skills         json.RawMessage     `json:"skills,omitempty"`
}

// CacheFilePath returns the workspace path to .cybermes/cache/index.json.
func CacheFilePath(rootDir string) string {
	return filepath.Join(rootDir, ".cybermes", "cache", "index.json")
}

// ComputeDirFingerprint walks baseDir without reading file contents to compute
// a deterministic (count, max mtime, total size, sorted entries hash) fingerprint for cache invalidation.
func ComputeDirFingerprint(baseDir string, skipDir func(name string, path string) bool, matchFile func(name string) bool) DirFingerprint {
	var fp DirFingerprint
	cleanBase := filepath.Clean(baseDir)
	if info, err := os.Stat(cleanBase); err == nil {
		fp.MaxMtimeNs = info.ModTime().UnixNano()
	} else {
		return fp
	}
	var entries []string
	_ = filepath.WalkDir(cleanBase, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != cleanBase && skipDir != nil && skipDir(d.Name(), path) {
				return filepath.SkipDir
			}
			if info, iErr := d.Info(); iErr == nil {
				if mt := info.ModTime().UnixNano(); mt > fp.MaxMtimeNs {
					fp.MaxMtimeNs = mt
				}
			}
			return nil
		}
		if matchFile != nil && !matchFile(d.Name()) {
			return nil
		}
		fp.FileCount++
		rel, _ := filepath.Rel(cleanBase, path)
		var size, mt int64
		if info, iErr := d.Info(); iErr == nil {
			mt = info.ModTime().UnixNano()
			if mt > fp.MaxMtimeNs {
				fp.MaxMtimeNs = mt
			}
			size = info.Size()
			fp.TotalSize += size
		}
		entries = append(entries, fmt.Sprintf("%s|%d|%d", filepath.ToSlash(rel), size, mt))
		return nil
	})
	sort.Strings(entries)
	h := sha256.New()
	for _, e := range entries {
		_, _ = h.Write([]byte(e))
		_, _ = h.Write([]byte{'\n'})
	}
	fp.EntriesHash = hex.EncodeToString(h.Sum(nil))
	return fp
}

func resolveCachePathWithMissingTail(absPath string) (string, error) {
	resolved, err := filepath.EvalSymlinks(absPath)
	if err == nil {
		return resolved, nil
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	var tail []string
	cur := absPath
	for {
		if lfi, lErr := os.Lstat(cur); lErr == nil {
			if lfi.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("dangling symlink rejected: %s", cur)
			}
		} else if !os.IsNotExist(lErr) {
			return "", lErr
		}
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if parent == cur {
			return "", err
		}
		tail = append([]string{base}, tail...)
		cur = parent
		resolvedParent, pErr := filepath.EvalSymlinks(cur)
		if pErr == nil {
			return filepath.Join(append([]string{resolvedParent}, tail...)...), nil
		}
		if !os.IsNotExist(pErr) {
			return "", pErr
		}
	}
}

func isSafeCachePath(rootDir, targetPath string) bool {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return false
	}
	resRoot, err := resolveCachePathWithMissingTail(absRoot)
	if err != nil {
		return false
	}
	resTarget, err := resolveCachePathWithMissingTail(absTarget)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(resRoot, resTarget)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// LoadPersistedIndex loads .cybermes/cache/index.json safely. Returns nil on missing/invalid/unsafe cache.
func LoadPersistedIndex(rootDir string) *PersistedIndex {
	if strings.TrimSpace(rootDir) == "" {
		return nil
	}
	indexFileMu.Lock()
	defer indexFileMu.Unlock()

	cachePath := CacheFilePath(rootDir)
	if !isSafeCachePath(rootDir, cachePath) {
		return nil
	}
	fi, err := os.Stat(cachePath)
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	data, err := os.ReadFile(cachePath)
	if err != nil {
		return nil
	}
	var idx PersistedIndex
	if err := json.Unmarshal(data, &idx); err != nil || idx.Version != indexCacheVersion {
		return nil
	}
	return &idx
}

// UpdatePersistedIndex atomically merges updates into .cybermes/cache/index.json.
func UpdatePersistedIndex(rootDir string, mutate func(*PersistedIndex)) {
	if strings.TrimSpace(rootDir) == "" || mutate == nil {
		return
	}
	indexFileMu.Lock()
	defer indexFileMu.Unlock()

	cachePath := CacheFilePath(rootDir)
	if !isSafeCachePath(rootDir, cachePath) {
		return
	}
	var idx PersistedIndex
	if fi, statErr := os.Stat(cachePath); statErr == nil && fi.Mode().IsRegular() {
		if data, err := os.ReadFile(cachePath); err == nil {
			if err := json.Unmarshal(data, &idx); err != nil || idx.Version != indexCacheVersion {
				idx = PersistedIndex{Version: indexCacheVersion}
			}
		} else {
			idx = PersistedIndex{Version: indexCacheVersion}
		}
	} else {
		idx = PersistedIndex{Version: indexCacheVersion}
	}
	idx.Version = indexCacheVersion
	mutate(&idx)

	cacheDir := filepath.Dir(cachePath)
	if !isSafeCachePath(rootDir, cacheDir) {
		return
	}
	if err := os.MkdirAll(cacheDir, 0755); err != nil {
		return
	}
	out, err := json.MarshalIndent(&idx, "", "  ")
	if err != nil {
		return
	}
	tmpFile, err := os.CreateTemp(cacheDir, ".index-*.tmp")
	if err != nil {
		return
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(out); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if err := tmpFile.Chmod(0644); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return
	}
	if err := os.Rename(tmpPath, cachePath); err != nil {
		_ = os.Remove(tmpPath)
	}
}

var (
	headingRegex = regexp.MustCompile(`^#{1,4}\s+(.+)$`)
	codeBlockRe  = regexp.MustCompile("(?s)```[a-zA-Z0-9_-]*\n.*?```")
)

var kbMapping = map[string]string{
	"payloads":   "PayloadsAllTheThings",
	"hacktricks": "hacktricks",
	"claude":     "Claude-BugHunter",
	"strix":      "strix-skills",
	"hack":       "hack-skills",
}

var synonymMap = map[string][]string{
	"idor": {"insecure direct object", "bola", "broken object"},
	"bola": {"insecure direct object", "idor", "broken object level"},
	"bpla": {"broken property level authorization", "mass assignment"},
	"sqli": {"sql injection", "sql-injection"},
	"xss":  {"cross-site scripting", "cross site scripting"},
	"csrf": {"cross-site request forgery", "xsrf"},
	"xsrf": {"cross-site request forgery", "csrf"},
	"rce":  {"remote code execution", "command injection"},
	"ssrf": {"server side request forgery", "server-side request forgery"},
	"xxe":  {"xml external entity"},
	"jwt":  {"json web token"},
	"lfi":  {"local file inclusion", "path traversal", "directory traversal"},
	"rfi":  {"remote file inclusion"},
	"cors": {"cross-origin resource sharing"},
	"crlf": {"http response splitting", "carriage return"},
}

func expandKeywords(terms []string) []string {
	seen := make(map[string]struct{}, len(terms)*2)
	var result []string

	for _, term := range terms {
		t := strings.TrimSpace(strings.ToLower(term))
		if len(t) <= 1 {
			continue
		}
		if _, exists := seen[t]; !exists {
			seen[t] = struct{}{}
			result = append(result, t)
		}
		if synonyms, ok := synonymMap[t]; ok {
			for _, syn := range synonyms {
				if _, exists := seen[syn]; !exists {
					seen[syn] = struct{}{}
					result = append(result, syn)
				}
			}
		}
	}
	return result
}

type Snippet struct {
	Heading   string `json:"heading"`
	StartLine int    `json:"start_line"`
	Score     int    `json:"score"`
	Content   string `json:"content"`
	File      string `json:"file"`
	SourceKB  string `json:"source_kb"`
}

type indexedFile struct {
	path      string
	nameLower string
	relLower  string
}

type Searcher struct {
	BaseDir        string
	RootDir        string
	cacheMu        sync.RWMutex
	fileCache      []indexedFile
	cacheFP        DirFingerprint
	loadedFromDisk bool
}

func NewSearcher(baseDir, rootDir string) *Searcher {
	return &Searcher{
		BaseDir: baseDir,
		RootDir: rootDir,
	}
}

// LastLoadFromDiskCache reports whether the most recent cache hydration came from .cybermes/cache/index.json.
func (s *Searcher) LastLoadFromDiskCache() bool {
	s.cacheMu.RLock()
	defer s.cacheMu.RUnlock()
	return s.loadedFromDisk
}

func knowledgeSkipDir(name, _ string) bool {
	return name == ".git" || name == "node_modules" || name == "site" || name == "vendor"
}

func knowledgeMatchFile(name string) bool {
	lower := strings.ToLower(name)
	if !strings.HasSuffix(lower, ".md") && !strings.HasSuffix(lower, ".txt") {
		return false
	}
	return lower != "summary.md" && lower != "_sidebar.md" && lower != "toc.md"
}

func filterFilesByPrefix(files []indexedFile, baseDir, searchPath string) []indexedFile {
	if searchPath == baseDir {
		return files
	}
	var subset []indexedFile
	for _, f := range files {
		if strings.HasPrefix(f.path, searchPath) {
			subset = append(subset, f)
		}
	}
	return subset
}

type candidateFile struct {
	path  string
	score int
}

func (s *Searcher) getFileList(searchPath string) []indexedFile {
	curFP := ComputeDirFingerprint(s.BaseDir, knowledgeSkipDir, knowledgeMatchFile)

	s.cacheMu.RLock()
	if len(s.fileCache) > 0 && s.cacheFP == curFP {
		cached := s.fileCache
		s.cacheMu.RUnlock()
		return filterFilesByPrefix(cached, s.BaseDir, searchPath)
	}
	s.cacheMu.RUnlock()

	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	if len(s.fileCache) > 0 && s.cacheFP == curFP {
		return filterFilesByPrefix(s.fileCache, s.BaseDir, searchPath)
	}

	cleanBase := filepath.Clean(s.BaseDir)
	if persisted := LoadPersistedIndex(s.RootDir); persisted != nil &&
		persisted.KnowledgeDir == cleanBase &&
		persisted.KnowledgeFP == curFP &&
		len(persisted.KnowledgeFiles) > 0 {
		hydrated := make([]indexedFile, 0, len(persisted.KnowledgeFiles))
		for _, rec := range persisted.KnowledgeFiles {
			hydrated = append(hydrated, indexedFile{
				path:      rec.Path,
				nameLower: rec.NameLower,
				relLower:  rec.RelLower,
			})
		}
		s.fileCache = hydrated
		s.cacheFP = curFP
		s.loadedFromDisk = true
		return filterFilesByPrefix(hydrated, s.BaseDir, searchPath)
	}

	var allFiles []indexedFile
	var records []IndexedFileRecord
	_ = filepath.WalkDir(s.BaseDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != cleanBase && knowledgeSkipDir(d.Name(), path) {
				return filepath.SkipDir
			}
			return nil
		}

		if knowledgeMatchFile(d.Name()) {
			name := strings.ToLower(d.Name())
			rel, _ := filepath.Rel(s.BaseDir, path)
			relLower := strings.ToLower(filepath.ToSlash(rel))
			allFiles = append(allFiles, indexedFile{
				path:      path,
				nameLower: name,
				relLower:  relLower,
			})
			records = append(records, IndexedFileRecord{
				Path:      path,
				NameLower: name,
				RelLower:  relLower,
			})
		}
		return nil
	})

	s.fileCache = allFiles
	s.cacheFP = curFP
	s.loadedFromDisk = false

	if len(records) > 0 {
		UpdatePersistedIndex(s.RootDir, func(idx *PersistedIndex) {
			idx.KnowledgeDir = cleanBase
			idx.KnowledgeFP = curFP
			idx.KnowledgeFiles = records
		})
	}

	return filterFilesByPrefix(allFiles, s.BaseDir, searchPath)
}

func (s *Searcher) Search(query string, source string, limit int, maxChars int) ([]Snippet, error) {
	searchPath := s.BaseDir
	if sub, ok := kbMapping[source]; ok {
		targetSub := filepath.Join(s.BaseDir, sub)
		if _, err := os.Stat(targetSub); err == nil {
			searchPath = targetSub
		}
	}

	rawTerms := strings.Fields(strings.ToLower(query))
	keywords := expandKeywords(rawTerms)
	if len(keywords) == 0 {
		return nil, nil
	}

	candidates, err := s.findCandidateFiles(searchPath, keywords)
	if err != nil {
		return nil, err
	}

	var allSnippets []Snippet
	maxCandidates := 25
	if len(candidates) < maxCandidates {
		maxCandidates = len(candidates)
	}

	for i := 0; i < maxCandidates; i++ {
		fileSnippets := s.extractSnippets(candidates[i].path, keywords, maxChars)
		allSnippets = append(allSnippets, fileSnippets...)
	}

	sort.SliceStable(allSnippets, func(i, j int) bool {
		return allSnippets[i].Score > allSnippets[j].Score
	})

	if limit > 0 && len(allSnippets) > limit {
		allSnippets = allSnippets[:limit]
	}

	return allSnippets, nil
}

func (s *Searcher) findCandidateFiles(searchPath string, keywords []string) ([]candidateFile, error) {
	files := s.getFileList(searchPath)
	if len(files) == 0 {
		return nil, nil
	}

	// Fast-path in-memory pre-ranking based on path and file name tokens
	type prioritizedItem struct {
		file      indexedFile
		pathScore int
	}
	var prioritized []prioritizedItem
	var rest []indexedFile

	for _, f := range files {
		pScore := 0
		for _, kw := range keywords {
			if strings.Contains(f.nameLower, kw) {
				pScore += 60
			}
			if strings.Contains(f.relLower, kw) {
				pScore += 25
			}
		}
		if pScore > 0 {
			prioritized = append(prioritized, prioritizedItem{file: f, pathScore: pScore})
		} else {
			rest = append(rest, f)
		}
	}

	sort.SliceStable(prioritized, func(i, j int) bool {
		return prioritized[i].pathScore > prioritized[j].pathScore
	})

	// Select top candidate subset to scan content (max 100 files, not all 2,919)
	var candidatesToCheck []indexedFile
	for _, p := range prioritized {
		candidatesToCheck = append(candidatesToCheck, p.file)
		if len(candidatesToCheck) >= 100 {
			break
		}
	}
	if len(candidatesToCheck) < 25 {
		for _, r := range rest {
			candidatesToCheck = append(candidatesToCheck, r)
			if len(candidatesToCheck) >= 100 {
				break
			}
		}
	}

	jobs := make(chan indexedFile, len(candidatesToCheck))
	for _, f := range candidatesToCheck {
		jobs <- f
	}
	close(jobs)

	numWorkers := 8
	var mu sync.Mutex
	var scored []candidateFile
	var wg sync.WaitGroup

	for i := 0; i < numWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				data, err := os.ReadFile(job.path)
				if err != nil {
					continue
				}
				if bytes.IndexByte(data, 0) != -1 || !utf8.Valid(data) {
					continue
				}
				contentLower := strings.ToLower(string(data))
				totalHits := 0
				uniqueHits := 0
				for _, kw := range keywords {
					count := strings.Count(contentLower, kw)
					if count > 0 {
						totalHits += count
						uniqueHits++
					}
				}
				if totalHits > 0 {
					pathBonus := 0
					for _, kw := range keywords {
						if strings.Contains(job.nameLower, kw) {
							pathBonus += 40
						}
						if strings.Contains(job.relLower, kw) {
							pathBonus += 20
						}
					}
					score := totalHits + (uniqueHits * 15) + pathBonus
					mu.Lock()
					scored = append(scored, candidateFile{path: job.path, score: score})
					mu.Unlock()
				}
			}
		}()
	}

	wg.Wait()

	sort.SliceStable(scored, func(i, j int) bool {
		return scored[i].score > scored[j].score
	})

	return scored, nil
}

type section struct {
	heading   string
	startLine int
	text      string
}

func (s *Searcher) detectKB(filePath string) string {
	rel, err := filepath.Rel(s.BaseDir, filePath)
	if err != nil {
		return "knowledge"
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) > 0 && parts[0] != "." {
		return parts[0]
	}
	return "knowledge"
}

func (s *Searcher) extractSnippets(filePath string, keywords []string, maxChars int) []Snippet {
	data, err := os.ReadFile(filePath)
	if err != nil || bytes.IndexByte(data, 0) != -1 || !utf8.Valid(data) {
		return nil
	}

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	var sections []section
	currHeading := "General"
	var currLines []string
	startLine := 1
	lineNo := 1

	for scanner.Scan() {
		line := scanner.Text()
		if headingRegex.MatchString(line) {
			if len(currLines) > 0 {
				sections = append(sections, section{
					heading:   currHeading,
					startLine: startLine,
					text:      strings.Join(currLines, "\n"),
				})
			}
			currHeading = strings.TrimSpace(line)
			currLines = []string{line}
			startLine = lineNo
		} else {
			currLines = append(currLines, line)
		}
		lineNo++
	}
	if len(currLines) > 0 {
		sections = append(sections, section{
			heading:   currHeading,
			startLine: startLine,
			text:      strings.Join(currLines, "\n"),
		})
	}

	kbSource := s.detectKB(filePath)
	relPath, err := filepath.Rel(s.RootDir, filePath)
	if err != nil {
		relPath = filePath
	}

	fileNameLower := strings.ToLower(filepath.Base(filePath))
	var snippets []Snippet

	for _, sec := range sections {
		lowerText := strings.ToLower(sec.text)
		lowerHeading := strings.ToLower(sec.heading)

		hitCount := 0
		for _, kw := range keywords {
			hitCount += strings.Count(lowerText, kw)
		}
		if hitCount == 0 {
			continue
		}

		score := hitCount * 5
		for _, kw := range keywords {
			if strings.Contains(lowerHeading, kw) {
				score += 40
				break
			}
		}
		if strings.Contains(sec.text, "```") {
			score += 35
		}
		for _, term := range []string{"payload", "bypass", "exploit", "poc", "syntax", "example"} {
			if strings.Contains(lowerText, term) {
				score += 25
				break
			}
		}
		if fileNameLower == "summary.md" || fileNameLower == "_sidebar.md" {
			score -= 60
		}

		trimmedText := sec.text
		if len(sec.text) > maxChars {
			matches := codeBlockRe.FindAllString(sec.text, -1)
			if len(matches) > 0 && len(matches[0]) < maxChars {
				trimmedText = sec.heading + "\n\n" + matches[0] + "\n\n*(Truncated for context efficiency)*"
			} else {
				cutoff := strings.LastIndex(sec.text[:maxChars], "\n")
				if cutoff > maxChars/2 {
					trimmedText = strings.TrimRight(sec.text[:cutoff], " \t\r\n") + "\n\n*(Truncated for context efficiency)*"
				} else {
					trimmedText = strings.TrimRight(sec.text[:maxChars], " \t\r\n") + "...\n\n*(Truncated for context efficiency)*"
				}
			}
		}

		snippets = append(snippets, Snippet{
			Heading:   sec.heading,
			StartLine: sec.startLine,
			Score:     score,
			Content:   trimmedText,
			File:      relPath,
			SourceKB:  kbSource,
		})
	}

	sort.SliceStable(snippets, func(i, j int) bool {
		return snippets[i].Score > snippets[j].Score
	})

	if len(snippets) > 2 {
		snippets = snippets[:2]
	}
	return snippets
}
