package search

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSearcher_PersistentCacheAndMtimeInvalidation(t *testing.T) {
	rootDir := t.TempDir()
	kbDir := filepath.Join(rootDir, "knowledge", "payloads")
	if err := os.MkdirAll(kbDir, 0755); err != nil {
		t.Fatal(err)
	}
	doc1 := filepath.Join(kbDir, "sqli.md")
	if err := os.WriteFile(doc1, []byte("# SQLi\n\nalphauniquevector payload\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// 1. First searcher builds index and persists .cybermes/cache/index.json
	s1 := NewSearcher(filepath.Join(rootDir, "knowledge"), rootDir)
	res1, err := s1.Search("alphauniquevector", "all", 5, 500)
	if err != nil {
		t.Fatalf("s1.Search error: %v", err)
	}
	if len(res1) == 0 {
		t.Fatalf("expected match for alphauniquevector")
	}

	cachePath := CacheFilePath(rootDir)
	if _, err := os.Stat(cachePath); err != nil {
		t.Fatalf("expected cache file %s to be created: %v", cachePath, err)
	}

	// 2. Fresh Searcher (cold start) loads from persistent cache without error
	s2 := NewSearcher(filepath.Join(rootDir, "knowledge"), rootDir)
	res2, err := s2.Search("alphauniquevector", "all", 5, 500)
	if err != nil || len(res2) == 0 {
		t.Fatalf("cold-start cached search failed: err=%v len=%d", err, len(res2))
	}
	if !s2.LastLoadFromDiskCache() {
		t.Errorf("expected cold-start searcher to load index from .cybermes/cache/index.json")
	}

	// 3. Add a new file -> cache MUST auto-invalidate without restart
	doc2 := filepath.Join(kbDir, "ssrf.md")
	if err := os.WriteFile(doc2, []byte("# SSRF\n\nbetauniquevector payload\n"), 0644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(doc2, future, future)

	res3, err := s2.Search("betauniquevector", "all", 5, 500)
	if err != nil {
		t.Fatalf("s2.Search after file add failed: %v", err)
	}
	if len(res3) == 0 {
		t.Fatalf("expected newly added file to invalidate cache and match betauniquevector")
	}

	// 4. Corrupted cache file must gracefully fall back to rebuild without crashing
	if err := os.WriteFile(cachePath, []byte("{corrupted json!!!"), 0644); err != nil {
		t.Fatal(err)
	}
	s3 := NewSearcher(filepath.Join(rootDir, "knowledge"), rootDir)
	res4, err := s3.Search("betauniquevector", "all", 5, 500)
	if err != nil || len(res4) == 0 {
		t.Fatalf("expected graceful rebuild after corrupted cache, err=%v len=%d", err, len(res4))
	}
}

func TestSearcher_CacheRejectsSymlinkEscapeAndDetectsRename(t *testing.T) {
	rootDir := t.TempDir()
	outsideDir := t.TempDir()
	kbDir := filepath.Join(rootDir, "knowledge", "payloads")
	if err := os.MkdirAll(kbDir, 0755); err != nil {
		t.Fatal(err)
	}
	docA := filepath.Join(kbDir, "aaa.md")
	if err := os.WriteFile(docA, []byte("# A\n\nrenametesttoken123\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Create symlink at .cybermes pointing outside rootDir
	symDir := filepath.Join(rootDir, ".cybermes")
	if err := os.Symlink(outsideDir, symDir); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	s := NewSearcher(filepath.Join(rootDir, "knowledge"), rootDir)
	_, err := s.Search("renametesttoken123", "all", 5, 500)
	if err != nil {
		t.Fatalf("search failed: %v", err)
	}
	// Must NOT have written outsideDir/cache/index.json through symlink
	if _, statErr := os.Stat(filepath.Join(outsideDir, "cache", "index.json")); statErr == nil {
		t.Fatalf("SECURITY VIOLATION: cache wrote through symlink outside rootDir!")
	}

	// Remove symlink and verify rename with same size + preserved mtime invalidates cache
	_ = os.Remove(symDir)
	s2 := NewSearcher(filepath.Join(rootDir, "knowledge"), rootDir)
	if res, _ := s2.Search("renametesttoken123", "all", 5, 500); len(res) == 0 {
		t.Fatalf("expected initial match")
	}
	origInfo, _ := os.Stat(docA)
	docB := filepath.Join(kbDir, "bbb.md")
	if err := os.Rename(docA, docB); err != nil {
		t.Fatal(err)
	}
	// Restore exact original mtime on renamed file & parent dir to test EntriesHash detection
	_ = os.Chtimes(docB, origInfo.ModTime(), origInfo.ModTime())
	_ = os.Chtimes(kbDir, origInfo.ModTime(), origInfo.ModTime())

	resRenamed, err := s2.Search("renametesttoken123", "all", 5, 500)
	if err != nil || len(resRenamed) == 0 {
		t.Fatalf("expected cache invalidation on same-size/same-mtime rename to find bbb.md, got len=%d err=%v", len(resRenamed), err)
	}
}
