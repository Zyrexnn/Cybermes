package provenance

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	manifestVersion    = 1
	maxArtifactBytes   = 32 * 1024 * 1024 // 32 MB safety limit
	maxManifestBytes   = 1 * 1024 * 1024  // 1 MB safety limit
	provenanceKeyRel   = ".cybermes/provenance.key"
	provenanceFileExt  = ".provenance.json"
)

var (
	ErrManifestMissing  = errors.New("provenance manifest missing")
	ErrManifestInvalid  = errors.New("provenance manifest invalid")
	ErrArtifactTampered = errors.New("artifact content does not match provenance manifest sha256")
	ErrHMACMismatch     = errors.New("provenance manifest HMAC verification failed")
	ErrUnsafePath       = errors.New("unsafe artifact path")

	keyMu sync.Mutex
)

// Manifest stores server-signed provenance metadata for a captured artifact.
type Manifest struct {
	Version        int    `json:"version"`
	Tool           string `json:"tool"`
	TargetSlug     string `json:"target_slug"`
	TargetURL      string `json:"target_url"`
	ArtifactRel    string `json:"artifact_rel"`
	RequestSHA256  string `json:"request_sha256,omitempty"`
	ResponseSHA256 string `json:"response_sha256,omitempty"`
	ResponseOffset int64  `json:"response_offset,omitempty"`
	ArtifactSHA256 string `json:"artifact_sha256"`
	ElapsedMs      int64  `json:"elapsed_ms,omitempty"`
	CreatedAt      string `json:"created_at"`
	Nonce          string `json:"nonce"`
	KeyID          string `json:"key_id"`
	HMAC           string `json:"hmac"`
}

// HashBytes returns the lowercase hex SHA-256 digest of data.
func HashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ManifestPath returns the workspace-relative sidecar manifest path for an artifact.
func ManifestPath(artifactRel string) string {
	clean := normalizeRelPath(artifactRel)
	if clean == "" {
		return ""
	}
	return clean + provenanceFileExt
}

func normalizeRelPath(rel string) string {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return ""
	}
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) {
		return ""
	}
	cleaned := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rel)))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return ""
	}
	return cleaned
}

func loadOrCreateKey(rootDir string) ([]byte, string, error) {
	keyMu.Lock()
	defer keyMu.Unlock()

	if strings.TrimSpace(rootDir) == "" {
		return nil, "", fmt.Errorf("rootDir is required")
	}
	keyDir := filepath.Join(rootDir, ".cybermes")
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		return nil, "", fmt.Errorf("create provenance key dir: %w", err)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, "", fmt.Errorf("open workspace root: %w", err)
	}
	defer root.Close()

	if f, err := root.Open(provenanceKeyRel); err == nil {
		data, rErr := io.ReadAll(io.LimitReader(f, 1024))
		_ = f.Close()
		if rErr != nil {
			return nil, "", fmt.Errorf("read provenance key: %w", rErr)
		}
		keyBytes, decErr := hex.DecodeString(strings.TrimSpace(string(data)))
		if decErr != nil || len(keyBytes) < 32 {
			return nil, "", fmt.Errorf("invalid provenance key format")
		}
		return keyBytes, computeKeyID(keyBytes), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("open provenance key: %w", err)
	}

	rawKey := make([]byte, 32)
	if _, err := rand.Read(rawKey); err != nil {
		return nil, "", fmt.Errorf("generate provenance key: %w", err)
	}
	encoded := []byte(hex.EncodeToString(rawKey) + "\n")

	f, err := root.OpenFile(provenanceKeyRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			// Lost race with another writer; read the existing key.
			rf, rErr := root.Open(provenanceKeyRel)
			if rErr != nil {
				return nil, "", fmt.Errorf("re-open provenance key: %w", rErr)
			}
			data, rErr := io.ReadAll(io.LimitReader(rf, 1024))
			_ = rf.Close()
			if rErr != nil {
				return nil, "", rErr
			}
			keyBytes, decErr := hex.DecodeString(strings.TrimSpace(string(data)))
			if decErr != nil || len(keyBytes) < 32 {
				return nil, "", fmt.Errorf("invalid provenance key format")
			}
			return keyBytes, computeKeyID(keyBytes), nil
		}
		return nil, "", fmt.Errorf("create provenance key: %w", err)
	}
	_, wErr := f.Write(encoded)
	_ = f.Chmod(0600)
	cErr := f.Close()
	if wErr != nil {
		return nil, "", fmt.Errorf("write provenance key: %w", wErr)
	}
	if cErr != nil {
		return nil, "", fmt.Errorf("close provenance key: %w", cErr)
	}
	return rawKey, computeKeyID(rawKey), nil
}

func loadExistingKey(rootDir string) ([]byte, error) {
	keyMu.Lock()
	defer keyMu.Unlock()

	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("open workspace root: %w", err)
	}
	defer root.Close()

	f, err := root.Open(provenanceKeyRel)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, 1024))
	if err != nil {
		return nil, err
	}
	keyBytes, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(keyBytes) < 32 {
		return nil, fmt.Errorf("invalid provenance key format")
	}
	return keyBytes, nil
}

func computeKeyID(key []byte) string {
	return HashBytes(key)[:16]
}

func canonicalPayload(m Manifest) string {
	parts := []string{
		"v" + strconv.Itoa(m.Version),
		m.Tool,
		m.TargetSlug,
		m.TargetURL,
		m.ArtifactRel,
		m.RequestSHA256,
		m.ResponseSHA256,
		strconv.FormatInt(m.ResponseOffset, 10),
		m.ArtifactSHA256,
		strconv.FormatInt(m.ElapsedMs, 10),
		m.CreatedAt,
		m.Nonce,
		m.KeyID,
	}
	return strings.Join(parts, "\n")
}

func computeHMAC(key []byte, m Manifest) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(canonicalPayload(m)))
	return hex.EncodeToString(mac.Sum(nil))
}

func readRegularUnderRoot(root *os.Root, rel string, limit int64) ([]byte, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrUnsafePath, rel)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("file %q exceeds size limit (%d bytes)", rel, limit)
	}
	return data, nil
}

// WriteManifest hashes the artifact at artifactRel under rootDir, signs the manifest
// with the workspace HMAC key, and writes the sidecar <artifactRel>.provenance.json (0600).
func WriteManifest(rootDir, artifactRel string, m Manifest) error {
	cleanRel := normalizeRelPath(artifactRel)
	if cleanRel == "" {
		return fmt.Errorf("%w: invalid relative path %q", ErrUnsafePath, artifactRel)
	}

	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return fmt.Errorf("open root: %w", err)
	}
	defer root.Close()

	artBytes, err := readRegularUnderRoot(root, cleanRel, maxArtifactBytes)
	if err != nil {
		return fmt.Errorf("read artifact for provenance: %w", err)
	}
	actualSHA := HashBytes(artBytes)
	if m.ArtifactSHA256 != "" && !strings.EqualFold(m.ArtifactSHA256, actualSHA) {
		return fmt.Errorf("%w: provided digest does not match file on disk", ErrArtifactTampered)
	}

	key, keyID, err := loadOrCreateKey(rootDir)
	if err != nil {
		return err
	}

	if m.Nonce == "" {
		nonceBytes := make([]byte, 16)
		if _, err := rand.Read(nonceBytes); err != nil {
			return fmt.Errorf("generate nonce: %w", err)
		}
		m.Nonce = hex.EncodeToString(nonceBytes)
	}
	if m.CreatedAt == "" {
		m.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	m.Version = manifestVersion
	m.ArtifactRel = cleanRel
	m.ArtifactSHA256 = actualSHA
	m.KeyID = keyID
	m.HMAC = computeHMAC(key, m)

	encoded, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal manifest: %w", err)
	}
	encoded = append(encoded, '\n')

	sidecarRel := ManifestPath(cleanRel)
	f, err := root.OpenFile(sidecarRel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("write sidecar manifest: %w", err)
	}
	_, wErr := f.Write(encoded)
	_ = f.Chmod(0600)
	cErr := f.Close()
	if wErr != nil {
		return fmt.Errorf("write sidecar manifest body: %w", wErr)
	}
	if cErr != nil {
		return fmt.Errorf("close sidecar manifest: %w", cErr)
	}
	return nil
}

// VerifyManifest verifies the sidecar manifest HMAC and checks that the artifact file
// bytes match ArtifactSHA256 without symlink escapes.
func VerifyManifest(rootDir, artifactRel string) (*Manifest, error) {
	cleanRel := normalizeRelPath(artifactRel)
	if cleanRel == "" {
		return nil, fmt.Errorf("%w: invalid relative path %q", ErrUnsafePath, artifactRel)
	}

	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("open root: %w", err)
	}
	defer root.Close()

	sidecarRel := ManifestPath(cleanRel)
	rawManifest, err := readRegularUnderRoot(root, sidecarRel, maxManifestBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrManifestMissing, sidecarRel)
		}
		return nil, fmt.Errorf("read manifest: %w", err)
	}

	var m Manifest
	if err := json.Unmarshal(rawManifest, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}
	if m.Version != manifestVersion || m.HMAC == "" || m.ArtifactSHA256 == "" || m.Tool == "" {
		return nil, fmt.Errorf("%w: missing required fields", ErrManifestInvalid)
	}
	if m.ArtifactRel != cleanRel {
		return nil, fmt.Errorf("%w: manifest bound to %q, got %q", ErrHMACMismatch, m.ArtifactRel, cleanRel)
	}

	artBytes, err := readRegularUnderRoot(root, cleanRel, maxArtifactBytes)
	if err != nil {
		return nil, fmt.Errorf("read artifact: %w", err)
	}
	actualSHA := HashBytes(artBytes)
	if !strings.EqualFold(actualSHA, m.ArtifactSHA256) {
		return nil, fmt.Errorf("%w: expected %s, got %s", ErrArtifactTampered, m.ArtifactSHA256, actualSHA)
	}

	key, err := loadExistingKey(rootDir)
	if err != nil {
		return nil, fmt.Errorf("%w: unable to load signing key: %v", ErrHMACMismatch, err)
	}

	expectedMAC := computeHMAC(key, m)
	providedBytes, err1 := hex.DecodeString(m.HMAC)
	expectedBytes, err2 := hex.DecodeString(expectedMAC)
	if err1 != nil || err2 != nil || !hmac.Equal(providedBytes, expectedBytes) {
		return nil, fmt.Errorf("%w: signature mismatch for %s", ErrHMACMismatch, cleanRel)
	}

	return &m, nil
}
