package sandbox

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/tetratelabs/wazero"

	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/pkg/kernel"
)

const (
	aotManifestFilename  = "aot_manifest.json"
	aotWazeroVersionTag  = "wazero-v1.12.0"
	aotFuelRewriterTag   = "fuel-rewrite-v1"
)

type aotCacheManifest struct {
	EnvFingerprint string            `json:"env_fingerprint"`
	Files          map[string]string `json:"files"`
	HMACSHA256     string            `json:"hmac_sha256"`
}

// AuthenticatedAOTCache wraps a disk-backed wazero.CompilationCache with an
// HMAC-SHA256 integrity manifest bound to (Go version, OS/Arch, wazero version,
// fuel rewriter version, and exact SHA-256 of every cached compiled artifact).
// Any 1-byte tamper, missing file, rogue file, or toolchain change triggers a
// fail-closed wipe of the cache directory and clean recompilation from signed WASM.
type AuthenticatedAOTCache struct {
	mu       sync.Mutex
	dir      string
	macKey   []byte
	cache    wazero.CompilationCache
	tampered bool
}

// OpenAuthenticatedAOTCache opens or initializes an authenticated AOT cache at dir.
// If any cached artifact fails MAC/hash verification, dir is wiped fail-closed.
func OpenAuthenticatedAOTCache(dir string, macKey []byte) (*AuthenticatedAOTCache, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" || len(macKey) < 16 {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "OpenAuthenticatedAOTCache", "cache dir and >=16-byte MAC key are required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	keyCopy := append([]byte(nil), macKey...)
	tampered := false

	existingFiles, err := hashCacheDirFiles(dir)
	if err != nil {
		tampered = true
	} else if len(existingFiles) > 0 {
		if verifyErr := verifyAOTManifest(dir, keyCopy, existingFiles); verifyErr != nil {
			tampered = true
		}
	}
	if tampered {
		if wipeErr := wipeCacheDir(dir); wipeErr != nil {
			return nil, wipeErr
		}
	}

	cc, err := wazero.NewCompilationCacheWithDir(dir)
	if err != nil {
		return nil, err
	}
	return &AuthenticatedAOTCache{
		dir:      dir,
		macKey:   keyCopy,
		cache:    cc,
		tampered: tampered,
	}, nil
}

// Cache returns the underlying wazero.CompilationCache.
func (a *AuthenticatedAOTCache) Cache() wazero.CompilationCache {
	if a == nil {
		return nil
	}
	return a.cache
}

// WasTampered reports whether startup verification detected tampering/mismatch
// and wiped the cache fail-closed.
func (a *AuthenticatedAOTCache) WasTampered() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.tampered
}

// Seal recomputes SHA-256 digests over all compiled cache files and atomically
// writes the HMAC-SHA256-authenticated manifest.
func (a *AuthenticatedAOTCache) Seal() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	files, err := hashCacheDirFiles(a.dir)
	if err != nil {
		return err
	}
	m := aotCacheManifest{
		EnvFingerprint: currentAOTEnvFingerprint(),
		Files:          files,
	}
	m.HMACSHA256 = computeAOTManifestHMAC(a.macKey, m.EnvFingerprint, m.Files)
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmpPath := filepath.Join(a.dir, aotManifestFilename+".tmp")
	finalPath := filepath.Join(a.dir, aotManifestFilename)
	if err := os.WriteFile(tmpPath, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, finalPath)
}

func currentAOTEnvFingerprint() string {
	h := sha256.Sum256([]byte(strings.Join([]string{
		aotWazeroVersionTag,
		aotFuelRewriterTag,
		runtime.Version(),
		runtime.GOOS,
		runtime.GOARCH,
	}, "|")))
	return hex.EncodeToString(h[:])
}

func computeAOTManifestHMAC(macKey []byte, envFP string, files map[string]string) string {
	mac := hmac.New(sha256.New, macKey)
	mac.Write([]byte("vraxter-aot-manifest-v1\n"))
	mac.Write([]byte(envFP))
	mac.Write([]byte("\n"))
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		mac.Write([]byte(k))
		mac.Write([]byte("="))
		mac.Write([]byte(files[k]))
		mac.Write([]byte("\n"))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func hashCacheDirFiles(dir string) (map[string]string, error) {
	files := make(map[string]string)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == aotManifestFilename || rel == aotManifestFilename+".tmp" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		files[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	return files, err
}

func verifyAOTManifest(dir string, macKey []byte, actualFiles map[string]string) error {
	raw, err := os.ReadFile(filepath.Join(dir, aotManifestFilename))
	if err != nil {
		return kernel.WrapError(kernel.ErrAOTCacheTampered, "verifyAOTManifest", "missing aot_manifest.json")
	}
	var m aotCacheManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return kernel.WrapError(kernel.ErrAOTCacheTampered, "verifyAOTManifest", "corrupt aot_manifest.json")
	}
	if m.EnvFingerprint != currentAOTEnvFingerprint() {
		return kernel.WrapError(kernel.ErrAOTCacheTampered, "verifyAOTManifest", "toolchain or environment fingerprint changed")
	}
	expectedMAC := computeAOTManifestHMAC(macKey, m.EnvFingerprint, m.Files)
	if !hmac.Equal([]byte(strings.ToLower(m.HMACSHA256)), []byte(expectedMAC)) {
		return kernel.WrapError(kernel.ErrAOTCacheTampered, "verifyAOTManifest", "manifest HMAC mismatch")
	}
	if len(m.Files) != len(actualFiles) {
		return kernel.WrapError(kernel.ErrAOTCacheTampered, "verifyAOTManifest", "cache file count mismatch")
	}
	for k, h := range actualFiles {
		if m.Files[k] != h {
			return kernel.WrapError(kernel.ErrAOTCacheTampered, "verifyAOTManifest", "cached artifact digest mismatch: "+k)
		}
	}
	return nil
}

func wipeCacheDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// AOTCacheTampered reports whether the authenticated AOT cache detected
// tampering at startup and wiped the directory fail-closed.
func (r *Runtime) AOTCacheTampered() bool {
	if r == nil || r.aotCache == nil {
		return false
	}
	return r.aotCache.WasTampered()
}

// UpdateVerifierConfig atomically updates runtime verifier policy during hot-reload.
func (r *Runtime) UpdateVerifierConfig(cfg VerifierConfig) {
	r.mu.Lock()
	r.cfg.Verifier = cfg
	r.mu.Unlock()
}

// UpdateVerticalNetwork atomically updates the vertical-wide network policy ceiling.
func (r *Runtime) UpdateVerticalNetwork(pol VerticalNetworkPolicy) {
	r.mu.Lock()
	r.cfg.VerticalNetwork = VerticalNetworkPolicy{
		Enforced:       pol.Enforced,
		DefaultMode:    pol.DefaultMode,
		AllowedDomains: append([]string(nil), pol.AllowedDomains...),
		AllowedCIDRs:   append([]string(nil), pol.AllowedCIDRs...),
		AllowedPorts:   append([]uint16(nil), pol.AllowedPorts...),
	}
	r.mu.Unlock()
}

// UpdateNetworkEndpoints atomically updates pinned local endpoints for skill hostcalls.
func (r *Runtime) UpdateNetworkEndpoints(endpoints []netshield.Endpoint, allowPrivate bool) {
	r.mu.Lock()
	r.cfg.ExplicitLocalEndpoints = append([]netshield.Endpoint(nil), endpoints...)
	r.cfg.AllowPrivateExplicit = allowPrivate
	r.mu.Unlock()
}

func (r *Runtime) verifierConfig() VerifierConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg.Verifier
}

func (r *Runtime) networkSnapshot() (bool, VerticalNetworkPolicy, []netshield.Endpoint, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	vp := VerticalNetworkPolicy{
		Enforced:       r.cfg.VerticalNetwork.Enforced,
		DefaultMode:    r.cfg.VerticalNetwork.DefaultMode,
		AllowedDomains: append([]string(nil), r.cfg.VerticalNetwork.AllowedDomains...),
		AllowedCIDRs:   append([]string(nil), r.cfg.VerticalNetwork.AllowedCIDRs...),
		AllowedPorts:   append([]uint16(nil), r.cfg.VerticalNetwork.AllowedPorts...),
	}
	eps := append([]netshield.Endpoint(nil), r.cfg.ExplicitLocalEndpoints...)
	return r.cfg.Verifier.AirgapMode, vp, eps, r.cfg.AllowPrivateExplicit
}
