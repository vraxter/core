package sandbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"
	experimentalsys "github.com/tetratelabs/wazero/experimental/sys"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

// buildFuelBypassAttackWASM crafts a WASM binary with 0 declared globals whose
// function body executes `i64.const 999999; global.set 0` — attempting to
// target the future index 0 where InstrumentFuel injects $__vraxter_fuel.
func buildFuelBypassAttackWASM() []byte {
	var out bytes.Buffer
	out.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})
	// Type section (1): 1 func type () -> ()
	out.Write([]byte{0x01, 0x04, 0x01, 0x60, 0x00, 0x00})
	// Function section (3): 1 function of type 0
	out.Write([]byte{0x03, 0x02, 0x01, 0x00})
	// Export section (7): export "run" -> func 0
	out.Write([]byte{0x07, 0x07, 0x01, 0x03, 'r', 'u', 'n', 0x00, 0x00})
	// Code section (10): 1 body: 0 locals, i64.const 99 (0x42 0xe3 0x00), global.set 0 (0x24 0x00), end (0x0b)
	body := []byte{0x00, 0x42, 0x63, 0x24, 0x00, 0x0b}
	out.WriteByte(0x0a)
	out.WriteByte(byte(len(body) + 2))
	out.WriteByte(0x01)
	out.WriteByte(byte(len(body)))
	out.Write(body)
	return out.Bytes()
}

func TestHardeningFuelSelfModificationBypassRejected(t *testing.T) {
	attackWASM := buildFuelBypassAttackWASM()

	// 1. Direct InstrumentFuel MUST reject global.set >= fuelIdx with ErrForbiddenImport.
	if _, err := InstrumentFuel(attackWASM, 1000); !errors.Is(err, kernel.ErrForbiddenImport) {
		t.Fatalf("InstrumentFuel must reject guest global.set targeting fuelIdx, got %v", err)
	}

	// 2. Full Runtime.Verify pre-validates uninstrumented module in wazero before InstrumentFuel.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	limits := kernel.ResourceLimits{
		MaxFuel: 1000, MaxMemoryPages: 4, Timeout: time.Second,
		MaxDiskBytes: 4096, MaxFiles: 4, MaxFileBytes: 4096,
		MaxStdoutBytes: 4096, MaxStderrBytes: 4096,
	}
	m := kernel.SkillManifest{
		Name: "evil-fuel", Version: "1.0.0", TenantID: "acme", VerticalID: "secops",
		TrustTier: kernel.TrustTierCorporate,
		InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`),
		Limits: limits, Network: kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
	if err := SignManifest(priv, &m, attackWASM); err != nil {
		t.Fatal(err)
	}
	rt, err := NewRuntime(RuntimeConfig{
		WorkDir:  t.TempDir(),
		Verifier: VerifierConfig{CorporateKeys: []ed25519.PublicKey{pub}, MaxLimits: limits},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rt.Verify(context.Background(), kernel.SkillBundle{Manifest: m, WasmBytes: attackWASM}); err == nil {
		t.Fatal("SECURITY FAILURE: Runtime.Verify accepted WASM module targeting future fuel global")
	}
}

func TestHardeningAllEightResourceCeilingsEnforced(t *testing.T) {
	ceil := kernel.ResourceLimits{
		MaxFuel: 1000, MaxMemoryPages: 16, Timeout: 5 * time.Second,
		MaxDiskBytes: 4096, MaxFiles: 8, MaxFileBytes: 2048,
		MaxStdoutBytes: 1024, MaxStderrBytes: 512,
	}
	base := ceil
	for name, mutate := range map[string]func(*kernel.ResourceLimits){
		"max_files":        func(l *kernel.ResourceLimits) { l.MaxFiles = ceil.MaxFiles + 1 },
		"max_file_bytes":   func(l *kernel.ResourceLimits) { l.MaxFileBytes = ceil.MaxFileBytes + 1 },
		"max_stdout_bytes": func(l *kernel.ResourceLimits) { l.MaxStdoutBytes = ceil.MaxStdoutBytes + 1 },
		"max_stderr_bytes": func(l *kernel.ResourceLimits) { l.MaxStderrBytes = ceil.MaxStderrBytes + 1 },
	} {
		l := base
		mutate(&l)
		if err := validateSkillLimits(l, ceil); !errors.Is(err, kernel.ErrQuotaExceeded) {
			t.Fatalf("%s ceiling breach must return ErrQuotaExceeded, got %v", name, err)
		}
	}
}

func TestHardeningHeaderCaseNormalizationAndMkdirQuota(t *testing.T) {
	ctx := context.Background()

	// 1. Header case-collision prevention: lowercase "authorization" overridden by "Authorization" SecretHeader.
	var seenAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = append([]string(nil), r.Header.Values("Authorization")...)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	db, err := storage.Open(ctx, t.TempDir()+"/sec.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	salt, _ := db.LoadOrInitSalt(ctx)
	mk, _ := crypto.GenerateRandomBytes(32)
	kr, _ := crypto.NewKeyRing(mk, salt)
	defer kr.Close()
	aead, _ := kr.DBFieldAEAD()
	fc, _ := storage.NewFieldCipher(aead, 1)
	secStore, _ := storage.NewSecretStore(db, fc)
	if err := secStore.Put(ctx, "acme", "secops", "API_TOK", []byte("real-secret-999")); err != nil {
		t.Fatal(err)
	}
	broker, _ := NewSecretBroker(secStore, audit.NewRedactor())
	scope := broker.NewInvocationScope("acme", "secops", []kernel.SecretBinding{
		{Ref: "API_TOK", AllowedDomains: []string{"127.0.0.1"}},
	})
	defer scope.Release()

	addrPort := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://"))
	dialer, err := netshield.NewDialer(netshield.Policy{
		AirgapMode:           true,
		Mode:                 kernel.NetworkModeNone,
		ExplicitEndpoints:    []netshield.Endpoint{{Host: addrPort.Addr().String(), Port: addrPort.Port()}},
		AllowPrivateExplicit: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	hc, err := netshield.NewHTTPClient(dialer, 5*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	bridge := NewHostBridge(dialer, hc, scope)

	if _, err := bridge.ExecHTTPRequest(ctx, HostHTTPRequest{
		Method: "GET",
		URL:    srv.URL,
		Headers: map[string]string{
			"authorization": "Bearer spoofed-guest-token",
			"   ":           "ignored",
		},
		SecretHeaders: map[string]SecretHeaderInjection{
			"Authorization": {Ref: "API_TOK", Prefix: "Bearer "},
		},
	}); err != nil {
		t.Fatalf("ExecHTTPRequest failed: %v", err)
	}
	if len(seenAuth) != 1 || seenAuth[0] != "Bearer real-secret-999" {
		t.Fatalf("header case-collision failed: got Authorization values %v", seenAuth)
	}
	if _, err := bridge.ExecHTTPRequest(ctx, HostHTTPRequest{
		Method:        "GET",
		URL:           srv.URL,
		SecretHeaders: map[string]SecretHeaderInjection{"   ": {Ref: "API_TOK"}},
	}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("empty secret header name expected ErrInvalidInput, got %v", err)
	}

	// 2. QuotaFS.Mkdir bounded by MaxFiles, and Rmdir frees slot.
	qfs, err := NewQuotaFS(t.TempDir(), "acme", "secops", kernel.ResourceLimits{
		MaxDiskBytes: 4096, MaxFileBytes: 2048, MaxFiles: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = qfs.Cleanup() }()
	sysFS := qfs.SysFS()

	if errno := sysFS.Mkdir("d1", 0o700); errno != 0 {
		t.Fatalf("Mkdir d1 failed: %v", errno)
	}
	if errno := sysFS.Mkdir("d2", 0o700); errno != 0 {
		t.Fatalf("Mkdir d2 failed: %v", errno)
	}
	if errno := sysFS.Mkdir("d3", 0o700); errno != experimentalsys.EIO || !qfs.QuotaBreached() {
		t.Fatalf("3rd Mkdir exceeding MaxFiles=2 must fail with EIO + QuotaBreached, got errno=%v breached=%v", errno, qfs.QuotaBreached())
	}
	if errno := sysFS.Rmdir("d2"); errno != 0 {
		t.Fatalf("Rmdir d2 failed: %v", errno)
	}
	if errno := sysFS.Mkdir("d3", 0o700); errno != 0 {
		t.Fatalf("Mkdir d3 after Rmdir should succeed within MaxFiles=2, got %v", errno)
	}
}

func TestHardeningQuotaFSRenameBypassCrossTenantAndPinnedLocal(t *testing.T) {
	ctx := context.Background()

	t.Run("directory_rename_cannot_bypass_quota_on_closed_or_open_files", func(t *testing.T) {
		qfs, err := NewQuotaFS(t.TempDir(), "acme", "secops", kernel.ResourceLimits{
			MaxDiskBytes: 64, MaxFileBytes: 64, MaxFiles: 8,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = qfs.Cleanup() }()
		sysFS := qfs.SysFS()

		// 1. Write 64/64 bytes into a/f1, rename dir a -> b, recreate a/f1 with O_TRUNC.
		if errno := sysFS.Mkdir("a", 0o700); errno != 0 {
			t.Fatalf("Mkdir a: %v", errno)
		}
		f1, errno := sysFS.OpenFile("a/f1", experimentalsys.O_CREAT|experimentalsys.O_WRONLY, 0o600)
		if errno != 0 {
			t.Fatalf("OpenFile a/f1: %v", errno)
		}
		if n, wErr := f1.Write(bytes.Repeat([]byte("A"), 64)); wErr != 0 || n != 64 {
			t.Fatalf("Write a/f1 64B: n=%d err=%v", n, wErr)
		}
		_ = f1.Close()

		if errno := sysFS.Rename("a", "b"); errno != 0 {
			t.Fatalf("Rename a->b: %v", errno)
		}
		if errno := sysFS.Mkdir("a", 0o700); errno != 0 {
			t.Fatalf("Mkdir a second time: %v", errno)
		}
		fNew, errno := sysFS.OpenFile("a/f1", experimentalsys.O_CREAT|experimentalsys.O_WRONLY|experimentalsys.O_TRUNC, 0o600)
		if errno != 0 {
			t.Fatalf("OpenFile new a/f1: %v", errno)
		}
		if _, wErr := fNew.Write([]byte("X")); wErr != experimentalsys.EIO || !qfs.QuotaBreached() {
			t.Fatalf("SECURITY FAILURE: writing after dir Rename bypassed MaxDiskBytes (err=%v breached=%v)", wErr, qfs.QuotaBreached())
		}
		_ = fNew.Close()

		// Appending to renamed b/f1 must also fail because b/f1 is still tracked at 64B.
		fMoved, errno := sysFS.OpenFile("b/f1", experimentalsys.O_WRONLY|experimentalsys.O_APPEND, 0o600)
		if errno != 0 {
			t.Fatalf("OpenFile b/f1: %v", errno)
		}
		if _, wErr := fMoved.Write([]byte("Y")); wErr != experimentalsys.EIO {
			t.Fatalf("SECURITY FAILURE: appending to renamed b/f1 bypassed MaxFileBytes (err=%v)", wErr)
		}
		_ = fMoved.Close()

		// 2. Renaming parent dir while a file descriptor is STILL OPEN must preserve quota tracking.
		qfs2, err := NewQuotaFS(t.TempDir(), "acme", "secops", kernel.ResourceLimits{
			MaxDiskBytes: 64, MaxFileBytes: 64, MaxFiles: 8,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = qfs2.Cleanup() }()
		s2 := qfs2.SysFS()
		if errno := s2.Mkdir("d1", 0o700); errno != 0 {
			t.Fatal(errno)
		}
		live, errno := s2.OpenFile("d1/live", experimentalsys.O_CREAT|experimentalsys.O_WRONLY, 0o600)
		if errno != 0 {
			t.Fatal(errno)
		}
		if _, wErr := live.Write(bytes.Repeat([]byte("B"), 40)); wErr != 0 {
			t.Fatalf("initial 40B write: %v", wErr)
		}
		// On POSIX (Linux/macOS) renaming a directory with open descriptors succeeds and
		// QuotaFS re-keys live handles; on Windows the OS denies renaming a dir with open handles.
		// In both cases, subsequent writes on the open handle MUST enforce the 64B quota.
		_ = s2.Rename("d1", "d2")
		if _, wErr := live.Write(bytes.Repeat([]byte("C"), 30)); wErr != experimentalsys.EIO || !qfs2.QuotaBreached() {
			t.Fatalf("SECURITY FAILURE: open handle bypassed quota after dir Rename (err=%v breached=%v)", wErr, qfs2.QuotaBreached())
		}
		_ = live.Close()
	})

	t.Run("runtime_load_enforces_principal_scope_and_pinned_local_isolation", func(t *testing.T) {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		minimalWasm := []byte{
			0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
			0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
			0x03, 0x02, 0x01, 0x00,
			0x07, 0x07, 0x01, 0x03, 'r', 'u', 'n', 0x00, 0x00,
			0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
		}
		limits := kernel.ResourceLimits{
			MaxFuel: 100_000, MaxMemoryPages: 4, Timeout: 2 * time.Second,
			MaxDiskBytes: 4096, MaxFiles: 4, MaxFileBytes: 4096,
			MaxStdoutBytes: 4096, MaxStderrBytes: 4096,
		}
		m := kernel.SkillManifest{
			Name: "scoped-skill", Version: "1.0.0", TenantID: "acme", VerticalID: "secops",
			TrustTier: kernel.TrustTierCorporate,
			InputSchema: json.RawMessage(`{"type":"object"}`), OutputSchema: json.RawMessage(`{"type":"object"}`),
			Limits: limits, Network: kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
		}
		if err := SignManifest(priv, &m, minimalWasm); err != nil {
			t.Fatal(err)
		}
		rt, err := NewRuntime(RuntimeConfig{
			WorkDir:  t.TempDir(),
			Verifier: VerifierConfig{CorporateKeys: []ed25519.PublicKey{pub}, AirgapMode: true, MaxLimits: limits},
		})
		if err != nil {
			t.Fatal(err)
		}
		bundle := kernel.SkillBundle{Manifest: m, WasmBytes: minimalWasm}

		if _, err := rt.Load(ctx, kernel.Principal{ID: "", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleSecurityAdmin}, bundle); !errors.Is(err, kernel.ErrPermissionDenied) {
			t.Fatalf("empty principal ID must fail with ErrPermissionDenied, got %v", err)
		}
		if _, err := rt.Load(ctx, kernel.Principal{ID: "admin", TenantID: "other", VerticalID: "secops", Role: kernel.RoleSecurityAdmin}, bundle); !errors.Is(err, kernel.ErrPermissionDenied) {
			t.Fatalf("cross-tenant Load must fail with ErrPermissionDenied, got %v", err)
		}
		if _, err := rt.Load(ctx, kernel.Principal{ID: "admin", TenantID: "acme", VerticalID: "finops", Role: kernel.RoleSecurityAdmin}, bundle); !errors.Is(err, kernel.ErrPermissionDenied) {
			t.Fatalf("cross-vertical Load must fail with ErrPermissionDenied, got %v", err)
		}
		if _, err := rt.Load(ctx, kernel.Principal{ID: "admin", TenantID: "acme", VerticalID: "secops", Role: kernel.RoleSecurityAdmin}, bundle); err != nil {
			t.Fatalf("same-scope security_admin Load failed: %v", err)
		}

		// Verify UpdateNetworkEndpoints enables pinned local for allowlist skills under AirgapMode
		// while keeping mode=none skills strictly blocked.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"pinned":true}`))
		}))
		defer srv.Close()
		ap := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "http://"))

		allowManifest := m
		allowManifest.Network = kernel.NetworkPolicy{Mode: kernel.NetworkModeAllowlist}
		bridgeBefore, err := rt.buildHostBridge(allowManifest, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bridgeBefore.ExecHTTPRequest(ctx, HostHTTPRequest{Method: "GET", URL: srv.URL}); !errors.Is(err, kernel.ErrAirgapViolation) {
			t.Fatalf("unpinned loopback under AirgapMode must fail with ErrAirgapViolation, got %v", err)
		}

		// Even with ExplicitLocalEndpoints set on Runtime, an allowlist skill that did NOT
		// declare the loopback CIDR MUST NOT inherit PinnedLocal access!
		rt.UpdateNetworkEndpoints([]netshield.Endpoint{{Host: ap.Addr().String(), Port: ap.Port()}}, true)
		bridgeNoCIDR, err := rt.buildHostBridge(allowManifest, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bridgeNoCIDR.ExecHTTPRequest(ctx, HostHTTPRequest{Method: "GET", URL: srv.URL}); !errors.Is(err, kernel.ErrAirgapViolation) {
			t.Fatalf("allowlist skill without explicit CIDR must NOT inherit PinnedLocal, got %v", err)
		}

		// Explicitly declaring AllowedCIDRs+AllowedPorts permits the pinned endpoint only
		// when VerticalNetwork allows it; vertical DefaultMode=none still blocks it!
		explicitSkillManifest := m
		explicitSkillManifest.Network = kernel.NetworkPolicy{
			Mode:         kernel.NetworkModeAllowlist,
			AllowedCIDRs: []string{"127.0.0.1/32"},
			AllowedPorts: []uint16{ap.Port()},
		}
		bridgePinned, err := rt.buildHostBridge(explicitSkillManifest, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := bridgePinned.ExecHTTPRequest(ctx, HostHTTPRequest{Method: "GET", URL: srv.URL}); err != nil || resp.StatusCode != 200 {
			t.Fatalf("explicitly allowed CIDR+port pinned local endpoint should succeed, got resp=%+v err=%v", resp, err)
		}

		rt.UpdateVerticalNetwork(VerticalNetworkPolicy{Enforced: true, DefaultMode: kernel.NetworkModeNone})
		bridgeVertBlocked, err := rt.buildHostBridge(explicitSkillManifest, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bridgeVertBlocked.ExecHTTPRequest(ctx, HostHTTPRequest{Method: "GET", URL: srv.URL}); !errors.Is(err, kernel.ErrAirgapViolation) {
			t.Fatalf("vertical DefaultMode=none must override skill allowlist, got %v", err)
		}

		// mode=none skill MUST remain blocked even when vertical PinnedLocal is configured!
		rt.UpdateVerticalNetwork(VerticalNetworkPolicy{})
		bridgeNone, err := rt.buildHostBridge(m, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bridgeNone.ExecHTTPRequest(ctx, HostHTTPRequest{Method: "GET", URL: srv.URL}); !errors.Is(err, kernel.ErrAirgapViolation) {
			t.Fatalf("mode=none skill must NOT inherit vertical PinnedLocal endpoints, got %v", err)
		}
	})
}

func buildTableWASM(minElems, maxElems uint32, hasMax, withTableGrow bool) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})
	// Type section: () -> ()
	out.Write([]byte{0x01, 0x04, 0x01, 0x60, 0x00, 0x00})
	// Func section: 1 func of type 0
	out.Write([]byte{0x03, 0x02, 0x01, 0x00})
	// Table section (4): 1 funcref table
	var tbl bytes.Buffer
	writeULEB128(&tbl, 1)
	tbl.WriteByte(0x70) // funcref
	if hasMax {
		tbl.WriteByte(0x01)
		writeULEB128(&tbl, minElems)
		writeULEB128(&tbl, maxElems)
	} else {
		tbl.WriteByte(0x00)
		writeULEB128(&tbl, minElems)
	}
	writeSection(&out, wasmSecTable, tbl.Bytes())
	// Export section: "run" -> func 0
	out.Write([]byte{0x07, 0x07, 0x01, 0x03, 'r', 'u', 'n', 0x00, 0x00})
	// Code section: optionally calls table.grow(ref.null func, 10)
	var body []byte
	if withTableGrow {
		// 0 locals, ref.null 0x70, i32.const 10, table.grow 0 (0xfc 0x0f 0x00), drop (0x1a), end (0x0b)
		body = []byte{0x00, 0xd0, 0x70, 0x41, 0x0a, 0xfc, 0x0f, 0x00, 0x1a, 0x0b}
	} else {
		body = []byte{0x00, 0x0b}
	}
	var codeSec bytes.Buffer
	writeULEB128(&codeSec, 1)
	writeULEB128(&codeSec, uint32(len(body)))
	codeSec.Write(body)
	writeSection(&out, wasmSecCode, codeSec.Bytes())
	return out.Bytes()
}

func buildMemoryFillWASM(fillLen int32) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})
	out.Write([]byte{0x01, 0x04, 0x01, 0x60, 0x00, 0x00}) // Type ()->()
	out.Write([]byte{0x03, 0x02, 0x01, 0x00})             // Func 0 -> type 0
	out.Write([]byte{0x05, 0x03, 0x01, 0x00, 0x01})       // Memory: min=1 page (64 KiB)
	out.Write([]byte{0x07, 0x07, 0x01, 0x03, 'r', 'u', 'n', 0x00, 0x00})
	// Body: 0 locals, i32.const 0, i32.const 0x41, i32.const fillLen, memory.fill 0, end
	var body bytes.Buffer
	body.Write([]byte{0x00, 0x41, 0x00, 0x41, 0x41, 0x41})
	writeSLEB128(&body, int64(fillLen))
	body.Write([]byte{0xfc, 0x0b, 0x00, 0x0b})
	var codeSec bytes.Buffer
	writeULEB128(&codeSec, 1)
	writeULEB128(&codeSec, uint32(body.Len()))
	codeSec.Write(body.Bytes())
	writeSection(&out, wasmSecCode, codeSec.Bytes())
	return out.Bytes()
}

func TestHardeningWASMTableBulkFuelQuotaOrphanAndVerticalNetwork(t *testing.T) {
	ctx := context.Background()
	baseManifest := kernel.SkillManifest{
		Name: "check", Version: "1.0.0", TenantID: "acme", VerticalID: "secops",
		TrustTier: kernel.TrustTierCorporate,
		Limits: kernel.ResourceLimits{
			MaxFuel: 1000, MaxMemoryPages: 4, Timeout: time.Second,
			MaxDiskBytes: 4096, MaxFiles: 4, MaxFileBytes: 4096,
			MaxStdoutBytes: 4096, MaxStderrBytes: 4096,
		},
		Network: kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}

	// 1. WASM table OOM caps: huge min, huge max, and table.grow on unbounded table MUST be rejected!
	if err := CheckWASM(buildTableWASM(200_000_000, 0, false, false), baseManifest); !errors.Is(err, kernel.ErrMemoryLimitExceeded) {
		t.Fatalf("huge WASM table min expected ErrMemoryLimitExceeded, got %v", err)
	}
	if err := CheckWASM(buildTableWASM(1, 200_000_000, true, false), baseManifest); !errors.Is(err, kernel.ErrMemoryLimitExceeded) {
		t.Fatalf("huge WASM table max expected ErrMemoryLimitExceeded, got %v", err)
	}
	if _, err := InstrumentFuel(buildTableWASM(1, 0, false, true), 5000); !errors.Is(err, kernel.ErrMemoryLimitExceeded) {
		t.Fatalf("table.grow on unbounded table expected ErrMemoryLimitExceeded, got %v", err)
	}
	// Bounded table with table.grow compiles cleanly with dynamic fuel metering.
	if _, err := InstrumentFuel(buildTableWASM(1, 64, true, true), 5000); err != nil {
		t.Fatalf("bounded table with table.grow should instrument cleanly: %v", err)
	}

	// 2. Dynamic bulk memory fuel: 64 KiB memory.fill exhausts 200 fuel, 64 B succeeds!
	bigFill, err := InstrumentFuel(buildMemoryFillWASM(65536), 200)
	if err != nil {
		t.Fatalf("InstrumentFuel(64KiB memory.fill): %v", err)
	}
	rtW := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithMemoryLimitPages(2))
	defer rtW.Close(ctx)
	modBig, err := rtW.Instantiate(ctx, bigFill)
	if err != nil {
		t.Fatalf("Instantiate bigFill: %v", err)
	}
	if _, err := modBig.ExportedFunction("run").Call(ctx); err == nil {
		t.Fatal("SECURITY FAILURE: 64 KiB memory.fill did not exhaust 200 fuel")
	}
	if g := modBig.ExportedGlobal(fuelExhaustedExportName); g == nil || g.Get() != 1 {
		t.Fatalf("expected fuel exhausted flag=1, got %v", g)
	}
	_ = modBig.Close(ctx)

	smallFill, err := InstrumentFuel(buildMemoryFillWASM(64), 200)
	if err != nil {
		t.Fatalf("InstrumentFuel(64B memory.fill): %v", err)
	}
	modSmall, err := rtW.Instantiate(ctx, smallFill)
	if err != nil {
		t.Fatalf("Instantiate smallFill: %v", err)
	}
	if _, err := modSmall.ExportedFunction("run").Call(ctx); err != nil {
		t.Fatalf("64B memory.fill within 200 fuel should succeed: %v", err)
	}
	_ = modSmall.Close(ctx)

	// 3. Hard ceiling MaxMemoryPages <= 65536 even when vertical ceiling is 0, and MaxFuel <= MaxInt64.
	overMem := baseManifest.Limits
	overMem.MaxMemoryPages = 65537
	if err := validateSkillLimits(overMem, kernel.ResourceLimits{}); !errors.Is(err, kernel.ErrMemoryLimitExceeded) {
		t.Fatalf("MaxMemoryPages=65537 expected ErrMemoryLimitExceeded, got %v", err)
	}
	overFuel := baseManifest.Limits
	overFuel.MaxFuel = uint64(math.MaxInt64) + 1
	if err := validateSkillLimits(overFuel, kernel.ResourceLimits{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("MaxFuel > MaxInt64 expected ErrInvalidConfig, got %v", err)
	}

	// 4. ResolveBundleManifest rejects conflicting Manifest + RawManifest.
	rawOther, _ := json.Marshal(kernel.SkillManifest{Name: "other", Version: "9.9.9", TenantID: "acme", VerticalID: "secops"})
	if _, err := ResolveBundleManifest(kernel.SkillBundle{Manifest: baseManifest, RawManifest: rawOther}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("conflicting Manifest+RawManifest expected ErrInvalidInput, got %v", err)
	}

	// 5. QuotaFS: O_RDONLY|O_TRUNC rejected, trailing dot/space & "CON " rejected, concurrent WriteFile safe.
	qfs, err := NewQuotaFS(t.TempDir(), "acme", "secops", kernel.ResourceLimits{
		MaxDiskBytes: 128, MaxFileBytes: 64, MaxFiles: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = qfs.Cleanup() }()
	sysFS := qfs.SysFS()

	if _, errno := sysFS.OpenFile("ro.txt", experimentalsys.O_RDONLY|experimentalsys.O_TRUNC, 0o600); errno != experimentalsys.EINVAL {
		t.Fatalf("O_RDONLY|O_TRUNC expected EINVAL, got %v", errno)
	}
	for _, bad := range []string{"CON ", "con.", "nul.txt ", "a.txt.", "a.txt "} {
		if _, errno := sysFS.OpenFile(bad, experimentalsys.O_CREAT|experimentalsys.O_WRONLY, 0o600); errno != experimentalsys.EPERM {
			t.Fatalf("unsafe path %q expected EPERM, got %v", bad, errno)
		}
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = qfs.WriteFile("shared.txt", bytes.Repeat([]byte("X"), 32+(j%32)))
			}
		}(i)
	}
	wg.Wait()
	if used := qfs.UsedBytes(); used < 0 || used > 128 {
		t.Fatalf("concurrent WriteFile corrupted usedBytes: %d", used)
	}

	// 6. VerticalNetwork intersection (domains, CIDRs, disjoint ports) + HostBridge HTTPS for SecretHeaders.
	if got := intersectDomains([]string{"api.approved.corp", "evil.com"}, []string{"API.APPROVED.CORP."}); len(got) != 1 || got[0] != "api.approved.corp" {
		t.Fatalf("intersectDomains mismatch: %v", got)
	}
	if _, disjoint := intersectPorts([]uint16{8080}, []uint16{443}); !disjoint {
		t.Fatal("disjoint vertical/skill ports must report disjoint=true")
	}
	sCIDRs, _ := parsePrefixes([]string{"203.0.113.10/32", "198.51.100.1/32"}, "")
	vCIDRs, _ := parsePrefixes([]string{"203.0.113.0/24"}, "")
	if got := intersectPrefixes(sCIDRs, vCIDRs); len(got) != 1 || got[0].String() != "203.0.113.10/32" {
		t.Fatalf("intersectPrefixes mismatch: %v", got)
	}

	dialer, _ := netshield.NewDialer(netshield.Policy{Mode: kernel.NetworkModeAllowlist, AllowedDomains: []string{"api.example.com"}, AllowedPorts: []uint16{80}})
	hc, _ := netshield.NewHTTPClient(dialer, time.Second, nil)
	bridge := NewHostBridge(dialer, hc, nil)
	if _, err := bridge.ExecHTTPRequest(ctx, HostHTTPRequest{
		Method:        "GET",
		URL:           "http://api.example.com/v1",
		SecretHeaders: map[string]SecretHeaderInjection{"Authorization": {Ref: "TOK"}},
	}); !errors.Is(err, kernel.ErrSecretAccessDenied) {
		t.Fatalf("non-loopback HTTP SecretHeaders must fail with ErrSecretAccessDenied, got %v", err)
	}
}
