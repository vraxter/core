package sandbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// --- Pure-Go WASM assembly helpers for whitebox tests ---

func wbULEB(v uint32) []byte {
	var b bytes.Buffer
	writeULEB128(&b, v)
	return b.Bytes()
}

func wbSLEB(v int64) []byte {
	var b bytes.Buffer
	writeSLEB128(&b, v)
	return b.Bytes()
}

func wbName(s string) []byte {
	return append(wbULEB(uint32(len(s))), []byte(s)...)
}

func wbSec(id byte, payload []byte) []byte {
	var b bytes.Buffer
	writeSection(&b, id, payload)
	return b.Bytes()
}

func wbModule(sections ...[]byte) []byte {
	var b bytes.Buffer
	b.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})
	for _, s := range sections {
		b.Write(s)
	}
	return b.Bytes()
}

func wbDefaultLimits() kernel.ResourceLimits {
	return kernel.ResourceLimits{
		MaxFuel:        50_000,
		MaxMemoryPages: 4,
		Timeout:        5 * time.Second,
		MaxDiskBytes:   4096,
		MaxFiles:       4,
		MaxFileBytes:   2048,
		MaxStdoutBytes: 8192,
		MaxStderrBytes: 4096,
	}
}

func wbBuildStdoutWASM(output string) []byte {
	typeSec := wbSec(wasmSecType, []byte{
		2,
		0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
		0x60, 0, 0,
	})
	var imp bytes.Buffer
	imp.WriteByte(1)
	imp.Write(wbName(wasiSnapshotPreview1))
	imp.Write(wbName("fd_write"))
	imp.Write([]byte{0x00, 0x00})
	impSec := wbSec(wasmSecImport, imp.Bytes())
	funcSec := wbSec(wasmSecFunction, []byte{1, 1})
	memSec := wbSec(wasmSecMemory, []byte{1, 0x00, 1})

	var exp bytes.Buffer
	exp.WriteByte(2)
	exp.Write(wbName("memory"))
	exp.Write([]byte{0x02, 0x00})
	exp.Write(wbName("_start"))
	exp.Write([]byte{0x00, 0x01})
	expSec := wbSec(wasmSecExport, exp.Bytes())

	var body bytes.Buffer
	body.WriteByte(0x00)
	body.Write([]byte{0x41, 0x00, 0x41})
	body.Write(wbSLEB(64))
	body.Write([]byte{0x36, 0x02, 0x00})
	body.Write([]byte{0x41, 0x04, 0x41})
	body.Write(wbSLEB(int64(len(output))))
	body.Write([]byte{0x36, 0x02, 0x00})
	body.Write([]byte{0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x10, 0x10, 0x00, 0x1a, 0x0b})

	var code bytes.Buffer
	code.WriteByte(1)
	code.Write(wbULEB(uint32(body.Len())))
	code.Write(body.Bytes())
	codeSec := wbSec(wasmSecCode, code.Bytes())

	var data bytes.Buffer
	data.WriteByte(1)
	data.Write([]byte{0x00, 0x41})
	data.Write(wbSLEB(64))
	data.WriteByte(0x0b)
	data.Write(wbULEB(uint32(len(output))))
	data.WriteString(output)
	dataSec := wbSec(wasmSecData, data.Bytes())

	return wbModule(typeSec, impSec, funcSec, memSec, expSec, codeSec, dataSec)
}

func wbBuildProcExitWASM(exitCode int32) []byte {
	// Type 0: (i32) -> (), Type 1: () -> ()
	typeSec := wbSec(wasmSecType, []byte{2, 0x60, 1, 0x7f, 0, 0x60, 0, 0})
	var imp bytes.Buffer
	imp.WriteByte(1)
	imp.Write(wbName(wasiSnapshotPreview1))
	imp.Write(wbName("proc_exit"))
	imp.Write([]byte{0x00, 0x00})
	impSec := wbSec(wasmSecImport, imp.Bytes())
	funcSec := wbSec(wasmSecFunction, []byte{1, 1})
	var exp bytes.Buffer
	exp.WriteByte(1)
	exp.Write(wbName("_start"))
	exp.Write([]byte{0x00, 0x01})
	expSec := wbSec(wasmSecExport, exp.Bytes())

	var body bytes.Buffer
	body.WriteByte(0x00)
	body.WriteByte(0x41)
	body.Write(wbSLEB(int64(exitCode)))
	body.Write([]byte{0x10, 0x00, 0x0b})
	var code bytes.Buffer
	code.WriteByte(1)
	code.Write(wbULEB(uint32(body.Len())))
	code.Write(body.Bytes())
	codeSec := wbSec(wasmSecCode, code.Bytes())
	return wbModule(typeSec, impSec, funcSec, expSec, codeSec)
}

func wbBuildInfiniteLoopWASM() []byte {
	typeSec := wbSec(wasmSecType, []byte{1, 0x60, 0, 0})
	funcSec := wbSec(wasmSecFunction, []byte{1, 0})
	var exp bytes.Buffer
	exp.WriteByte(1)
	exp.Write(wbName("run"))
	exp.Write([]byte{0x00, 0x00})
	expSec := wbSec(wasmSecExport, exp.Bytes())
	body := []byte{0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b}
	var code bytes.Buffer
	code.WriteByte(1)
	code.Write(wbULEB(uint32(len(body))))
	code.Write(body)
	return wbModule(typeSec, funcSec, expSec, wbSec(wasmSecCode, code.Bytes()))
}

func wbMakeManifest(name string, tier kernel.TrustTier, limits kernel.ResourceLimits) kernel.SkillManifest {
	return kernel.SkillManifest{
		Name:         name,
		Version:      "1.0.0",
		Description:  "test skill",
		TenantID:     "acme",
		VerticalID:   "sentinel",
		TrustTier:    tier,
		InputSchema:  json.RawMessage(`{"type":"object","properties":{"msg":{"type":"string"}},"required":["msg"]}`),
		OutputSchema: json.RawMessage(`{"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"]}`),
		Limits:       limits,
		Network:      kernel.NetworkPolicy{Mode: kernel.NetworkModeNone},
	}
}

func wbSignBundle(t *testing.T, priv ed25519.PrivateKey, m kernel.SkillManifest, wasm []byte) kernel.SkillBundle {
	t.Helper()
	if err := SignManifest(priv, &m, wasm); err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	return kernel.SkillBundle{Manifest: m, WasmBytes: wasm}
}

func TestNegativeVerifierAndManifestValidation(t *testing.T) {
	corpPub, corpPriv, _ := ed25519.GenerateKey(rand.Reader)
	ephPub, ephPriv, _ := ed25519.GenerateKey(rand.Reader)
	wasm := wbBuildStdoutWASM(`{"ok":true}`)
	lim := wbDefaultLimits()

	// SignManifest error paths.
	if err := SignManifest(corpPriv, nil, wasm); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("SignManifest nil manifest expected ErrInvalidInput, got %v", err)
	}
	mTmp := wbMakeManifest("s", kernel.TrustTierCorporate, lim)
	if err := SignManifest(corpPriv, &mTmp, nil); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("SignManifest empty wasm expected ErrInvalidInput, got %v", err)
	}
	if err := SignManifest(ed25519.PrivateKey([]byte("short")), &mTmp, wasm); !errors.Is(err, kernel.ErrCryptoFailure) {
		t.Fatalf("SignManifest bad private key expected ErrCryptoFailure, got %v", err)
	}

	cfg := VerifierConfig{
		CorporateKeys:  []ed25519.PublicKey{corpPub},
		EphemeralKeys:  []ed25519.PublicKey{ephPub},
		AllowEphemeral: true,
		AirgapMode:     false,
		MaxLimits:      lim,
	}

	// RawManifest JSON parsing (valid and invalid).
	validBundle := wbSignBundle(t, corpPriv, wbMakeManifest("raw-ok", kernel.TrustTierCorporate, lim), wasm)
	rawM, _ := json.Marshal(validBundle.Manifest)
	if _, err := VerifyBundle(kernel.SkillBundle{RawManifest: rawM, WasmBytes: wasm}, cfg); err != nil {
		t.Fatalf("VerifyBundle via RawManifest failed: %v", err)
	}
	if _, err := VerifyBundle(kernel.SkillBundle{RawManifest: []byte("{bad-json"), WasmBytes: wasm}, cfg); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("VerifyBundle invalid RawManifest expected ErrInvalidInput, got %v", err)
	}

	// Field validation negative matrix.
	fieldCases := []struct {
		name     string
		mutate   func(*kernel.SkillBundle)
		cfgMod   func(*VerifierConfig)
		wantSent error
	}{
		{"empty_wasm", func(b *kernel.SkillBundle) { b.WasmBytes = nil }, nil, kernel.ErrInvalidInput},
		{"empty_name", func(b *kernel.SkillBundle) { b.Manifest.Name = "" }, nil, kernel.ErrInvalidInput},
		{"empty_version", func(b *kernel.SkillBundle) { b.Manifest.Version = "" }, nil, kernel.ErrInvalidInput},
		{"bad_tenant", func(b *kernel.SkillBundle) { b.Manifest.TenantID = "BAD!" }, nil, kernel.ErrInvalidTenant},
		{"bad_vertical", func(b *kernel.SkillBundle) { b.Manifest.VerticalID = "BAD!" }, nil, kernel.ErrInvalidVertical},
		{"invalid_tier", func(b *kernel.SkillBundle) { b.Manifest.TrustTier = "untrusted" }, nil, kernel.ErrSkillSignatureInvalid},
		{"bad_sha_len", func(b *kernel.SkillBundle) { b.Manifest.WasmSHA256 = "abcd" }, nil, kernel.ErrSkillHashMismatch},
		{"empty_sig", func(b *kernel.SkillBundle) { b.Manifest.Signature = "" }, nil, kernel.ErrSkillSignatureInvalid},
		{"bad_hex_sig", func(b *kernel.SkillBundle) { b.Manifest.Signature = "zzzz" }, nil, kernel.ErrSkillSignatureInvalid},
		{"short_hex_sig", func(b *kernel.SkillBundle) { b.Manifest.Signature = hex.EncodeToString([]byte("short")) }, nil, kernel.ErrSkillSignatureInvalid},
		{"bad_input_schema", func(b *kernel.SkillBundle) { b.Manifest.InputSchema = json.RawMessage("{bad") }, nil, kernel.ErrSchemaViolation},
		{"bad_output_schema", func(b *kernel.SkillBundle) { b.Manifest.OutputSchema = nil }, nil, kernel.ErrSchemaViolation},
		{"empty_secret_ref", func(b *kernel.SkillBundle) { b.Manifest.SecretRefs = []kernel.SecretBinding{{Ref: "   "}} }, nil, kernel.ErrInvalidInput},
		{"zero_limit", func(b *kernel.SkillBundle) { b.Manifest.Limits.MaxFuel = 0 }, nil, kernel.ErrInvalidConfig},
		{"max_file_gt_disk", func(b *kernel.SkillBundle) { b.Manifest.Limits.MaxFileBytes = b.Manifest.Limits.MaxDiskBytes + 1 }, nil, kernel.ErrInvalidConfig},
		{"exceed_max_fuel", func(b *kernel.SkillBundle) { b.Manifest.Limits.MaxFuel = lim.MaxFuel + 1 }, nil, kernel.ErrPolicyDenied},
		{"exceed_max_mem", func(b *kernel.SkillBundle) { b.Manifest.Limits.MaxMemoryPages = lim.MaxMemoryPages + 1 }, nil, kernel.ErrMemoryLimitExceeded},
		{"exceed_timeout", func(b *kernel.SkillBundle) { b.Manifest.Limits.Timeout = lim.Timeout + time.Second }, nil, kernel.ErrPolicyDenied},
		{"exceed_disk", func(b *kernel.SkillBundle) { b.Manifest.Limits.MaxDiskBytes = lim.MaxDiskBytes + 1 }, nil, kernel.ErrQuotaExceeded},
		{
			"airgap_rejects_domains",
			func(b *kernel.SkillBundle) {
				b.Manifest.Network = kernel.NetworkPolicy{Mode: kernel.NetworkModeAllowlist, AllowedDomains: []string{"api.example.com"}}
			},
			func(c *VerifierConfig) { c.AirgapMode = true },
			kernel.ErrAirgapViolation,
		},
		{
			"no_corp_keys",
			func(b *kernel.SkillBundle) {},
			func(c *VerifierConfig) { c.CorporateKeys = nil },
			kernel.ErrSkillSignatureInvalid,
		},
	}

	for _, tc := range fieldCases {
		b := wbSignBundle(t, corpPriv, wbMakeManifest("case-"+tc.name, kernel.TrustTierCorporate, lim), wasm)
		tc.mutate(&b)
		c := cfg
		if tc.cfgMod != nil {
			tc.cfgMod(&c)
		}
		if _, err := VerifyBundle(b, c); !errors.Is(err, tc.wantSent) {
			t.Fatalf("VerifyBundle(%s) expected %v, got %v", tc.name, tc.wantSent, err)
		}
	}

	// Ephemeral trust tier: AllowEphemeral=false, empty EphemeralKeys, and valid ephemeral.
	ephBundle := wbSignBundle(t, ephPriv, wbMakeManifest("eph-ok", kernel.TrustTierEphemeral, lim), wasm)
	cfgNoEph := cfg
	cfgNoEph.AllowEphemeral = false
	if _, err := VerifyBundle(ephBundle, cfgNoEph); !errors.Is(err, kernel.ErrSkillSignatureInvalid) {
		t.Fatalf("AllowEphemeral=false expected ErrSkillSignatureInvalid, got %v", err)
	}
	cfgEmptyEph := cfg
	cfgEmptyEph.EphemeralKeys = nil
	if _, err := VerifyBundle(ephBundle, cfgEmptyEph); !errors.Is(err, kernel.ErrSkillSignatureInvalid) {
		t.Fatalf("empty EphemeralKeys expected ErrSkillSignatureInvalid, got %v", err)
	}
	if _, err := VerifyBundle(ephBundle, cfg); err != nil {
		t.Fatalf("valid ephemeral bundle expected success, got %v", err)
	}
	if _, err := selectTrustKeys("bogus", cfg); !errors.Is(err, kernel.ErrSkillSignatureInvalid) {
		t.Fatalf("selectTrustKeys bogus expected ErrSkillSignatureInvalid, got %v", err)
	}
}

func TestNegativeWASMCheckAndImportDescriptorEdges(t *testing.T) {
	m := wbMakeManifest("chk", kernel.TrustTierCorporate, wbDefaultLimits())

	// Malformed headers, unknown section ID, bad section size, truncated section.
	malformed := [][]byte{
		{0x00, 0x61}, // too short
		{0x00, 0x61, 0x73, 0x6d, 0x02, 0x00, 0x00, 0x00},             // bad version
		wbModule([]byte{99, 0x00}),                                   // unsupported section ID 99
		wbModule([]byte{wasmSecType, 0x80, 0x80, 0x80, 0x80, 0x80}),  // ULEB128 overflow
		wbModule([]byte{wasmSecType, 0x10, 0x01, 0x02}),              // truncated section payload
		wbModule(wbSec(wasmSecImport, []byte{})),                     // truncated import count
		wbModule(wbSec(wasmSecImport, []byte{1, 0x05, 'a'})),         // truncated module name
		wbModule(wbSec(wasmSecImport, []byte{1, 1, 'a', 0x05, 'b'})), // truncated field name
		wbModule(wbSec(wasmSecImport, []byte{1, 1, 'a', 1, 'b'})),    // truncated descriptor kind
		wbModule(wbSec(wasmSecImport, []byte{1, 1, 'a', 1, 'b', 0x01})),             // truncated table reftype
		wbModule(wbSec(wasmSecImport, []byte{1, 1, 'a', 1, 'b', 0x03, 0x7f})),       // truncated global mutability
		wbModule(wbSec(wasmSecImport, []byte{1, 1, 'a', 1, 'b', 0x09})),             // unknown import kind
		wbModule(wbSec(wasmSecMemory, []byte{})),                                    // truncated mem count
		wbModule(wbSec(wasmSecMemory, []byte{1})),                                   // truncated limits flags
		wbModule(wbSec(wasmSecMemory, []byte{1, 0x01, 0x01})),                       // truncated limits max
		wbModule(wbSec(wasmSecExport, []byte{})),                                    // truncated export count
		wbModule(wbSec(wasmSecExport, []byte{1, 0x05, 'x'})),                        // truncated export name
		wbModule(wbSec(wasmSecExport, []byte{1, 1, 'x'})),                           // truncated export kind
		wbModule(wbSec(wasmSecExport, []byte{1, 1, 'x', 0x00})),                     // truncated export idx
	}
	for i, bad := range malformed {
		if err := CheckWASM(bad, m); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("malformed case #%d expected ErrInvalidInput, got %v", i, err)
		}
	}

	// skipImportDescriptor across table (0x01), memory (0x02 with max), global (0x03).
	if next, err := skipImportDescriptor([]byte{0x70, 0x01, 0x01, 0x04}, 0, 0x01); err != nil || next != 4 {
		t.Fatalf("skipImportDescriptor table failed: next=%d err=%v", next, err)
	}
	if next, err := skipImportDescriptor([]byte{0x01, 0x01, 0x04}, 0, 0x02); err != nil || next != 3 {
		t.Fatalf("skipImportDescriptor memory failed: next=%d err=%v", next, err)
	}
	if next, err := skipImportDescriptor([]byte{0x7f, 0x01}, 0, 0x03); err != nil || next != 2 {
		t.Fatalf("skipImportDescriptor global failed: next=%d err=%v", next, err)
	}
	if _, _, err := readLimitsMin([]byte{0x00}, 0); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("readLimitsMin truncated min expected ErrInvalidInput, got %v", err)
	}
	if _, err := skipSLEB128([]byte{}, 0, 5); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("skipSLEB128 truncated expected ErrInvalidInput, got %v", err)
	}
	if _, err := skipSLEB128([]byte{0x80, 0x80, 0x80, 0x80, 0x80, 0x80}, 0, 5); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("skipSLEB128 overflow expected ErrInvalidInput, got %v", err)
	}

	// Reserved fuel export name rejected with ErrForbiddenImport.
	for _, reserved := range []string{fuelGlobalExportName, fuelExhaustedExportName} {
		var exp bytes.Buffer
		exp.WriteByte(1)
		exp.Write(wbName(reserved))
		exp.Write([]byte{0x03, 0x00})
		badMod := wbModule(wbSec(wasmSecExport, exp.Bytes()))
		if err := CheckWASM(badMod, m); !errors.Is(err, kernel.ErrForbiddenImport) {
			t.Fatalf("reserved export %q expected ErrForbiddenImport, got %v", reserved, err)
		}
	}

	// Host import policy gating: vraxter_host.http_request / tcp_probe / tls_probe / unknown.
	buildHostImp := func(fn string) []byte {
		var imp bytes.Buffer
		imp.WriteByte(1)
		imp.Write(wbName(vraxterHostModuleName))
		imp.Write(wbName(fn))
		imp.Write([]byte{0x00, 0x00})
		return wbModule(wbSec(wasmSecType, []byte{1, 0x60, 0, 0}), wbSec(wasmSecImport, imp.Bytes()))
	}
	if err := CheckWASM(buildHostImp("http_request"), m); !errors.Is(err, kernel.ErrForbiddenImport) {
		t.Fatalf("http_request under NetworkModeNone expected ErrForbiddenImport, got %v", err)
	}
	if err := CheckWASM(buildHostImp("tcp_probe"), m); !errors.Is(err, kernel.ErrForbiddenImport) {
		t.Fatalf("tcp_probe disabled expected ErrForbiddenImport, got %v", err)
	}
	if err := CheckWASM(buildHostImp("unknown_host_fn"), m); !errors.Is(err, kernel.ErrForbiddenImport) {
		t.Fatalf("unknown vraxter_host func expected ErrForbiddenImport, got %v", err)
	}

	mAllow := m
	mAllow.Network = kernel.NetworkPolicy{Mode: kernel.NetworkModeAllowlist, AllowTCPProbe: true}
	for _, fn := range []string{"http_request", "tcp_probe", "tls_probe"} {
		if err := CheckWASM(buildHostImp(fn), mAllow); err != nil {
			t.Fatalf("allowed host import %s failed: %v", fn, err)
		}
	}
	// AllowedImports explicit allowlist overrides mode=none for http_request.
	mExtra := m
	mExtra.AllowedImports = []string{"vraxter_host.http_request"}
	if err := CheckWASM(buildHostImp("http_request"), mExtra); err != nil {
		t.Fatalf("AllowedImports http_request failed: %v", err)
	}

	// Valid memory with min+max <= MaxMemoryPages passes; min > MaxMemoryPages fails.
	memOK := wbModule(wbSec(wasmSecMemory, []byte{1, 0x01, 2, 4}))
	if err := CheckWASM(memOK, m); err != nil {
		t.Fatalf("valid memory section failed: %v", err)
	}
	memTooBig := wbModule(wbSec(wasmSecMemory, []byte{1, 0x01, 8, 16}))
	if err := CheckWASM(memTooBig, m); !errors.Is(err, kernel.ErrMemoryLimitExceeded) {
		t.Fatalf("oversized memory expected ErrMemoryLimitExceeded, got %v", err)
	}
}

func TestNegativeFuelRewriteAndInstructionScanner(t *testing.T) {
	ctx := context.Background()

	// InstrumentFuel boundary & error checks.
	if _, err := InstrumentFuel(wbBuildInfiniteLoopWASM(), 0); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("maxFuel=0 expected ErrInvalidConfig, got %v", err)
	}
	if _, err := InstrumentFuel(wbBuildInfiniteLoopWASM(), math.MaxInt64+1); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("maxFuel>MaxInt64 expected ErrInvalidConfig, got %v", err)
	}
	if _, err := InstrumentFuel([]byte("not-wasm"), 100); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("malformed wasm expected ErrInvalidInput, got %v", err)
	}

	// 1. Module with ONLY a type section -> exercises post-loop !insertedGlobal and !insertedExport (buildNewExportSection).
	typeOnly := wbModule(wbSec(wasmSecType, []byte{1, 0x60, 0, 0}))
	if _, err := InstrumentFuel(typeOnly, 500); err != nil {
		t.Fatalf("InstrumentFuel type-only module failed: %v", err)
	}

	// 2. Module with imported global + existing global section + NO export section + empty function body + complex control flow (locals, block, loop, if/else, br_if, br_table, call, div_s, memory.size).
	// Also test a real wazero-compilable complex module with existing global, start/table/elem, if/else, br_table, call, loop, numeric ops!
	buildComplexExecutableWASM := func() []byte {
		// Type 0: () -> (), Type 1: (i32) -> (i32)
		typeSec := wbSec(wasmSecType, []byte{
			2,
			0x60, 0, 0,
			0x60, 1, 0x7f, 1, 0x7f,
		})
		// 3 defined functions: func 0 (empty ()->()), func 1 (helper (i32)->(i32)), func 2 (run ()->())
		funcSec := wbSec(wasmSecFunction, []byte{3, 0, 1, 0})
		// Table: 1 funcref (min 1)
		tableSec := wbSec(wasmSecTable, []byte{1, 0x70, 0x00, 1})
		// Memory: 1 page
		memSec := wbSec(wasmSecMemory, []byte{1, 0x00, 1})
		// Existing Global section: 1 mutable i32 global = 0 (exercises appendFuelGlobals & countDefinedGlobals!)
		globalSec := wbSec(wasmSecGlobal, []byte{1, 0x7f, 0x01, 0x41, 0x00, 0x0b})
		// Export "run" -> func 2
		var exp bytes.Buffer
		exp.WriteByte(1)
		exp.Write(wbName("run"))
		exp.Write([]byte{0x00, 0x02})
		expSec := wbSec(wasmSecExport, exp.Bytes())
		// Element section: table 0, offset 0 -> func 0
		elemSec := wbSec(wasmSecElement, []byte{1, 0x00, 0x41, 0x00, 0x0b, 1, 0x00})

		// Body 0: empty function (0 locals, just `end` 0x0b) -> exercises len(insts)==1 && opcode==0x0b!
		body0 := []byte{0x00, 0x0b}

		// Body 1: 1 local (i32); local.get 0; i32.const 2; i32.div_s (heavy numeric cost 4); local.tee 1; i32.const 1; i32.add; return; end
		body1 := []byte{
			0x01, 0x01, 0x7f, // 1 local decl: 1 x i32
			0x20, 0x00, // local.get 0
			0x41, 0x02, // i32.const 2
			0x6d,       // i32.div_s
			0x22, 0x01, // local.tee 1
			0x41, 0x01, // i32.const 1
			0x6a, // i32.add
			0x0f, // return
			0x0b, // end
		}

		// Body 2: exercises block, if/else, br_table, br_if, call, call_indirect, memory.size, global.set, select, nop, drop
		body2 := []byte{
			0x00, // 0 locals
			// call func 0; i32.const 10; call func 1; global.set 0
			0x10, 0x00,
			0x41, 0x0a,
			0x10, 0x01,
			0x24, 0x00,
			// if (global.get 0) { nop } else { nop }
			0x23, 0x00,
			0x04, 0x40,
			0x01,
			0x05,
			0x01,
			0x0b,
			// block { block { i32.const 0; br_table 1 0 1 } }
			0x02, 0x40,
			0x02, 0x40,
			0x41, 0x00,
			0x0e, 0x01, 0x00, 0x01,
			0x0b,
			0x0b,
			// block { i32.const 1; br_if 0 }
			0x02, 0x40,
			0x41, 0x01,
			0x0d, 0x00,
			0x0b,
			// call_indirect type 0 table 0 (idx=0 -> func 0)
			0x41, 0x00,
			0x11, 0x00, 0x00,
			// memory.size 0; i32.const 1; i32.const 1; select; drop
			0x3f, 0x00,
			0x41, 0x01,
			0x41, 0x01,
			0x1b,
			0x1a,
			0x0b,
		}

		var code bytes.Buffer
		code.WriteByte(3)
		for _, b := range [][]byte{body0, body1, body2} {
			code.Write(wbULEB(uint32(len(b))))
			code.Write(b)
		}
		codeSec := wbSec(wasmSecCode, code.Bytes())
		customSec := wbSec(wasmSecCustom, append(wbName("vraxter_meta"), []byte("meta")...))
		// Start section pointing to func 0 (empty ()->()) verifies start-section preservation!
		startSec := wbSec(wasmSecStart, []byte{0x00})
		return wbModule(customSec, typeSec, funcSec, tableSec, memSec, globalSec, expSec, startSec, elemSec, codeSec)
	}

	complexWASM := buildComplexExecutableWASM()
	rewritten, err := InstrumentFuel(complexWASM, 1000)
	if err != nil {
		t.Fatalf("InstrumentFuel complex module failed: %v", err)
	}
	rt := wazero.NewRuntime(ctx)
	defer rt.Close(ctx)
	mod, err := rt.Instantiate(ctx, rewritten)
	if err != nil {
		t.Fatalf("wazero instantiate complex instrumented module failed: %v", err)
	}
	if _, err := mod.ExportedFunction("run").Call(ctx); err != nil {
		t.Fatalf("complex instrumented run() failed: %v", err)
	}
	remFuel := mod.ExportedGlobal(fuelGlobalExportName).Get()
	if remFuel >= 1000 {
		t.Fatalf("expected deterministic fuel consumption (<1000), got remaining=%d", remFuel)
	}

	// Imported global counting & no export section insertion before code section.
	var impGlob bytes.Buffer
	impGlob.WriteByte(1)
	impGlob.Write(wbName("env"))
	impGlob.Write(wbName("g0"))
	impGlob.Write([]byte{0x03, 0x7f, 0x00}) // global i32 const
	noExpWithImpGlob := wbModule(
		wbSec(wasmSecType, []byte{1, 0x60, 0, 0}),
		wbSec(wasmSecImport, impGlob.Bytes()),
		wbSec(wasmSecFunction, []byte{1, 0}),
		wbSec(wasmSecCode, []byte{1, 2, 0x00, 0x0b}),
	)
	if _, err := InstrumentFuel(noExpWithImpGlob, 100); err != nil {
		t.Fatalf("InstrumentFuel imported global + no export sec failed: %v", err)
	}

	// InstrumentFuel internal error paths.
	badRewriteCases := [][]byte{
		wbModule(wbSec(wasmSecImport, []byte{})),                                // bad import count
		wbModule(wbSec(wasmSecImport, []byte{1, 0x09, 'a'})),                    // bad import mod name
		wbModule(wbSec(wasmSecImport, []byte{1, 1, 'a', 0x09, 'b'})),            // bad import field name
		wbModule(wbSec(wasmSecImport, []byte{1, 1, 'a', 1, 'b'})),               // truncated import kind
		wbModule(wbSec(wasmSecImport, []byte{1, 1, 'a', 1, 'b', 0x09})),         // unknown import kind
		wbModule(wbSec(wasmSecGlobal, []byte{})),                                // bad global count
		wbModule(wbSec(wasmSecExport, []byte{})),                                // bad export count
		wbModule(wbSec(wasmSecCode, []byte{})),                                  // bad func count
		wbModule(wbSec(wasmSecCode, []byte{1})),                                 // bad body size
		wbModule(wbSec(wasmSecCode, []byte{1, 0x10, 0x00})),                     // truncated body
		wbModule(wbSec(wasmSecCode, []byte{1, 0x00})),                           // bad local decl count
		wbModule(wbSec(wasmSecCode, []byte{1, 0x01, 0x01})),                     // bad local count
		wbModule(wbSec(wasmSecCode, []byte{1, 0x02, 0x01, 0x01})),               // truncated local valtype
		wbModule(wbSec(wasmSecCode, []byte{1, 0x01, 0x00})),                     // empty function code
		wbModule(wbSec(wasmSecCode, []byte{1, 0x02, 0x00, 0xfe})),               // unsupported opcode
	}
	for i, bad := range badRewriteCases {
		if _, err := InstrumentFuel(bad, 100); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("badRewriteCases[%d] expected ErrInvalidInput, got %v", i, err)
		}
	}
	if _, err := appendFuelGlobals([]byte{}, 100); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("appendFuelGlobals empty expected ErrInvalidInput, got %v", err)
	}
	if _, err := appendFuelExports([]byte{}, 0, 1); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("appendFuelExports empty expected ErrInvalidInput, got %v", err)
	}

	// Exhaustive scanInstruction, numericOpCost, scanPrefixFC, scanPrefixFD, and multi-byte writeULEB128 tests.
	var ulebBuf bytes.Buffer
	writeULEB128(&ulebBuf, 300)
	if ulebBuf.Len() != 2 {
		t.Fatalf("expected 2-byte ULEB128 for 300, got %d", ulebBuf.Len())
	}

	if _, err := scanInstruction([]byte{}, 0); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("scanInstruction empty expected ErrInvalidInput, got %v", err)
	}

	validInsts := []struct {
		name     string
		code     []byte
		wantCost uint64
	}{
		{"unreachable", []byte{0x00}, 1},
		{"select_typed", []byte{0x1c, 0x01, 0x7f}, 1},
		{"memory_grow", []byte{0x40, 0x00}, 15},
		{"i64_const", []byte{0x42, 0x05}, 1},
		{"f32_const", []byte{0x43, 0, 0, 0, 0}, 1},
		{"f64_const", []byte{0x44, 0, 0, 0, 0, 0, 0, 0, 0}, 1},
		{"i32_div_s", []byte{0x6d}, 4},
		{"i32_add", []byte{0x6a}, 1},
		{"ref_null", []byte{0xd0, 0x70}, 1},
		{"ref_is_null", []byte{0xd1}, 1},
		{"ref_func", []byte{0xd2, 0x00}, 1},
		{"fc_trunc_sat", []byte{0xfc, 0x00}, 2},
		{"fc_mem_init", []byte{0xfc, 0x08, 0x00, 0x00}, 10},
		{"fc_data_drop", []byte{0xfc, 0x09, 0x00}, 2},
		{"fc_mem_copy", []byte{0xfc, 0x0a, 0x00, 0x00}, 10},
		{"fc_mem_fill", []byte{0xfc, 0x0b, 0x00}, 10},
		{"fc_table_init", []byte{0xfc, 0x0c, 0x00, 0x00}, 8},
		{"fc_elem_drop", []byte{0xfc, 0x0d, 0x00}, 6},
		{"fc_table_copy", []byte{0xfc, 0x0e, 0x00, 0x00}, 8},
		{"fc_table_grow", []byte{0xfc, 0x0f, 0x00}, 100},
		{"fd_v128_load", []byte{0xfd, 0x00, 0x02, 0x00}, 3},
		{"fd_v128_const", append([]byte{0xfd, 0x0c}, make([]byte, 16)...), 2},
		{"fd_extract_lane", []byte{0xfd, 0x15, 0x00}, 2},
		{"fd_load_lane", []byte{0xfd, 0x54, 0x00, 0x00, 0x00}, 3},
		{"fd_other", []byte{0xfd, 0x64}, 2},
	}
	for _, tc := range validInsts {
		inst, err := scanInstruction(tc.code, 0)
		if err != nil || inst.cost != tc.wantCost || inst.end != len(tc.code) {
			t.Fatalf("scanInstruction(%s) got inst=%+v err=%v", tc.name, inst, err)
		}
	}

	invalidInsts := [][]byte{
		{0x1c, 0x05, 0x7f},             // truncated select t*
		{0x43, 0x01, 0x02},             // truncated f32.const
		{0x44, 0x01, 0x02, 0x03},       // truncated f64.const
		{0xd0},                         // truncated ref.null
		{0xfc},                         // truncated 0xFC sub
		{0xfc, 0x63},                   // unsupported 0xFC sub 99
		{0xfd},                         // truncated 0xFD sub
		{0xfd, 0x0c, 0x01},             // truncated 16-byte SIMD immediate
		{0xfd, 0x15},                   // truncated laneidx
		{0xfd, 0x54, 0x00, 0x00},       // truncated load_lane laneidx
		{0xfe},                         // unsupported opcode
	}
	for i, bad := range invalidInsts {
		if _, err := scanInstruction(bad, 0); !errors.Is(err, kernel.ErrInvalidInput) {
			t.Fatalf("invalidInsts[%d] expected ErrInvalidInput, got %v", i, err)
		}
	}
}

func TestNegativeQuotaFSAndSysFS(t *testing.T) {
	// NewQuotaFS validation failures.
	validLim := kernel.ResourceLimits{MaxDiskBytes: 200, MaxFileBytes: 120, MaxFiles: 2}
	if _, err := NewQuotaFS(t.TempDir(), "BAD!", "sentinel", validLim); !errors.Is(err, kernel.ErrInvalidTenant) {
		t.Fatalf("bad tenant expected ErrInvalidTenant, got %v", err)
	}
	if _, err := NewQuotaFS(t.TempDir(), "acme", "BAD!", validLim); !errors.Is(err, kernel.ErrInvalidVertical) {
		t.Fatalf("bad vertical expected ErrInvalidVertical, got %v", err)
	}
	if _, err := NewQuotaFS("", "acme", "sentinel", validLim); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("empty workDir expected ErrInvalidConfig, got %v", err)
	}
	if _, err := NewQuotaFS(t.TempDir(), "acme", "sentinel", kernel.ResourceLimits{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("zero limits expected ErrInvalidConfig, got %v", err)
	}
	fileAsDir := filepath.Join(t.TempDir(), "file-blocker")
	if err := os.WriteFile(fileAsDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewQuotaFS(fileAsDir, "acme", "sentinel", validLim); !errors.Is(err, kernel.ErrQuotaExceeded) {
		t.Fatalf("workDir as file expected ErrQuotaExceeded, got %v", err)
	}

	var nilQFS *QuotaFS
	if err := nilQFS.Cleanup(); err != nil {
		t.Fatalf("nil QuotaFS Cleanup expected nil, got %v", err)
	}

	qfs, err := NewQuotaFS(t.TempDir(), "acme", "sentinel", validLim)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = qfs.Cleanup() }()

	// WriteFile & ReadFile & MaxDiskBytes across 2 files (110 + 110 > 200).
	if err := qfs.WriteFile("a.txt", bytes.Repeat([]byte("a"), 110)); err != nil {
		t.Fatalf("WriteFile a.txt: %v", err)
	}
	gotA, err := qfs.ReadFile("a.txt")
	if err != nil || len(gotA) != 110 {
		t.Fatalf("ReadFile a.txt mismatch: len=%d err=%v", len(gotA), err)
	}
	if _, err := qfs.ReadFile("../escape.txt"); !errors.Is(err, kernel.ErrPolicyDenied) {
		t.Fatalf("ReadFile traversal expected ErrPolicyDenied, got %v", err)
	}
	if err := qfs.WriteFile("b.txt", bytes.Repeat([]byte("b"), 110)); !errors.Is(err, kernel.ErrQuotaExceeded) {
		t.Fatalf("exceeding MaxDiskBytes across files expected ErrQuotaExceeded, got %v", err)
	}
	// Resolve root "/" and "." cleanly.
	if clean, _, err := qfs.resolveSafePath("/"); err != nil || clean != "." {
		t.Fatalf("resolveSafePath('/') expected '.', got %q err=%v", clean, err)
	}

	// SysFS full method coverage (Mkdir, Stat, Lstat, OpenFile, Write, SetAppend, Pwrite, Truncate, Rename, Unlink, Rmdir, Readlink).
	q2, err := NewQuotaFS(t.TempDir(), "acme", "sentinel", kernel.ResourceLimits{
		MaxDiskBytes: 150, MaxFileBytes: 100, MaxFiles: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q2.Cleanup() }()
	sfs := q2.SysFS()

	// Unsafe paths return EPERM across all SysFS ops.
	if _, errno := sfs.Lstat("../bad"); errno != experimentalsys.EPERM {
		t.Fatalf("Lstat traversal expected EPERM, got %v", errno)
	}
	if _, errno := sfs.Stat("../bad"); errno != experimentalsys.EPERM {
		t.Fatalf("Stat traversal expected EPERM, got %v", errno)
	}
	if errno := sfs.Mkdir("../bad", 0o700); errno != experimentalsys.EPERM {
		t.Fatalf("Mkdir traversal expected EPERM, got %v", errno)
	}
	if errno := sfs.Rmdir("../bad"); errno != experimentalsys.EPERM {
		t.Fatalf("Rmdir traversal expected EPERM, got %v", errno)
	}
	if errno := sfs.Unlink("../bad"); errno != experimentalsys.EPERM {
		t.Fatalf("Unlink traversal expected EPERM, got %v", errno)
	}
	if errno := sfs.Rename("../bad", "ok"); errno != experimentalsys.EPERM {
		t.Fatalf("Rename traversal expected EPERM, got %v", errno)
	}
	if _, errno := sfs.Readlink("any"); errno != experimentalsys.EPERM {
		t.Fatalf("Readlink expected EPERM, got %v", errno)
	}

	// Open "." root dir and create/open/stat/rmdir a subdir.
	rootF, errno := sfs.OpenFile(".", experimentalsys.O_RDONLY, 0)
	if errno != 0 {
		t.Fatalf("OpenFile('.') failed: %v", errno)
	}
	_ = rootF.Close()

	if errno := sfs.Mkdir("sub", 0o700); errno != 0 {
		t.Fatalf("Mkdir sub failed: %v", errno)
	}
	subF, errno := sfs.OpenFile("sub", experimentalsys.O_RDONLY, 0)
	if errno != 0 {
		t.Fatalf("OpenFile('sub') failed: %v", errno)
	}
	_ = subF.Close()
	if _, errno := sfs.Stat("sub"); errno != 0 {
		t.Fatalf("Stat sub failed: %v", errno)
	}
	if _, errno := sfs.Lstat("sub"); errno != 0 {
		t.Fatalf("Lstat sub failed: %v", errno)
	}
	if errno := sfs.Rmdir("sub"); errno != 0 {
		t.Fatalf("Rmdir sub failed: %v", errno)
	}

	// Open nonexistent without O_CREAT -> non-zero errno.
	if _, errno := sfs.OpenFile("missing.txt", experimentalsys.O_RDONLY, 0); errno == 0 {
		t.Fatal("OpenFile missing without O_CREAT expected error")
	}

	// Create f1 via SysFS, exercise Write (non-append), SetAppend, Pwrite, Truncate, and O_TRUNC.
	f1, errno := sfs.OpenFile("f1.txt", experimentalsys.O_CREAT|experimentalsys.O_RDWR, 0o600)
	if errno != 0 {
		t.Fatalf("OpenFile create f1 failed: %v", errno)
	}
	if n, errno := f1.Write([]byte("0123456789")); errno != 0 || n != 10 {
		t.Fatalf("f1 Write failed: n=%d errno=%v", n, errno)
	}
	if q2.UsedBytes() != 10 {
		t.Fatalf("expected UsedBytes=10, got %d", q2.UsedBytes())
	}
	if errno := f1.SetAppend(true); errno != 0 {
		t.Fatalf("SetAppend(true) failed: %v", errno)
	}
	if n, errno := f1.Write([]byte("abcde")); errno != 0 || n != 5 {
		t.Fatalf("f1 append Write failed: n=%d errno=%v", n, errno)
	}
	if q2.UsedBytes() != 15 {
		t.Fatalf("expected UsedBytes=15, got %d", q2.UsedBytes())
	}
	if errno := f1.SetAppend(false); errno != 0 {
		t.Fatalf("SetAppend(false) failed: %v", errno)
	}
	if _, errno := f1.Pwrite([]byte("x"), -1); errno != experimentalsys.EINVAL {
		t.Fatalf("Pwrite negative off expected EINVAL, got %v", errno)
	}
	if _, errno := f1.Pwrite([]byte("x"), 100); errno != experimentalsys.EIO {
		t.Fatalf("Pwrite exceeding MaxFileBytes expected EIO, got %v", errno)
	}
	if n, errno := f1.Pwrite([]byte("12345"), 15); errno != 0 || n != 5 {
		t.Fatalf("Pwrite valid failed: n=%d errno=%v", n, errno)
	}
	if q2.UsedBytes() != 20 {
		t.Fatalf("expected UsedBytes=20 after Pwrite, got %d", q2.UsedBytes())
	}
	if errno := f1.Truncate(-1); errno != experimentalsys.EINVAL {
		t.Fatalf("Truncate(-1) expected EINVAL, got %v", errno)
	}
	if errno := f1.Truncate(101); errno != experimentalsys.EIO {
		t.Fatalf("Truncate > MaxFileBytes expected EIO, got %v", errno)
	}
	_ = f1.Close()

	// Re-open with O_RDWR (non-append) to verify Truncate updates tracked quota accurately on Windows.
	f1r, errno := sfs.OpenFile("f1.txt", experimentalsys.O_RDWR, 0o600)
	if errno != 0 {
		t.Fatalf("OpenFile f1 O_RDWR failed: %v", errno)
	}
	if errno := f1r.Truncate(8); errno != 0 || q2.UsedBytes() != 8 {
		t.Fatalf("Truncate(8) failed: errno=%v used=%d", errno, q2.UsedBytes())
	}
	_ = f1r.Close()

	// O_TRUNC resets tracked size of existing file.
	f1t, errno := sfs.OpenFile("f1.txt", experimentalsys.O_RDWR|experimentalsys.O_TRUNC, 0o600)
	if errno != 0 {
		t.Fatalf("OpenFile O_TRUNC failed: %v", errno)
	}
	if q2.UsedBytes() != 0 {
		t.Fatalf("expected UsedBytes=0 after O_TRUNC, got %d", q2.UsedBytes())
	}
	_, _ = f1t.Write(bytes.Repeat([]byte("a"), 90))
	_ = f1t.Close()

	// Create second file f2 and exceed MaxDiskBytes (90 + 70 > 150) while each <= MaxFileBytes (100).
	f2, errno := sfs.OpenFile("f2.txt", experimentalsys.O_CREAT|experimentalsys.O_RDWR, 0o600)
	if errno != 0 {
		t.Fatalf("OpenFile f2 failed: %v", errno)
	}
	if _, errno := f2.Write(bytes.Repeat([]byte("b"), 70)); errno != experimentalsys.EIO {
		t.Fatalf("f2 Write exceeding MaxDiskBytes expected EIO, got %v", errno)
	}
	_, _ = f2.Write(bytes.Repeat([]byte("b"), 40))
	_ = f2.Close()

	// Third file exceeds MaxFiles=2.
	if _, errno := sfs.OpenFile("f3.txt", experimentalsys.O_CREAT|experimentalsys.O_RDWR, 0o600); errno != experimentalsys.EIO {
		t.Fatalf("OpenFile f3 exceeding MaxFiles expected EIO, got %v", errno)
	}

	// Rename f2 -> f1 (overwriting tracked f1) and Unlink f1.
	if errno := sfs.Rename("f2.txt", "f1.txt"); errno != 0 {
		t.Fatalf("Rename f2 -> f1 failed: %v", errno)
	}
	if q2.UsedBytes() != 40 {
		t.Fatalf("expected UsedBytes=40 after overwriting rename, got %d", q2.UsedBytes())
	}
	if errno := sfs.Unlink("f1.txt"); errno != 0 || q2.UsedBytes() != 0 {
		t.Fatalf("Unlink f1 failed: errno=%v used=%d", errno, q2.UsedBytes())
	}
}

func TestNegativeSchemaAndSecretBroker(t *testing.T) {
	ctx := context.Background()

	// offlineURLLoader direct fail-closed check.
	if _, err := (offlineURLLoader{}).Load("https://example.com/x.json"); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("offlineURLLoader.Load expected ErrAirgapViolation, got %v", err)
	}
	// CompileOfflineDraft07 error paths.
	if _, err := CompileOfflineDraft07(nil); !errors.Is(err, kernel.ErrSchemaViolation) {
		t.Fatalf("empty schema expected ErrSchemaViolation, got %v", err)
	}
	if _, err := CompileOfflineDraft07(json.RawMessage(`{"type": 12345}`)); !errors.Is(err, kernel.ErrSchemaViolation) {
		t.Fatalf("invalid Draft-07 schema expected ErrSchemaViolation, got %v", err)
	}
	if _, err := CompileOfflineDraft07(json.RawMessage(`{"allOf":[{"$ref":"http://evil.local/s.json"}]}`)); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("nested array $ref expected ErrAirgapViolation, got %v", err)
	}
	var nilValidator *SchemaValidator
	if err := nilValidator.Validate([]byte(`{}`)); !errors.Is(err, kernel.ErrSchemaViolation) {
		t.Fatalf("nil SchemaValidator expected ErrSchemaViolation, got %v", err)
	}
	v, err := CompileOfflineDraft07(json.RawMessage(`{"type":"object"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Validate([]byte(`{not-json`)); !errors.Is(err, kernel.ErrSchemaViolation) {
		t.Fatalf("invalid JSON payload expected ErrSchemaViolation, got %v", err)
	}

	// SecretBroker negative & edge cases.
	if _, err := NewSecretBroker(nil, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewSecretBroker(nil, nil) expected ErrInvalidConfig, got %v", err)
	}

	dir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dir, "sb.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	salt, _ := db.LoadOrInitSalt(ctx)
	master, _ := crypto.GenerateRandomBytes(crypto.MasterKeySize)
	kr, _ := crypto.NewKeyRing(master, salt)
	defer kr.Close()
	aead, _ := kr.DBFieldAEAD()
	fc, _ := storage.NewFieldCipher(aead, 1)
	store, _ := storage.NewSecretStore(db, fc)

	const secretVal = "SUPER_SECRET_BROKER_TOKEN_777"
	if err := store.Put(ctx, "acme", "sentinel", "DECLARED_KEY", []byte(secretVal)); err != nil {
		t.Fatal(err)
	}

	// NewSecretBroker with nil redactor constructs default redactor.
	broker, err := NewSecretBroker(store, nil)
	if err != nil {
		t.Fatalf("NewSecretBroker(store, nil) failed: %v", err)
	}

	// Nil InvocationSecrets safe no-ops.
	var nilScope *InvocationSecrets
	if out := nilScope.ScrubBytes([]byte("abc")); string(out) != "abc" {
		t.Fatalf("nil ScrubBytes altered input: %q", out)
	}
	nilScope.Release()

	scope := broker.NewInvocationScope("acme", "sentinel", []kernel.SecretBinding{
		{Ref: "DECLARED_KEY", AllowedDomains: []string{"*.wildcard.com", "api.example.com.", "127.0.0.1"}},
		{Ref: "MISSING_KEY", AllowedDomains: []string{"api.example.com"}},
		{Ref: "NO_DOMAIN_KEY", AllowedDomains: nil},
	})
	defer scope.Release()

	// Undeclared ref -> ErrSecretAccessDenied.
	if _, _, err := scope.ResolveForHTTPHeader(ctx, "UNDECLARED", "api.example.com"); !errors.Is(err, kernel.ErrSecretAccessDenied) {
		t.Fatalf("undeclared ref expected ErrSecretAccessDenied, got %v", err)
	}
	// Empty AllowedDomains or empty targetHost or wildcard match attempt -> ErrSecretAccessDenied.
	if _, _, err := scope.ResolveForHTTPHeader(ctx, "NO_DOMAIN_KEY", "api.example.com"); !errors.Is(err, kernel.ErrSecretAccessDenied) {
		t.Fatalf("empty AllowedDomains expected ErrSecretAccessDenied, got %v", err)
	}
	if _, _, err := scope.ResolveForHTTPHeader(ctx, "DECLARED_KEY", ""); !errors.Is(err, kernel.ErrSecretAccessDenied) {
		t.Fatalf("empty targetHost expected ErrSecretAccessDenied, got %v", err)
	}
	if _, _, err := scope.ResolveForHTTPHeader(ctx, "DECLARED_KEY", "sub.wildcard.com"); !errors.Is(err, kernel.ErrSecretAccessDenied) {
		t.Fatalf("wildcard domain must not match, got %v", err)
	}
	// Missing secret in store -> ErrSecretNotFound.
	if _, _, err := scope.ResolveForHTTPHeader(ctx, "MISSING_KEY", "api.example.com"); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("missing secret in store expected ErrSecretNotFound, got %v", err)
	}

	// Valid domain match (case-insensitive) + IPv4-mapped IPv6 match + output redaction + zeroize.
	val, zeroize, err := scope.ResolveForHTTPHeader(ctx, "DECLARED_KEY", "API.EXAMPLE.COM")
	if err != nil || string(val) != secretVal {
		t.Fatalf("valid domain ResolveForHTTPHeader failed: %q err=%v", val, err)
	}
	scrubbed := scope.ScrubBytes([]byte("leaked=" + secretVal))
	if strings.Contains(string(scrubbed), secretVal) {
		t.Fatalf("ScrubBytes failed to redact secret: %q", scrubbed)
	}
	zeroize()

	valIP, zeroizeIP, err := scope.ResolveForHTTPHeader(ctx, "DECLARED_KEY", "::ffff:127.0.0.1")
	if err != nil || string(valIP) != secretVal {
		t.Fatalf("IPv4-mapped IPv6 ResolveForHTTPHeader failed: err=%v", err)
	}
	zeroizeIP()

	// Cross-tenant scope denied with ErrSecretNotFound.
	otherScope := broker.NewInvocationScope("globex", "sentinel", []kernel.SecretBinding{
		{Ref: "DECLARED_KEY", AllowedDomains: []string{"api.example.com"}},
	})
	defer otherScope.Release()
	if _, _, err := otherScope.ResolveForHTTPHeader(ctx, "DECLARED_KEY", "api.example.com"); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("cross-tenant ResolveForHTTPHeader expected ErrSecretNotFound, got %v", err)
	}
}

func TestNegativeHostcallsAndWASMBridge(t *testing.T) {
	ctx := context.Background()

	// Nil bridge / unavailable client or dialer checks.
	var nilBridge *HostBridge
	if _, err := nilBridge.ExecHTTPRequest(ctx, HostHTTPRequest{Method: "GET", URL: "http://127.0.0.1"}); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("nil bridge ExecHTTPRequest expected ErrNetworkDenied, got %v", err)
	}
	if _, err := nilBridge.ExecTCPProbe(ctx, HostProbeRequest{Host: "127.0.0.1", Port: 80}); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("nil bridge ExecTCPProbe expected ErrNetworkDenied, got %v", err)
	}
	if _, err := nilBridge.ExecTLSProbe(ctx, HostProbeRequest{Host: "127.0.0.1", Port: 443}); !errors.Is(err, kernel.ErrNetworkDenied) {
		t.Fatalf("nil bridge ExecTLSProbe expected ErrNetworkDenied, got %v", err)
	}

	// Start local HTTP server and local TCP/TLS listeners.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Test", "ok")
		_, _ = w.Write([]byte(`{"pong":true}`))
	}))
	defer srv.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("tls"))
	}))
	defer tlsSrv.Close()

	httpHost, httpPortStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	httpPort, _ := strconv.ParseUint(httpPortStr, 10, 16)
	tlsHost, tlsPortStr, _ := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	tlsPort, _ := strconv.ParseUint(tlsPortStr, 10, 16)

	dialer, err := netshield.NewDialer(netshield.Policy{
		AirgapMode:           true,
		AllowPrivateExplicit: true,
		AllowTCPProbe:        true,
		ExplicitEndpoints: []netshield.Endpoint{
			{Host: httpHost, Port: uint16(httpPort)},
			{Host: tlsHost, Port: uint16(tlsPort)},
		},
		RejectRedirects: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	httpClient, err := netshield.NewHTTPClient(dialer, 3*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Bridge without SecretBroker:
	bridge := NewHostBridge(dialer, httpClient, nil)

	// Invalid URL -> ErrInvalidInput.
	if _, err := bridge.ExecHTTPRequest(ctx, HostHTTPRequest{Method: "GET", URL: "/relative-only"}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("invalid URL expected ErrInvalidInput, got %v", err)
	}
	// SecretHeaders without SecretBroker -> ErrSecretAccessDenied.
	if _, err := bridge.ExecHTTPRequest(ctx, HostHTTPRequest{
		Method:        "GET",
		URL:           srv.URL,
		SecretHeaders: map[string]SecretHeaderInjection{"Authorization": {Ref: "K"}},
	}); !errors.Is(err, kernel.ErrSecretAccessDenied) {
		t.Fatalf("SecretHeaders without SecretBroker expected ErrSecretAccessDenied, got %v", err)
	}
	// Normal HTTP request with headers & no SecretBroker succeeds.
	resp, err := bridge.ExecHTTPRequest(ctx, HostHTTPRequest{
		Method:  "GET",
		URL:     srv.URL,
		Headers: map[string]string{"X-Req": "1"},
	})
	if err != nil || resp.StatusCode != 200 || resp.Headers["X-Test"] != "ok" {
		t.Fatalf("ExecHTTPRequest failed: resp=%+v err=%v", resp, err)
	}
	// ExecTCPProbe succeeds on allowed loopback listener.
	tcpRes, err := bridge.ExecTCPProbe(ctx, HostProbeRequest{Host: httpHost, Port: uint16(httpPort), TimeoutMS: 1000})
	if err != nil || !tcpRes.Reachable {
		t.Fatalf("ExecTCPProbe failed: res=%+v err=%v", tcpRes, err)
	}
	// ExecTLSProbe runs against self-signed TLS server (hits handshake error cleanly) & denied port.
	if _, err := bridge.ExecTLSProbe(ctx, HostProbeRequest{Host: tlsHost, Port: uint16(tlsPort), TimeoutMS: 1000}); err == nil {
		t.Fatal("ExecTLSProbe against untrusted self-signed cert expected error")
	}

	// Exercise wasmHTTPRequest, wasmTCPProbe, wasmTLSProbe, readGuestJSON, writeGuestJSON using a real wazero linear memory module!
	memOnlyWASM := wbModule(
		wbSec(wasmSecMemory, []byte{1, 0x00, 1}),
		wbSec(wasmSecExport, append([]byte{1}, append(wbName("memory"), 0x02, 0x00)...)),
	)
	rt := wazero.NewRuntime(ctx)
	defer rt.Close(ctx)
	mod, err := rt.Instantiate(ctx, memOnlyWASM)
	if err != nil {
		t.Fatal(err)
	}

	// readGuestJSON negative paths.
	if _, code := readGuestJSON(nil, 0, 10); code != hostErrInvalidArgs {
		t.Fatalf("readGuestJSON nil mod expected %d, got %d", hostErrInvalidArgs, code)
	}
	if _, code := readGuestJSON(mod, 0, 0); code != hostErrInvalidArgs {
		t.Fatalf("readGuestJSON zero len expected %d, got %d", hostErrInvalidArgs, code)
	}
	if _, code := readGuestJSON(mod, 0, maxHostRequestBytes+1); code != hostErrInvalidArgs {
		t.Fatalf("readGuestJSON oversized expected %d, got %d", hostErrInvalidArgs, code)
	}
	if _, code := readGuestJSON(mod, 65530, 100); code != hostErrMemoryBounds {
		t.Fatalf("readGuestJSON OOB expected %d, got %d", hostErrMemoryBounds, code)
	}

	// writeGuestJSON negative paths.
	if code := writeGuestJSON(mod, 0, 100, make(chan int)); code != hostErrNetworkFailed {
		t.Fatalf("writeGuestJSON unmarshalable expected %d, got %d", hostErrNetworkFailed, code)
	}
	if code := writeGuestJSON(mod, 0, 2, map[string]string{"a": "long"}); code != hostErrBufferTooSmall {
		t.Fatalf("writeGuestJSON tiny cap expected %d, got %d", hostErrBufferTooSmall, code)
	}
	if code := writeGuestJSON(mod, 65530, 100, map[string]string{"a": "123456789"}); code != hostErrMemoryBounds {
		t.Fatalf("writeGuestJSON OOB expected %d, got %d", hostErrMemoryBounds, code)
	}

	writeReq := func(ptr uint32, b []byte) uint32 {
		if !mod.Memory().Write(ptr, b) {
			t.Fatal("memory write failed")
		}
		return uint32(len(b))
	}

	// wasmHTTPRequest: bad read, bad JSON, policy denied, and success.
	if code := bridge.wasmHTTPRequest(ctx, mod, 0, 0, 2048, 2048); code != hostErrInvalidArgs {
		t.Fatalf("wasmHTTPRequest len=0 expected %d, got %d", hostErrInvalidArgs, code)
	}
	badLen := writeReq(0, []byte("{bad"))
	if code := bridge.wasmHTTPRequest(ctx, mod, 0, badLen, 2048, 2048); code != hostErrInvalidArgs {
		t.Fatalf("wasmHTTPRequest bad JSON expected %d, got %d", hostErrInvalidArgs, code)
	}
	deniedReq, _ := json.Marshal(HostHTTPRequest{Method: "GET", URL: "http://10.99.99.99:80/"})
	dLen := writeReq(0, deniedReq)
	if code := bridge.wasmHTTPRequest(ctx, mod, 0, dLen, 2048, 2048); code != hostErrPolicyDenied {
		t.Fatalf("wasmHTTPRequest denied expected %d, got %d", hostErrPolicyDenied, code)
	}
	okReq, _ := json.Marshal(HostHTTPRequest{Method: "GET", URL: srv.URL})
	okLen := writeReq(0, okReq)
	if n := bridge.wasmHTTPRequest(ctx, mod, 0, okLen, 2048, 2048); n <= 0 {
		t.Fatalf("wasmHTTPRequest valid expected >0 bytes, got %d", n)
	}

	// wasmTCPProbe: bad read, bad JSON, failed probe, and success.
	if code := bridge.wasmTCPProbe(ctx, mod, 0, 0, 4096, 1024); code != hostErrInvalidArgs {
		t.Fatalf("wasmTCPProbe len=0 expected %d, got %d", hostErrInvalidArgs, code)
	}
	if code := bridge.wasmTCPProbe(ctx, mod, 0, badLen, 4096, 1024); code != hostErrInvalidArgs {
		t.Fatalf("wasmTCPProbe bad JSON expected %d, got %d", hostErrInvalidArgs, code)
	}
	badProbe, _ := json.Marshal(HostProbeRequest{Host: "10.99.99.99", Port: 9, TimeoutMS: 200})
	bpLen := writeReq(128, badProbe)
	if code := bridge.wasmTCPProbe(ctx, mod, 128, bpLen, 4096, 1024); code != hostErrPolicyDenied {
		t.Fatalf("wasmTCPProbe denied expected %d, got %d", hostErrPolicyDenied, code)
	}
	okProbe, _ := json.Marshal(HostProbeRequest{Host: httpHost, Port: uint16(httpPort), TimeoutMS: 1000})
	opLen := writeReq(256, okProbe)
	if n := bridge.wasmTCPProbe(ctx, mod, 256, opLen, 4096, 1024); n <= 0 {
		t.Fatalf("wasmTCPProbe valid expected >0 bytes, got %d", n)
	}

	// wasmTLSProbe: bad read, bad JSON, failed handshake.
	if code := bridge.wasmTLSProbe(ctx, mod, 0, 0, 4096, 1024); code != hostErrInvalidArgs {
		t.Fatalf("wasmTLSProbe len=0 expected %d, got %d", hostErrInvalidArgs, code)
	}
	if code := bridge.wasmTLSProbe(ctx, mod, 0, badLen, 4096, 1024); code != hostErrInvalidArgs {
		t.Fatalf("wasmTLSProbe bad JSON expected %d, got %d", hostErrInvalidArgs, code)
	}
	tlsProbeReq, _ := json.Marshal(HostProbeRequest{Host: tlsHost, Port: uint16(tlsPort), TimeoutMS: 1000})
	tpLen := writeReq(512, tlsProbeReq)
	nTLS := bridge.wasmTLSProbe(ctx, mod, 512, tpLen, 4096, 1024)
	if nTLS <= 0 {
		t.Fatalf("wasmTLSProbe untrusted cert expected positive diagnostic JSON length, got %d", nTLS)
	}
	tlsJSON, ok := mod.Memory().Read(4096, uint32(nTLS))
	if !ok || !strings.Contains(string(tlsJSON), `"verify_error"`) {
		t.Fatalf("wasmTLSProbe untrusted cert expected verify_error JSON payload, got %q", string(tlsJSON))
	}
	// Non-TLS HTTP server port MUST still fail with hostErrNetworkFailed (-5).
	nonTLSReq, _ := json.Marshal(HostProbeRequest{Host: httpHost, Port: uint16(httpPort), TimeoutMS: 1000})
	ntLen := writeReq(640, nonTLSReq)
	if code := bridge.wasmTLSProbe(ctx, mod, 640, ntLen, 4096, 1024); code != hostErrNetworkFailed {
		t.Fatalf("wasmTLSProbe non-TLS port expected %d, got %d", hostErrNetworkFailed, code)
	}
}

type stubResolver struct{}

func (stubResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

func TestNegativeRuntimeHelpersAndExecutor(t *testing.T) {
	ctx := context.Background()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	lim := wbDefaultLimits()
	admin := kernel.Principal{ID: "adm-1", TenantID: "acme", VerticalID: "sentinel", Role: kernel.RoleSecurityAdmin}

	// NewRuntime & NewExecutor nil/empty config checks.
	if _, err := NewRuntime(RuntimeConfig{}); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewRuntime empty WorkDir expected ErrInvalidConfig, got %v", err)
	}
	if _, err := NewExecutor(nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("NewExecutor(nil) expected ErrInvalidConfig, got %v", err)
	}

	// Set up SecretBroker with shared redactor so Invoke scrubs leaked secrets in stdout.
	dbDir := t.TempDir()
	db, err := storage.Open(ctx, filepath.Join(dbDir, "rt.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	salt, _ := db.LoadOrInitSalt(ctx)
	master, _ := crypto.GenerateRandomBytes(crypto.MasterKeySize)
	kr, _ := crypto.NewKeyRing(master, salt)
	defer kr.Close()
	aead, _ := kr.DBFieldAEAD()
	fc, _ := storage.NewFieldCipher(aead, 1)
	secStore, _ := storage.NewSecretStore(db, fc)
	redactor := audit.NewRedactor()
	const leaked = "LIVE_LEAKED_STDOUT_TOKEN_555"
	redactor.RegisterSecret(leaked)
	broker, err := NewSecretBroker(secStore, redactor)
	if err != nil {
		t.Fatal(err)
	}

	rt, err := NewRuntime(RuntimeConfig{
		WorkDir:         t.TempDir(),
		SecretBroker:    broker,
		NetworkResolver: stubResolver{},
		Verifier: VerifierConfig{
			CorporateKeys: []ed25519.PublicKey{pub},
			AirgapMode:    false,
			MaxLimits: kernel.ResourceLimits{
				MaxFuel:        1 << 40,
				MaxMemoryPages: 8,
				Timeout:        10 * time.Second,
				MaxDiskBytes:   4096,
				MaxFiles:       4,
				MaxFileBytes:   2048,
				MaxStdoutBytes: 8192,
				MaxStderrBytes: 4096,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Inspect/List/Invoke unknown skill.
	if _, err := rt.Inspect(ctx, "acme", "sentinel", "unknown"); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("Inspect unknown expected ErrInvalidInput, got %v", err)
	}
	if _, err := rt.Invoke(ctx, "acme", "sentinel", "unknown", []byte(`{}`)); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("Invoke unknown expected ErrInvalidInput, got %v", err)
	}

	// Load skill with SecretRefs + NetworkPolicy allowlist CIDR, verify Inspect & List isolation.
	mOK := wbMakeManifest("echo-scrub", kernel.TrustTierCorporate, lim)
	mOK.OutputSchema = json.RawMessage(`{"type":"object","properties":{"ok":{"type":"boolean"},"msg":{"type":"string"}},"required":["ok"]}`)
	mOK.SecretRefs = []kernel.SecretBinding{{Ref: "API_KEY", AllowedDomains: []string{"api.example.com"}}}
	mOK.Network = kernel.NetworkPolicy{
		Mode:           kernel.NetworkModeAllowlist,
		AllowedDomains: []string{"api.example.com"},
		AllowedCIDRs:   []string{"93.184.216.0/24"},
		AllowedPorts:   []uint16{443},
	}
	wasmScrub := wbBuildStdoutWASM(`{"ok":true,"msg":"` + leaked + `"}`)
	info, err := rt.Load(ctx, admin, wbSignBundle(t, priv, mOK, wasmScrub))
	if err != nil || len(info.SecretRefs) != 1 || info.SecretRefs[0] != "API_KEY" {
		t.Fatalf("Load echo-scrub failed: info=%+v err=%v", info, err)
	}

	inspected, err := rt.Inspect(ctx, "acme", "sentinel", "echo-scrub")
	if err != nil || inspected.Name != "echo-scrub" || len(inspected.SecretRefs) != 1 {
		t.Fatalf("Inspect failed: %+v err=%v", inspected, err)
	}
	listAcme, err := rt.List(ctx, "acme", "sentinel")
	if err != nil || len(listAcme) != 1 {
		t.Fatalf("List acme expected 1, got %d err=%v", len(listAcme), err)
	}
	listOther, err := rt.List(ctx, "globex", "sentinel")
	if err != nil || len(listOther) != 0 {
		t.Fatalf("List globex expected 0, got %d err=%v", len(listOther), err)
	}

	// Invoke verifies stdout secret scrubbing!
	resScrub, err := rt.Invoke(ctx, "acme", "sentinel", "echo-scrub", []byte(`{"msg":"hi"}`))
	if err != nil || strings.Contains(string(resScrub.Output), leaked) {
		t.Fatalf("expected scrubbed stdout without leaked token, got output=%s err=%v", resScrub.Output, err)
	}

	// Output schema violation fails Invoke with ErrSchemaViolation.
	mBadOut := wbMakeManifest("bad-out", kernel.TrustTierCorporate, lim)
	if _, err := rt.Load(ctx, admin, wbSignBundle(t, priv, mBadOut, wbBuildStdoutWASM(`{"wrong":123}`))); err != nil {
		t.Fatal(err)
	}
	if res, err := rt.Invoke(ctx, "acme", "sentinel", "bad-out", []byte(`{"msg":"hi"}`)); !errors.Is(err, kernel.ErrSchemaViolation) || res.Status != kernel.ActionStatusFailed {
		t.Fatalf("bad output schema expected ErrSchemaViolation & ActionStatusFailed, got res=%+v err=%v", res, err)
	}

	// Stdout cap overflow fails Invoke with ErrQuotaExceeded.
	limSmallOut := lim
	limSmallOut.MaxStdoutBytes = 16
	mBigOut := wbMakeManifest("big-out", kernel.TrustTierCorporate, limSmallOut)
	if _, err := rt.Load(ctx, admin, wbSignBundle(t, priv, mBigOut, wbBuildStdoutWASM(`{"ok":true,"pad":"`+strings.Repeat("x", 64)+`"}`))); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Invoke(ctx, "acme", "sentinel", "big-out", []byte(`{"msg":"hi"}`)); !errors.Is(err, kernel.ErrQuotaExceeded) {
		t.Fatalf("stdout overflow expected ErrQuotaExceeded, got %v", err)
	}

	// Module exporting neither _start nor run fails Invoke with ErrInvalidInput.
	noEntryWASM := wbModule(
		wbSec(wasmSecType, []byte{1, 0x60, 0, 0}),
		wbSec(wasmSecFunction, []byte{1, 0}),
		wbSec(wasmSecExport, append([]byte{1}, append(wbName("other"), 0x00, 0x00)...)),
		wbSec(wasmSecCode, []byte{1, 2, 0x00, 0x0b}),
	)
	if _, err := rt.Load(ctx, admin, wbSignBundle(t, priv, wbMakeManifest("no-entry", kernel.TrustTierCorporate, lim), noEntryWASM)); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Invoke(ctx, "acme", "sentinel", "no-entry", []byte(`{"msg":"hi"}`)); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("missing _start/run expected ErrInvalidInput, got %v", err)
	}

	// WASI proc_exit(0) vs proc_exit(1).
	mExit0 := wbMakeManifest("exit-0", kernel.TrustTierCorporate, lim)
	mExit0.OutputSchema = json.RawMessage(`{"type":"object"}`)
	if _, err := rt.Load(ctx, admin, wbSignBundle(t, priv, mExit0, wbBuildProcExitWASM(0))); err != nil {
		t.Fatal(err)
	}
	// proc_exit(0) exits cleanly without non-zero exit error (fails output schema because stdout is empty).
	if _, err := rt.Invoke(ctx, "acme", "sentinel", "exit-0", []byte(`{"msg":"hi"}`)); !errors.Is(err, kernel.ErrSchemaViolation) {
		t.Fatalf("proc_exit(0) empty stdout expected ErrSchemaViolation, got %v", err)
	}
	if _, err := rt.Load(ctx, admin, wbSignBundle(t, priv, wbMakeManifest("exit-1", kernel.TrustTierCorporate, lim), wbBuildProcExitWASM(1))); err != nil {
		t.Fatal(err)
	}
	if res, err := rt.Invoke(ctx, "acme", "sentinel", "exit-1", []byte(`{"msg":"hi"}`)); err == nil || res.Status != kernel.ActionStatusFailed {
		t.Fatalf("proc_exit(1) expected failure error, got res=%+v err=%v", res, err)
	}

	// Timeout cancellation on infinite loop with huge fuel budget -> ErrExecutionTimeout.
	limTimeout := lim
	limTimeout.MaxFuel = 1 << 40
	limTimeout.Timeout = 40 * time.Millisecond
	if _, err := rt.Load(ctx, admin, wbSignBundle(t, priv, wbMakeManifest("timeout-loop", kernel.TrustTierCorporate, limTimeout), wbBuildInfiniteLoopWASM())); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Invoke(ctx, "acme", "sentinel", "timeout-loop", []byte(`{"msg":"go"}`)); !errors.Is(err, kernel.ErrExecutionTimeout) {
		t.Fatalf("timeout loop expected ErrExecutionTimeout, got %v", err)
	}

	// Invalid CIDR in NetworkPolicy fails buildHostBridge with ErrInvalidConfig.
	mBadCIDR := wbMakeManifest("bad-cidr", kernel.TrustTierCorporate, lim)
	mBadCIDR.Network = kernel.NetworkPolicy{Mode: kernel.NetworkModeAllowlist, AllowedCIDRs: []string{"not-a-cidr"}}
	if _, err := rt.Load(ctx, admin, wbSignBundle(t, priv, mBadCIDR, wbBuildStdoutWASM(`{"ok":true}`))); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Invoke(ctx, "acme", "sentinel", "bad-cidr", []byte(`{"msg":"go"}`)); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("invalid CIDR expected ErrInvalidConfig, got %v", err)
	}
	// Disallowed catch-all /0 CIDR fails netshield.NewDialer inside buildHostBridge.
	mCatchAll := wbMakeManifest("catch-all", kernel.TrustTierCorporate, lim)
	mCatchAll.Network = kernel.NetworkPolicy{Mode: kernel.NetworkModeAllowlist, AllowedCIDRs: []string{"0.0.0.0/0"}}
	if _, err := rt.Load(ctx, admin, wbSignBundle(t, priv, mCatchAll, wbBuildStdoutWASM(`{"ok":true}`))); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Invoke(ctx, "acme", "sentinel", "catch-all", []byte(`{"msg":"go"}`)); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("catch-all /0 CIDR expected ErrInvalidConfig, got %v", err)
	}

	// prepareSkill error paths: external $ref in input/output schema, invalid wazero compilation.
	mExtIn := wbMakeManifest("ext-in", kernel.TrustTierCorporate, lim)
	mExtIn.InputSchema = json.RawMessage(`{"$ref":"https://evil.example/in.json"}`)
	if err := rt.Verify(ctx, wbSignBundle(t, priv, mExtIn, wbBuildStdoutWASM(`{"ok":true}`))); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("external input schema expected ErrAirgapViolation, got %v", err)
	}
	mExtOut := wbMakeManifest("ext-out", kernel.TrustTierCorporate, lim)
	mExtOut.OutputSchema = json.RawMessage(`{"$ref":"https://evil.example/out.json"}`)
	if err := rt.Verify(ctx, wbSignBundle(t, priv, mExtOut, wbBuildStdoutWASM(`{"ok":true}`))); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("external output schema expected ErrAirgapViolation, got %v", err)
	}
	// Function referencing invalid type index 99 passes static check/fuel rewrite, fails wazero.CompileModule.
	invalidCompileWASM := wbModule(
		wbSec(wasmSecType, []byte{1, 0x60, 0, 0}),
		wbSec(wasmSecFunction, []byte{1, 99}),
		wbSec(wasmSecCode, []byte{1, 2, 0x00, 0x0b}),
	)
	if err := rt.Verify(ctx, wbSignBundle(t, priv, wbMakeManifest("bad-compile", kernel.TrustTierCorporate, lim), invalidCompileWASM)); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("wazero compile failure expected ErrInvalidInput, got %v", err)
	}

	// Direct cappedBuffer & classifyWASMError branch tests.
	cb := &cappedBuffer{max: 5}
	_, _ = cb.Write([]byte("abc"))
	_, _ = cb.Write([]byte("defgh")) // partial overflow
	_, _ = cb.Write([]byte("xyz"))   // rem <= 0 overflow
	if !cb.overflowed || string(cb.Bytes()) != "abcde" {
		t.Fatalf("cappedBuffer mismatch: overflow=%v bytes=%q", cb.overflowed, cb.Bytes())
	}

	qBreached, _ := NewQuotaFS(t.TempDir(), "acme", "sentinel", kernel.ResourceLimits{MaxDiskBytes: 10, MaxFileBytes: 10, MaxFiles: 1})
	defer func() { _ = qBreached.Cleanup() }()
	qBreached.markBreached()
	if err := classifyWASMError(ctx, errors.New("boom"), nil, qBreached, 100); !errors.Is(err, kernel.ErrQuotaExceeded) {
		t.Fatalf("classifyWASMError QuotaBreached expected ErrQuotaExceeded, got %v", err)
	}
	dlCtx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	if err := classifyWASMError(dlCtx, errors.New("boom"), nil, nil, 100); !errors.Is(err, kernel.ErrExecutionTimeout) {
		t.Fatalf("classifyWASMError DeadlineExceeded expected ErrExecutionTimeout, got %v", err)
	}
	plainErr := errors.New("generic trap")
	if err := classifyWASMError(ctx, plainErr, nil, nil, 100); !errors.Is(err, plainErr) {
		t.Fatalf("classifyWASMError generic expected passthrough, got %v", err)
	}

	// Executor negative paths & Kind().
	exec, err := NewExecutor(rt)
	if err != nil {
		t.Fatal(err)
	}
	if exec.Kind() != kernel.ActionKindWASMSkill {
		t.Fatalf("Executor.Kind expected %q, got %q", kernel.ActionKindWASMSkill, exec.Kind())
	}
	if _, err := exec.Execute(ctx, kernel.PolicyDecision{Allowed: true, DecisionID: "d1", TenantID: "acme", VerticalID: "sentinel"}, kernel.ActionProposal{}); !errors.Is(err, kernel.ErrInvalidInput) {
		t.Fatalf("invalid proposal expected ErrInvalidInput, got %v", err)
	}
	validProp := kernel.ActionProposal{
		ProposalID: "p-1", TenantID: "acme", VerticalID: "sentinel", EventID: "e-1",
		Origin: kernel.OriginFastPath, ActionKind: kernel.ActionKindWASMSkill, Target: "echo-scrub",
		Parameters: json.RawMessage(`{"msg":"ok"}`),
	}
	// Missing DecisionID -> ErrPolicyDenied.
	if _, err := exec.Execute(ctx, kernel.PolicyDecision{Allowed: true, DecisionID: "", TenantID: "acme", VerticalID: "sentinel"}, validProp); !errors.Is(err, kernel.ErrPolicyDenied) {
		t.Fatalf("empty DecisionID expected ErrPolicyDenied, got %v", err)
	}
	// Scope mismatch -> ErrPolicyDenied.
	if _, err := exec.Execute(ctx, kernel.PolicyDecision{Allowed: true, DecisionID: "d1", TenantID: "globex", VerticalID: "sentinel"}, validProp); !errors.Is(err, kernel.ErrPolicyDenied) {
		t.Fatalf("decision scope mismatch expected ErrPolicyDenied, got %v", err)
	}
}
