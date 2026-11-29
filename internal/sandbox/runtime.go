package sandbox

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/experimental/sysfs"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	wzerosys "github.com/tetratelabs/wazero/sys"

	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/pkg/kernel"
)

// VerticalNetworkPolicy defines the vertical-wide egress ceiling intersected
// strictly against every WASM skill manifest's NetworkPolicy.
type VerticalNetworkPolicy struct {
	Enforced       bool
	DefaultMode    kernel.NetworkMode
	AllowedDomains []string
	AllowedCIDRs   []string
	AllowedPorts   []uint16
}

// RuntimeConfig configures the isolated WASM skill runtime.
type RuntimeConfig struct {
	WorkDir                string
	Verifier               VerifierConfig
	VerticalNetwork        VerticalNetworkPolicy
	SecretBroker           *SecretBroker
	NetworkResolver        netshield.Resolver
	ExplicitLocalEndpoints []netshield.Endpoint
	AllowPrivateExplicit   bool
}

type loadedSkill struct {
	manifest         kernel.SkillManifest
	instrumentedWasm []byte
	inputSchema      *SchemaValidator
	outputSchema     *SchemaValidator
	loadedAt         time.Time
}

// Runtime manages verified WASM skills and executes each invocation inside a
// confined wazero instance with deterministic CPU Fuel, memory limits, timeout
// cancellation, QuotaFS, offline JSON Schema Draft-07, and netshield hostcalls.
type Runtime struct {
	cfg          RuntimeConfig
	compileCache wazero.CompilationCache
	mu           sync.RWMutex
	skills       map[string]*loadedSkill
}

// NewRuntime constructs a clean-room WASM sandbox runtime.
func NewRuntime(cfg RuntimeConfig) (*Runtime, error) {
	if strings.TrimSpace(cfg.WorkDir) == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "NewRuntime", "sandbox work_dir is required")
	}
	return &Runtime{
		cfg:          cfg,
		compileCache: wazero.NewCompilationCache(),
		skills:       make(map[string]*loadedSkill),
	}, nil
}

// Verify runs the full fail-closed pre-load pipeline (Ed25519 + SHA-256 +
// static import/memory check + offline JSON Schema Draft-07 + CPU Fuel pass +
// wazero compilation dry-run) without registering the skill.
func (r *Runtime) Verify(ctx context.Context, bundle kernel.SkillBundle) error {
	_, err := r.prepareSkill(ctx, bundle)
	return err
}

// Load verifies and registers a signed WASM skill bundle. Only security_admin
// principals within the exact target (TenantID, VerticalID) scope may load skills.
func (r *Runtime) Load(ctx context.Context, principal kernel.Principal, bundle kernel.SkillBundle) (kernel.SkillInfo, error) {
	principal.Normalize()
	if err := principal.Validate(); err != nil {
		return kernel.SkillInfo{}, err
	}
	if !principal.Role.CanLoadSkills() {
		return kernel.SkillInfo{}, kernel.WrapError(
			kernel.ErrPermissionDenied,
			"sandbox.Runtime.Load",
			"loading skill bundles requires security_admin role",
		)
	}
	prepared, err := r.prepareSkill(ctx, bundle)
	if err != nil {
		return kernel.SkillInfo{}, err
	}
	if principal.TenantID != prepared.manifest.TenantID || principal.VerticalID != prepared.manifest.VerticalID {
		return kernel.SkillInfo{}, kernel.WrapError(
			kernel.ErrPermissionDenied,
			"sandbox.Runtime.Load",
			"cross-tenant or cross-vertical skill bundle load denied",
		)
	}
	key := skillKey(prepared.manifest.TenantID, prepared.manifest.VerticalID, prepared.manifest.Name)
	r.mu.Lock()
	r.skills[key] = prepared
	r.mu.Unlock()
	return toSkillInfo(prepared), nil
}

// Inspect returns read-only metadata for a loaded skill scoped to (tenantID, verticalID, name).
func (r *Runtime) Inspect(_ context.Context, tenantID, verticalID, name string) (kernel.SkillInfo, error) {
	key := skillKey(kernel.NormalizeTenantID(tenantID), strings.TrimSpace(verticalID), strings.TrimSpace(name))
	r.mu.RLock()
	sk, ok := r.skills[key]
	r.mu.RUnlock()
	if !ok {
		return kernel.SkillInfo{}, kernel.WrapError(kernel.ErrInvalidInput, "sandbox.Runtime.Inspect", "skill not found: "+name)
	}
	return toSkillInfo(sk), nil
}

// List returns metadata for all loaded skills belonging to (tenantID, verticalID).
func (r *Runtime) List(_ context.Context, tenantID, verticalID string) ([]kernel.SkillInfo, error) {
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []kernel.SkillInfo
	for _, sk := range r.skills {
		if sk.manifest.TenantID == tenantID && sk.manifest.VerticalID == verticalID {
			out = append(out, toSkillInfo(sk))
		}
	}
	return out, nil
}

// Invoke executes a loaded WASM skill with hard resource, schema, FS, secret,
// and network containment.
func (r *Runtime) Invoke(ctx context.Context, tenantID, verticalID, name string, inputJSON []byte) (kernel.ActionResult, error) {
	start := time.Now()
	tenantID = kernel.NormalizeTenantID(tenantID)
	verticalID = strings.TrimSpace(verticalID)

	r.mu.RLock()
	sk, ok := r.skills[skillKey(tenantID, verticalID, strings.TrimSpace(name))]
	r.mu.RUnlock()
	if !ok {
		return kernel.ActionResult{}, kernel.WrapError(kernel.ErrInvalidInput, "sandbox.Runtime.Invoke", "skill not loaded: "+name)
	}
	if err := sk.inputSchema.Validate(inputJSON); err != nil {
		return kernel.ActionResult{}, err
	}

	qfs, err := NewQuotaFS(r.cfg.WorkDir, tenantID, verticalID, sk.manifest.Limits)
	if err != nil {
		return kernel.ActionResult{}, err
	}
	defer func() { _ = qfs.Cleanup() }()

	var secretScope *InvocationSecrets
	if r.cfg.SecretBroker != nil {
		secretScope = r.cfg.SecretBroker.NewInvocationScope(tenantID, verticalID, sk.manifest.SecretRefs)
		defer secretScope.Release()
	}

	bridge, err := r.buildHostBridge(sk.manifest, secretScope)
	if err != nil {
		return kernel.ActionResult{}, err
	}

	execCtx, cancel := context.WithTimeout(ctx, sk.manifest.Limits.Timeout)
	defer cancel()

	rtCfg := wazero.NewRuntimeConfig().
		WithMemoryLimitPages(sk.manifest.Limits.MaxMemoryPages).
		WithCloseOnContextDone(true).
		WithCompilationCache(r.compileCache)
	rt := wazero.NewRuntimeWithConfig(execCtx, rtCfg)
	defer func() { _ = rt.Close(context.Background()) }()

	if _, err := wasi_snapshot_preview1.Instantiate(execCtx, rt); err != nil {
		return kernel.ActionResult{}, kernel.WrapError(kernel.ErrInvalidConfig, "sandbox.Runtime.Invoke", "instantiate WASI: "+err.Error())
	}
	if err := bridge.InstantiateHostModule(execCtx, rt); err != nil {
		return kernel.ActionResult{}, kernel.WrapError(kernel.ErrInvalidConfig, "sandbox.Runtime.Invoke", "instantiate host module: "+err.Error())
	}

	stdoutBuf := &cappedBuffer{max: sk.manifest.Limits.MaxStdoutBytes}
	stderrBuf := &cappedBuffer{max: sk.manifest.Limits.MaxStderrBytes}

	fsCfg := wazero.NewFSConfig().(sysfs.FSConfig).WithSysFSMount(qfs.SysFS(), "/")
	modCfg := wazero.NewModuleConfig().
		WithName(sk.manifest.Name).
		WithStartFunctions(). // Instantiate without running _start so globals remain inspectable after traps.
		WithFSConfig(fsCfg).
		WithStdin(bytes.NewReader(inputJSON)).
		WithStdout(stdoutBuf).
		WithStderr(stderrBuf)

	compiled, err := rt.CompileModule(execCtx, sk.instrumentedWasm)
	if err != nil {
		return kernel.ActionResult{}, classifyWASMError(execCtx, err, nil, qfs, sk.manifest.Limits.MaxFuel)
	}
	mod, err := rt.InstantiateModule(execCtx, compiled, modCfg)
	if err != nil {
		return kernel.ActionResult{}, classifyWASMError(execCtx, err, nil, qfs, sk.manifest.Limits.MaxFuel)
	}

	entryFn := mod.ExportedFunction("_start")
	if entryFn == nil {
		entryFn = mod.ExportedFunction("run")
	}
	if entryFn == nil {
		return kernel.ActionResult{}, kernel.WrapError(kernel.ErrInvalidInput, "sandbox.Runtime.Invoke", "WASM module exports neither _start nor run")
	}

	_, runErr := entryFn.Call(execCtx)
	usage := collectUsage(mod, qfs, sk.manifest.Limits.MaxFuel, time.Since(start))

	if runErr != nil {
		var exitErr *wzerosys.ExitError
		if !(errors.As(runErr, &exitErr) && exitErr.ExitCode() == 0) {
			return kernel.ActionResult{Status: kernel.ActionStatusFailed, Usage: usage, CompletedAt: time.Now().UTC()},
				classifyWASMError(execCtx, runErr, mod, qfs, sk.manifest.Limits.MaxFuel)
		}
	}
	if qfs.QuotaBreached() {
		return kernel.ActionResult{Status: kernel.ActionStatusFailed, Usage: usage, CompletedAt: time.Now().UTC()},
			kernel.WrapError(kernel.ErrQuotaExceeded, "sandbox.Runtime.Invoke", "QuotaFS quota exceeded during execution")
	}
	if stdoutBuf.overflowed {
		return kernel.ActionResult{Status: kernel.ActionStatusFailed, Usage: usage, CompletedAt: time.Now().UTC()},
			kernel.WrapError(kernel.ErrQuotaExceeded, "sandbox.Runtime.Invoke", "stdout exceeded max_stdout_bytes")
	}

	rawOut := bytes.TrimSpace(stdoutBuf.Bytes())
	if secretScope != nil {
		rawOut = secretScope.ScrubBytes(rawOut)
	}
	if err := sk.outputSchema.Validate(rawOut); err != nil {
		return kernel.ActionResult{Status: kernel.ActionStatusFailed, Usage: usage, CompletedAt: time.Now().UTC()}, err
	}

	return kernel.ActionResult{
		Status:      kernel.ActionStatusSucceeded,
		Output:      rawOut,
		Usage:       usage,
		CompletedAt: time.Now().UTC(),
	}, nil
}

// UpdateVerifierConfig atomically updates runtime verifier policy (e.g.
// AirgapMode, trusted corporate keys, and vertical resource ceilings) during
// authorized hot-reload without restarting the kernel.
func (r *Runtime) UpdateVerifierConfig(cfg VerifierConfig) {
	r.mu.Lock()
	r.cfg.Verifier = cfg
	r.mu.Unlock()
}

// UpdateVerticalNetwork atomically updates the vertical-wide network policy
// ceiling intersected against all skill manifests during authorized hot-reload.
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

// UpdateNetworkEndpoints atomically updates pinned local endpoints allowed for
// sandboxed skill hostcalls during authorized hot-reload.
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

func (r *Runtime) prepareSkill(ctx context.Context, bundle kernel.SkillBundle) (*loadedSkill, error) {
	manifest, err := VerifyBundle(bundle, r.verifierConfig())
	if err != nil {
		return nil, err
	}
	if err := CheckWASM(bundle.WasmBytes, manifest); err != nil {
		return nil, err
	}
	inSchema, err := CompileOfflineDraft07(manifest.InputSchema)
	if err != nil {
		return nil, err
	}
	outSchema, err := CompileOfflineDraft07(manifest.OutputSchema)
	if err != nil {
		return nil, err
	}

	// Pre-validate original uninstrumented WASM module in wazero before fuel
	// injection so out-of-range global indices targeting future $fuel fail upfront.
	rt := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithMemoryLimitPages(manifest.Limits.MaxMemoryPages))
	defer func() { _ = rt.Close(context.Background()) }()
	if _, err := rt.CompileModule(ctx, bundle.WasmBytes); err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "prepareSkill", "pre-instrumentation wazero validation failed: "+err.Error())
	}

	instrumented, err := InstrumentFuel(bundle.WasmBytes, manifest.Limits.MaxFuel)
	if err != nil {
		return nil, err
	}

	// Validate instrumented compilation cleanly in wazero (warming CompilationCache with Invoke's exact config).
	cachedRT := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfig().WithMemoryLimitPages(manifest.Limits.MaxMemoryPages).WithCloseOnContextDone(true).WithCompilationCache(r.compileCache))
	defer func() { _ = cachedRT.Close(context.Background()) }()
	if _, err := cachedRT.CompileModule(ctx, instrumented); err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "prepareSkill", "wazero compile failed: "+err.Error())
	}

	return &loadedSkill{
		manifest:         manifest,
		instrumentedWasm: instrumented,
		inputSchema:      inSchema,
		outputSchema:     outSchema,
		loadedAt:         time.Now().UTC(),
	}, nil
}
