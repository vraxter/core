package runtime

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"strings"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/ooda"
	"github.com/vraxter/core/internal/policy"
	"github.com/vraxter/core/internal/sandbox"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/kernel"
)

// Builder performs explicit dependency injection and fail-closed cross-validation
// across all kernel subsystems to produce a ready-to-run *Kernel.
type Builder struct {
	opts builderOptions
}

// NewBuilder initializes a Builder with optional functional Options.
func NewBuilder(opts ...Option) *Builder {
	b := &Builder{}
	for _, opt := range opts {
		if opt != nil {
			opt(&b.opts)
		}
	}
	return b
}

// Apply adds additional Options fluently.
func (b *Builder) Apply(opts ...Option) *Builder {
	for _, opt := range opts {
		if opt != nil {
			opt(&b.opts)
		}
	}
	return b
}

// Build validates configuration, initializes cryptography, durable WAL storage,
// fail-closed AuditLedger, WASM Sandbox, PolicyGate, Cognitive Decider, and
// OODA Engine. Any error cleanly rolls back all acquired OS resources.
func (b *Builder) Build(ctx context.Context) (*Kernel, error) {
	cfg, err := b.resolveConfig()
	if err != nil {
		return nil, err
	}
	if len(b.opts.masterKey) != crypto.MasterKeySize {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "Builder.Build", "32-byte master key is required")
	}

	var cleanups []func()
	rollback := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	}

	// 1. Durable storage, HKDF keyring, encrypted stores, and fail-closed AuditLedger.
	pers, err := b.initPersistence(ctx, cfg, &cleanups)
	if err != nil {
		rollback()
		return nil, err
	}

	// 2. WASM Sandbox Runtime + SecretBroker + Executor.
	broker, err := sandbox.NewSecretBroker(pers.secretStore, pers.redactor)
	if err != nil {
		rollback()
		return nil, err
	}
	corpKeys, err := resolveSkillKeys(cfg.Security.TrustedSkillPubKeys, b.opts.corporateSkillKeys)
	if err != nil {
		rollback()
		return nil, err
	}
	pinnedEps := buildPinnedSandboxEndpoints(cfg.Security.Network.PinnedLocal)
	var aotMACKey []byte
	if strings.TrimSpace(b.opts.aotCacheDir) != "" {
		aotMACKey, err = pers.keyRing.AOTCacheMACKey()
		if err != nil {
			rollback()
			return nil, err
		}
	}
	wasmRuntime, err := sandbox.NewRuntime(sandbox.RuntimeConfig{
		WorkDir: cfg.Security.Crypto.SandboxWorkDir,
		Verifier: sandbox.VerifierConfig{
			CorporateKeys:  corpKeys,
			EphemeralKeys:  b.opts.ephemeralSkillKeys,
			AllowEphemeral: b.opts.allowEphemeralSkills,
			AirgapMode:     cfg.Security.AirgapMode,
			MaxLimits:      cfg.DefaultSandboxLimits,
			IsPublicKeyRevoked: func(t, v, pubHex string) (bool, error) {
				rev, _, err := pers.revocationStore.IsRevoked(context.Background(), t, v, kernel.RevocationPublicKey, pubHex)
				return rev, err
			},
		},
		VerticalNetwork:        buildVerticalSandboxNetwork(cfg.Security.Network),
		ExplicitLocalEndpoints: pinnedEps,
		AllowPrivateExplicit:   len(pinnedEps) > 0,
		SecretBroker:           broker,
		AOTCacheDir:    b.opts.aotCacheDir,
		AOTCacheMACKey: aotMACKey,
		Admission:      sandbox.AdmissionConfig{MaxConcurrentGlobal: cfg.OODA.MaxParallelActions, MaxConcurrentPerTenant: cfg.OODA.MaxParallelActions},
	})
	crypto.Zeroize(aotMACKey)
	if err != nil {
		rollback()
		return nil, err
	}
	bootstrapAdmin := kernel.Principal{
		ID:         "runtime-bootstrap",
		TenantID:   cfg.TenantID,
		VerticalID: cfg.VerticalID,
		Role:       kernel.RoleSecurityAdmin,
		AuthMethod: "bootstrap",
	}
	for _, bundle := range b.opts.skillBundles {
		if _, err := wasmRuntime.Load(ctx, bootstrapAdmin, bundle); err != nil {
			rollback()
			return nil, err
		}
	}
	wasmExec, err := sandbox.NewExecutor(wasmRuntime)
	if err != nil {
		rollback()
		return nil, err
	}

	// 3. PolicyGate + HITLManager + Limiter + TrustTier quarantine callback.
	clock := b.opts.clock
	if clock == nil {
		clock = time.Now
	}
	hitlMgr, err := policy.NewHITLManager(pers.approvalStore, clock)
	if err != nil {
		rollback()
		return nil, err
	}
	gate := policy.NewGate(policy.GateConfig{
		HITL:    hitlMgr,
		Limiter: policy.NewLimiter(clock),
		TrustTierLookup: func(tenantID, verticalID, skillName string) (kernel.TrustTier, bool) {
			lookupCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			info, inspectErr := wasmRuntime.Inspect(lookupCtx, tenantID, verticalID, skillName)
			if inspectErr != nil {
				return "", false
			}
			return info.TrustTier, true
		},
		SkillDigestLookup: makeSkillDigestLookup(wasmRuntime),
		RevocationCheck: func(c context.Context, t, v string, kind kernel.RevocationKind, sub string) (bool, error) { rev, _, err := pers.revocationStore.IsRevoked(c, t, v, kind, sub); return rev, err },
		Clock:           clock,
	})
	if err := gate.RegisterVertical(cfg); err != nil {
		rollback()
		return nil, err
	}

	// 4. Optional Cognitive Slow-Path Decider (guarded by TokenBudget + CircuitBreaker).
	guardedDecider, err := b.buildCognitiveDecider(cfg, pers.secretStore, clock)
	if err != nil {
		rollback()
		return nil, err
	}

	// 5. OODA Engine (BoundedProjector + RuleEngine CEL + ExecutionPipeline + DualPathRouter).
	projector, err := ooda.NewBoundedProjector(cfg.StateLimits)
	if err != nil {
		rollback()
		return nil, err
	}
	ruleEngine := ooda.NewRuleEngine()
	ruleEngine.SetTopologyOracle(pers.topologyStore)
	if err := ruleEngine.RegisterVertical(cfg.TenantID, cfg.VerticalID, cfg.FastPathRules); err != nil {
		rollback()
		return nil, err
	}
	kernelVer := strings.TrimSpace(b.opts.kernelVersion)
	if kernelVer == "" {
		kernelVer = DefaultKernelVersion
	}
	pipeline, err := ooda.NewExecutionPipeline(ooda.PipelineConfig{
		PolicyGate:         gate,
		AuditLedger:        pers.ledger,
		Operations:         pers.operationStore,
		Provenance:         makeProvenanceProvider(gate, wasmRuntime, kernelVer),
		WASMExecutor:       wasmExec,
		Actuators:          b.opts.actuators,
		TelemetrySinks:     b.opts.telemetrySinks,
		HashAction:         policy.ComputeActionHash,
		AttachEvalContext:  policy.WithEvalContext,
		AcquireConcurrency: gate.AcquireExecutionSlot,
		MaxParallelActions: cfg.OODA.MaxParallelActions,
	})
	if err != nil {
		rollback()
		return nil, err
	}
	router, err := ooda.NewDualPathRouter(projector, ruleEngine, pipeline)
	if err != nil {
		rollback()
		return nil, err
	}
	router.SetSessionStore(pers.sessionStore)
	router.SetPlaybookStore(pers.playbookStore)
	engine, err := ooda.NewEngine(router, ooda.EngineConfig{
		FastQueueSize: b.opts.fastQueueSize, SlowQueueSize: b.opts.slowQueueSize,
		FastWorkers: b.opts.fastWorkers, SlowWorkers: b.opts.slowWorkers,
		MaxSyncConcurrency: 4, MaxEventsPerSourcePerSec: 200, DedupWindow: 10 * time.Second, DedupStore: pers.dedupStore,
	})
	if err != nil {
		rollback()
		return nil, err
	}
	for _, src := range b.opts.eventSources {
		if err := engine.RegisterEventSource(src); err != nil {
			rollback()
			return nil, err
		}
	}
	if len(cfg.Schedules) > 0 {
		var schedSink kernel.TelemetrySink
		if len(b.opts.telemetrySinks) > 0 {
			schedSink = b.opts.telemetrySinks[0]
		}
		schedSrc := ooda.NewScheduledEventSource(cfg.TenantID, cfg.VerticalID, cfg.Schedules, schedSink, clock)
		if err := engine.RegisterEventSource(schedSrc); err != nil {
			rollback()
			return nil, err
		}
	}

	artifactWriter, err := ooda.NewArtifactWriter(ooda.ArtifactWriterConfig{
		BaseDir: filepath.Join(filepath.Dir(cfg.Security.Crypto.SQLitePath), "artifacts"),
		Audit:   pers.ledger,
		Clock:   clock,
	})
	if err != nil {
		rollback()
		return nil, err
	}

	recReport, err := runStartupRecovery(ctx, cfg, pers.operationStore, pers.ledger, kernelVer, clock().UTC())
	if err != nil {
		rollback()
		return nil, err
	}
	_, _ = pers.objectiveStore.MarkInterruptedWorkflowNodesOnBoot(ctx, clock().UTC())
	_, _ = pers.idempotencyStore.MarkInterruptedOnBoot(ctx, clock().UTC())
	if err := emitDaemonStartedAudit(ctx, cfg, pers.ledger, kernelVer, b.opts.profileFloor, wasmRuntime.AOTCacheTampered()); err != nil {
		rollback()
		return nil, err
	}

	k := &Kernel{
		cfg:                  cfg,
		db:                   pers.db,
		keyRing:              pers.keyRing,
		secretStore:          pers.secretStore,
		operationStore:       pers.operationStore,
		sessionStore:         pers.sessionStore,
		planStore:            pers.planStore,
		topologyStore:        pers.topologyStore,
		playbookStore:        pers.playbookStore,
		rbacLookup:           pers.rbacLookup,
		artifactWriter:       artifactWriter,
		ledger:               pers.ledger,
		wasmRuntime:          wasmRuntime,
		gate:                 gate,
		decider:              guardedDecider,
		customDecider:        b.opts.customDecider,
		clock:                clock,
		profileFloor:         b.opts.profileFloor,
		kernelVersion:        kernelVer,
		recoveryReport:       recReport,
		corporateSkillKeys:   append([]ed25519.PublicKey(nil), b.opts.corporateSkillKeys...),
		ephemeralSkillKeys:   append([]ed25519.PublicKey(nil), b.opts.ephemeralSkillKeys...),
		allowEphemeralSkills: b.opts.allowEphemeralSkills,
		ruleEngine:           ruleEngine,
		pipeline:             pipeline,
		router:               router,
		engine:               engine,
		availableTargets:     append([]kernel.TargetSpec(nil), b.opts.availableTargets...),
		specialists:          append([]kernel.SpecialistProfile(nil), b.opts.specialistProfiles...),
	}
	var deciderIfc kernel.StructuredDecider
	if guardedDecider != nil {
		deciderIfc = guardedDecider
		router.SetCognitiveRoute(cfg.TenantID, cfg.VerticalID, ooda.CognitiveRoute{
			Decider:          guardedDecider,
			AvailableTargets: k.availableTargets,
			CatalogProvider: func(c context.Context, t, v string) []kernel.TargetSpec {
				ts, _ := k.buildCognitiveCatalog(c, t, v)
				return ts
			},
			MaxTokens: cfg.Cognitive.MaxTokensPerCycle,
		})
	}
	converseEng, err := ooda.NewConverseEngine(ooda.ConverseConfig{
		Router:        router,
		Pipeline:      pipeline,
		Sessions:      pers.sessionStore,
		Plans:         pers.planStore,
		Playbooks:     pers.playbookStore,
		Artifacts:     artifactWriter,
		Audit:         pers.ledger,
		Decider:       deciderIfc,
		MaxTokens:     cfg.Cognitive.MaxTokensPerCycle,
		Catalog:       k.buildCognitiveCatalog,
		PredictHITL:   gate.PredictRequiresHITL,
		GetApproval:   k.GetApproval,
		HashPlan:          storage.ComputePlanHash,
		HashExecutionPlan: storage.ComputeExecutionPlanHash,
		ContextHashes: gate.ComputeContextHashes,
		FourEyes:      func(t, v string) bool { return gate.EffectiveFourEyes(t, v, "") },
		KernelVersion: kernelVer,
		TokensUsed: func(tenantID, verticalID string) int {
			k.cfgMu.RLock()
			dec := k.decider
			k.cfgMu.RUnlock()
			if dec == nil || dec.Budget() == nil {
				return 0
			}
			used, _ := dec.Budget().UsedInWindow(tenantID, verticalID)
			return used
		},
		Clock: clock,
	})
	if err != nil {
		rollback()
		return nil, err
	}
	k.converse = converseEng
	k.initObjectiveEngine(pers, wasmExec, deciderIfc)
	k.RegisterRevocationHook(func(kind kernel.RevocationKind, s string) { if kind == kernel.RevocationPrincipal { wasmRuntime.CancelPrincipal(s) } })
	return k, nil
}
