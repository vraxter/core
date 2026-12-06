package runtime

import (
	"context"
	"crypto/ed25519"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/vraxter/core/internal/audit"
	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/llm"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type dynamicRBACLookup struct {
	mu       sync.RWMutex
	bindings []config.RoleBinding
}

func newDynamicRBACLookup(bindings []config.RoleBinding) *dynamicRBACLookup {
	return &dynamicRBACLookup{bindings: append([]config.RoleBinding(nil), bindings...)}
}

func (d *dynamicRBACLookup) Lookup(tenantID, verticalID, principalID string) (kernel.Role, bool) {
	normT := kernel.NormalizeTenantID(tenantID)
	d.mu.RLock()
	defer d.mu.RUnlock()
	for _, rb := range d.bindings {
		if rb.PrincipalID == principalID && kernel.NormalizeTenantID(rb.TenantID) == normT && rb.VerticalID == verticalID {
			return rb.Role, true
		}
	}
	return "", false
}

func (d *dynamicRBACLookup) Update(bindings []config.RoleBinding) {
	d.mu.Lock()
	d.bindings = append([]config.RoleBinding(nil), bindings...)
	d.mu.Unlock()
}

type persistenceBundle struct {
	db             *storage.DB
	keyRing        *crypto.KeyRing
	fieldCipher    *storage.FieldCipher
	secretStore    *storage.SecretStore
	approvalStore  *storage.ApprovalStore
	operationStore     *storage.OperationStore
	objectiveStore     *storage.ObjectiveStore
	idempotencyStore   *storage.IdempotencyStore
	dedupStore         *storage.EventDedupStore
	revocationStore    *storage.RevocationStore
	configHistoryStore *storage.ConfigHistoryStore
	sessionStore       *storage.SessionStore
	planStore      *storage.PlanStore
	topologyStore  *storage.TopologyStore
	playbookStore  *storage.PlaybookStore
	rbacLookup     *dynamicRBACLookup
	redactor       *audit.Redactor
	ledger         *audit.Ledger
	auditSignKey   ed25519.PrivateKey
}

func (b *Builder) resolveConfig() (config.VerticalConfig, error) {
	var cfg config.VerticalConfig
	switch {
	case b.opts.configFilePath != "":
		loaded, err := config.LoadAndVerifyFile(b.opts.configFilePath, config.LoadOptions{
			RequireSignedConfig:  b.opts.requireSignedConfig,
			TrustedConfigPubKeys: b.opts.trustedConfigPubKeys,
			StorageDir:           b.opts.storageDir,
		})
		if err != nil {
			return config.VerticalConfig{}, err
		}
		cfg = loaded
	case b.opts.verticalCfg != nil:
		if b.opts.requireSignedConfig {
			return config.VerticalConfig{}, kernel.WrapError(
				kernel.ErrConfigSignatureInvalid,
				"Builder.resolveConfig",
				"WithRequireSignedConfig requires loading configuration via WithConfigFile",
			)
		}
		cfg = *b.opts.verticalCfg
	default:
		return config.VerticalConfig{}, kernel.WrapError(kernel.ErrInvalidConfig, "Builder.resolveConfig", "VerticalConfig or config file is required")
	}

	if strings.TrimSpace(b.opts.storageDir) != "" {
		if cfg.Security.Crypto.SQLitePath == "" {
			cfg.Security.Crypto.SQLitePath = filepath.Join(b.opts.storageDir, "state.db")
		}
		if cfg.Security.Crypto.AuditJSONLPath == "" {
			cfg.Security.Crypto.AuditJSONLPath = filepath.Join(b.opts.storageDir, "audit.jsonl")
		}
		if cfg.Security.Crypto.SandboxWorkDir == "" {
			cfg.Security.Crypto.SandboxWorkDir = filepath.Join(b.opts.storageDir, "sandbox")
		}
	}
	cfg.Normalize()
	if err := config.Validate(cfg); err != nil {
		return config.VerticalConfig{}, err
	}
	if err := config.ValidateProfileFloor(b.opts.profileFloor, cfg); err != nil {
		return config.VerticalConfig{}, err
	}
	return cfg, nil
}

func (b *Builder) initPersistence(ctx context.Context, cfg config.VerticalConfig, cleanups *[]func()) (persistenceBundle, error) {
	db, err := storage.Open(ctx, cfg.Security.Crypto.SQLitePath)
	if err != nil {
		return persistenceBundle{}, err
	}
	*cleanups = append(*cleanups, func() { _ = db.Close() })
	if b.opts.sqliteQuickCheck {
		if err := db.QuickCheck(ctx); err != nil {
			return persistenceBundle{}, err
		}
	}

	defer func() {
		crypto.Zeroize(b.opts.masterKey)
		crypto.Zeroize(b.opts.auditSigningKey)
		for i := range b.opts.initialSecrets {
			crypto.Zeroize(b.opts.initialSecrets[i].value)
		}
	}()

	salt, err := db.LoadOrInitSalt(ctx)
	if err != nil {
		return persistenceBundle{}, err
	}
	masterCopy := append([]byte(nil), b.opts.masterKey...)
	keyRing, err := crypto.NewKeyRing(masterCopy, salt)
	crypto.Zeroize(masterCopy)
	if err != nil {
		return persistenceBundle{}, err
	}
	*cleanups = append(*cleanups, keyRing.Close)

	dbAEAD, err := keyRing.DBFieldAEAD()
	if err != nil {
		return persistenceBundle{}, err
	}
	fieldCipher, err := storage.NewFieldCipher(dbAEAD, 1)
	if err != nil {
		return persistenceBundle{}, err
	}
	secretStore, err := storage.NewSecretStore(db, fieldCipher)
	if err != nil {
		return persistenceBundle{}, err
	}
	approvalStore, err := storage.NewApprovalStore(db, fieldCipher)
	if err != nil {
		return persistenceBundle{}, err
	}

	for _, sec := range b.opts.initialSecrets {
		tID := sec.tenantID
		if strings.TrimSpace(tID) == "" {
			tID = cfg.TenantID
		}
		vID := sec.verticalID
		if strings.TrimSpace(vID) == "" {
			vID = cfg.VerticalID
		}
		if err := secretStore.Put(ctx, tID, vID, sec.name, sec.value); err != nil {
			return persistenceBundle{}, err
		}
	}

	redactor := audit.NewRedactor()
	jsonlSink, err := audit.OpenJSONLSink(
		cfg.Security.Crypto.AuditJSONLPath,
		cfg.Security.Crypto.AuditMaxFileBytes,
		cfg.Security.Crypto.AuditMaxBackups,
	)
	if err != nil {
		return persistenceBundle{}, err
	}
	*cleanups = append(*cleanups, func() { _ = jsonlSink.Close() })

	auditPriv := keyRing.AuditSigningKey()
	if len(b.opts.auditSigningKey) > 0 {
		if len(b.opts.auditSigningKey) != ed25519.PrivateKeySize {
			return persistenceBundle{}, kernel.WrapError(kernel.ErrCryptoFailure, "Builder.initPersistence", "invalid audit signing key override")
		}
		auditPriv = append(ed25519.PrivateKey(nil), b.opts.auditSigningKey...)
	}
	auditSignCopy := append(ed25519.PrivateKey(nil), auditPriv...)
	*cleanups = append(*cleanups, func() { crypto.Zeroize(auditSignCopy) })
	ledger, err := audit.NewLedger(ctx, db, jsonlSink, auditPriv, redactor)
	crypto.Zeroize(auditPriv)
	if err != nil {
		return persistenceBundle{}, err
	}
	*cleanups = append(*cleanups, func() { _ = ledger.Close() })

	clock := b.opts.clock
	if clock == nil {
		clock = time.Now
	}
	rbacLookup := newDynamicRBACLookup(cfg.Security.RBAC.Bindings)
	sessionStore, err := storage.NewSessionStore(storage.SessionStoreConfig{
		DB:         db,
		Cipher:     fieldCipher,
		Redact:     redactor.RedactString,
		LookupRole: rbacLookup.Lookup,
		Clock:      clock,
	})
	if err != nil {
		return persistenceBundle{}, err
	}

	planStore, err := storage.NewPlanStore(db, fieldCipher, clock)
	if err != nil {
		return persistenceBundle{}, err
	}
	topologyStore, err := storage.NewTopologyStore(ctx, db, fieldCipher, clock)
	if err != nil {
		return persistenceBundle{}, err
	}
	playbookStore, err := storage.NewPlaybookStore(db, fieldCipher, redactor.RedactString, clock)
	if err != nil {
		return persistenceBundle{}, err
	}
	operationStore, err := storage.NewOperationStore(db, fieldCipher)
	if err != nil {
		return persistenceBundle{}, err
	}
	objectiveStore := storage.NewObjectiveStore(db, fieldCipher)
	idempotencyStore := storage.NewIdempotencyStore(db)
	dedupStore := storage.NewEventDedupStore(db)
	revocationStore := storage.NewRevocationStore(db)
	configHistoryStore := storage.NewConfigHistoryStore(db, fieldCipher)

	return persistenceBundle{
		db:                 db,
		keyRing:            keyRing,
		fieldCipher:        fieldCipher,
		secretStore:        secretStore,
		approvalStore:      approvalStore,
		operationStore:     operationStore,
		objectiveStore:     objectiveStore,
		idempotencyStore:   idempotencyStore,
		dedupStore:         dedupStore,
		revocationStore:    revocationStore,
		configHistoryStore: configHistoryStore,
		sessionStore:       sessionStore,
		planStore:      planStore,
		topologyStore:  topologyStore,
		playbookStore:  playbookStore,
		rbacLookup:     rbacLookup,
		redactor:       redactor,
		ledger:         ledger,
		auditSignKey:   auditSignCopy,
	}, nil
}

func (b *Builder) buildCognitiveDecider(cfg config.VerticalConfig, secrets llm.SecretResolver, clock func() time.Time) (*llm.GuardedDecider, error) {
	return buildCognitiveDeciderFor(cfg, b.opts.customDecider, secrets, clock)
}

func buildCognitiveDeciderFor(
	cfg config.VerticalConfig,
	customDecider kernel.StructuredDecider,
	secrets llm.SecretResolver,
	clock func() time.Time,
) (*llm.GuardedDecider, error) {
	if !cfg.Cognitive.Enabled && customDecider == nil {
		return nil, nil
	}
	if customDecider != nil {
		if !cfg.Cognitive.Enabled {
			return llm.NewGuardedDecider("custom", customDecider, nil, nil)
		}
		budget, err := llm.NewTokenBudget(llm.BudgetConfig{
			MaxTokensPerCycle: cfg.Cognitive.MaxTokensPerCycle,
			WindowTokenBudget: cfg.Cognitive.TokenWindowBudget,
			WindowDuration:    cfg.Cognitive.TokenWindowDuration,
		}, clock)
		if err != nil {
			return nil, err
		}
		breaker := llm.NewCircuitBreaker(cfg.Cognitive.CircuitBreaker, clock)
		return llm.NewGuardedDecider(string(cfg.Cognitive.Provider), customDecider, budget, breaker)
	}
	return llm.NewDeciderFromConfig(cfg.Cognitive, cfg.Security.AirgapMode, secrets, clock)
}

func resolveSkillKeys(hexKeys []string, rawKeys []ed25519.PublicKey) ([]ed25519.PublicKey, error) {
	decoded, err := config.DecodeEd25519PublicKeys(hexKeys)
	if err != nil {
		return nil, err
	}
	out := make([]ed25519.PublicKey, 0, len(decoded)+len(rawKeys))
	out = append(out, decoded...)
	out = append(out, rawKeys...)
	return out, nil
}
