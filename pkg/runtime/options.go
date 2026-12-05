// Package runtime is the public Composition Root for external verticals.
// Verticals import pkg/runtime, pkg/kernel, and pkg/config to assemble and run
// an isolated Vraxter kernel instance with explicit dependency injection and
// zero global mutable state.
package runtime

import (
	"crypto/ed25519"
	"slices"
	"time"

	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type initialSecret struct {
	tenantID   string
	verticalID string
	name       string
	value      []byte
}

type builderOptions struct {
	verticalCfg          *config.VerticalConfig
	configFilePath       string
	requireSignedConfig  bool
	trustedConfigPubKeys []ed25519.PublicKey
	storageDir           string
	masterKey            []byte
	auditSigningKey      ed25519.PrivateKey
	corporateSkillKeys   []ed25519.PublicKey
	ephemeralSkillKeys   []ed25519.PublicKey
	allowEphemeralSkills bool
	eventSources         []kernel.EventSource
	actuators            []kernel.Actuator
	skillBundles         []kernel.SkillBundle
	telemetrySinks       []kernel.TelemetrySink
	customDecider        kernel.StructuredDecider
	availableTargets     []kernel.TargetSpec
	specialistProfiles   []kernel.SpecialistProfile
	initialSecrets       []initialSecret
	fastQueueSize        int
	slowQueueSize        int
	fastWorkers          int
	slowWorkers          int
	clock                func() time.Time
	profileFloor         config.OperationalProfile
	kernelVersion        string
	aotCacheDir          string
	sqliteQuickCheck     bool
}

// Option configures a Builder immutably.
type Option func(*builderOptions)

// WithVerticalConfig supplies an in-memory declarative VerticalConfig.
func WithVerticalConfig(cfg config.VerticalConfig) Option {
	return func(o *builderOptions) {
		cp := cfg
		o.verticalCfg = &cp
	}
}

// WithConfigFile loads a YAML or JSON VerticalConfig from disk during Build.
func WithConfigFile(path string) Option {
	return func(o *builderOptions) {
		o.configFilePath = path
	}
}

// WithRequireSignedConfig enforces Ed25519 detached signature verification
// (<configPath>.sig) at the host level before parsing configuration bytes,
// preventing disk-tampering downgrades of AirgapMode.
func WithRequireSignedConfig(pubKeys ...ed25519.PublicKey) Option {
	return func(o *builderOptions) {
		o.requireSignedConfig = true
		for _, k := range pubKeys {
			o.trustedConfigPubKeys = append(o.trustedConfigPubKeys, slices.Clone(k))
		}
	}
}

// WithStorageDir configures default SQLite, Audit JSONL, and QuotaFS paths
// inside dir when not already explicitly populated in VerticalConfig.
func WithStorageDir(dir string) Option {
	return func(o *builderOptions) {
		o.storageDir = dir
	}
}

// WithMasterKey sets the mandatory 32-byte root key for HKDF-SHA256 derivation.
func WithMasterKey(key []byte) Option {
	return func(o *builderOptions) {
		o.masterKey = slices.Clone(key)
	}
}

// WithAuditSigningKey overrides the HKDF-derived Ed25519 audit signing key.
func WithAuditSigningKey(priv ed25519.PrivateKey) Option {
	return func(o *builderOptions) {
		o.auditSigningKey = slices.Clone(priv)
	}
}

// WithSkillTrustKeys sets Ed25519 trust anchors for corporate and ephemeral WASM skills.
func WithSkillTrustKeys(corporate, ephemeral []ed25519.PublicKey, allowEphemeral bool) Option {
	return func(o *builderOptions) {
		o.allowEphemeralSkills = allowEphemeral
		for _, k := range corporate {
			o.corporateSkillKeys = append(o.corporateSkillKeys, slices.Clone(k))
		}
		for _, k := range ephemeral {
			o.ephemeralSkillKeys = append(o.ephemeralSkillKeys, slices.Clone(k))
		}
	}
}

// WithEventSource registers an external EventSource injected by a vertical.
func WithEventSource(src kernel.EventSource) Option {
	return func(o *builderOptions) {
		if src != nil {
			o.eventSources = append(o.eventSources, src)
		}
	}
}

// WithActuator registers a native host actuator governed by PolicyGate and AuditLedger.
func WithActuator(act kernel.Actuator) Option {
	return func(o *builderOptions) {
		if act != nil {
			o.actuators = append(o.actuators, act)
		}
	}
}

// WithSkillBundle pre-verifies and loads a signed WASM skill bundle at startup.
func WithSkillBundle(bundle kernel.SkillBundle) Option {
	return func(o *builderOptions) {
		o.skillBundles = append(o.skillBundles, bundle)
	}
}

// WithTelemetrySink registers a structured OODA telemetry consumer.
func WithTelemetrySink(sink kernel.TelemetrySink) Option {
	return func(o *builderOptions) {
		if sink != nil {
			o.telemetrySinks = append(o.telemetrySinks, sink)
		}
	}
}

// WithCustomDecider injects a custom StructuredDecider (still wrapped in
// TokenBudget and CircuitBreaker when Cognitive is enabled).
func WithCustomDecider(decider kernel.StructuredDecider) Option {
	return func(o *builderOptions) {
		o.customDecider = decider
	}
}

// WithAvailableTargets advertises authorized targets to the Cognitive Slow-Path.
func WithAvailableTargets(targets ...kernel.TargetSpec) Option {
	return func(o *builderOptions) {
		o.availableTargets = append(o.availableTargets, targets...)
	}
}

// WithSpecialistProfiles advertises specialist profiles to the cognitive planner.
func WithSpecialistProfiles(profiles ...kernel.SpecialistProfile) Option {
	return func(o *builderOptions) {
		o.specialistProfiles = append(o.specialistProfiles, profiles...)
	}
}

// WithInitialSecret seeds an encrypted secret scoped to the vertical's default
// tenant and vertical into SecretStore during bootstrap.
func WithInitialSecret(name string, value []byte) Option {
	return func(o *builderOptions) {
		o.initialSecrets = append(o.initialSecrets, initialSecret{
			name:  name,
			value: slices.Clone(value),
		})
	}
}

// WithScopedInitialSecret seeds an encrypted secret scoped to an explicit
// (tenantID, verticalID, name) into SecretStore during bootstrap.
func WithScopedInitialSecret(tenantID, verticalID, name string, value []byte) Option {
	return func(o *builderOptions) {
		o.initialSecrets = append(o.initialSecrets, initialSecret{
			tenantID:   tenantID,
			verticalID: verticalID,
			name:       name,
			value:      slices.Clone(value),
		})
	}
}

// WithWorkerPools tunes OODA bounded queues and worker concurrency.
func WithWorkerPools(fastQueue, slowQueue, fastWorkers, slowWorkers int) Option {
	return func(o *builderOptions) {
		o.fastQueueSize = fastQueue
		o.slowQueueSize = slowQueue
		o.fastWorkers = fastWorkers
		o.slowWorkers = slowWorkers
	}
}

// WithClock overrides the time source for deterministic testing.
func WithClock(clock func() time.Time) Option {
	return func(o *builderOptions) {
		o.clock = clock
	}
}

// WithServiceProfileFloor enforces a service-level minimum governance profile
// (e.g. production) outside config.yaml so YAML edits cannot silently downgrade
// four-eyes or operational profile posture.
func WithServiceProfileFloor(floor config.OperationalProfile) Option {
	return func(o *builderOptions) {
		o.profileFloor = floor
	}
}

// WithKernelVersion stamps the exact running kernel version onto AuditLedger
// entries and OperationRecords for provenance reconstruction.
func WithKernelVersion(version string) Option {
	return func(o *builderOptions) {
		o.kernelVersion = version
	}
}

// WithAOTCacheDir enables the HMAC-authenticated disk-backed Wazero AOT
// compilation cache at dir (protected by an HKDF-derived sub-key from master.key).
func WithAOTCacheDir(dir string) Option {
	return func(o *builderOptions) {
		o.aotCacheDir = dir
	}
}

// WithSQLiteQuickCheck runs PRAGMA quick_check on state.db at boot.
func WithSQLiteQuickCheck(enabled bool) Option {
	return func(o *builderOptions) {
		o.sqliteQuickCheck = enabled
	}
}
