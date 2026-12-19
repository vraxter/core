package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

const apiKeySecretRefName = "LLM_API_KEY"

// Commit materializes all cryptographic keys (0600), seeds any collected API
// secret into the encrypted SQLite SecretStore (zeroizing in-memory buffers),
// validates the resulting VerticalConfig via pkg/config.Validate, writes a
// secret-free signed config.yaml (require_signed_config: true) and config.yaml.sig,
// and round-trip verifies the signed YAML before returning.
func (s *Session) Commit(outDir string) (*CommitResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer s.zeroSecretLocked()

	if step, pending := s.currentStepLocked(); pending {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "bootstrap.Commit", "bootstrap session incomplete at step "+step.ID)
	}
	trimmedDir := strings.TrimSpace(outDir)
	if trimmedDir == "" {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "bootstrap.Commit", "outDir is required")
	}
	absDir, err := filepath.Abs(trimmedDir)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidConfig, "bootstrap.Commit", "failed resolving outDir")
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, fmt.Errorf("bootstrap.Commit: create outDir: %w", err)
	}

	// 1. Generate CSPRNG master key (32 bytes), audit Ed25519 key, and config-admin Ed25519 keypair.
	masterKey := make([]byte, crypto.MasterKeySize)
	if _, err := io.ReadFull(rand.Reader, masterKey); err != nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "bootstrap.Commit", "failed generating CSPRNG master key")
	}
	defer crypto.Zeroize(masterKey)

	auditPub, auditPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "bootstrap.Commit", "failed generating audit Ed25519 key")
	}
	defer crypto.Zeroize(auditPriv)

	cfgAdminPub, cfgAdminPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrCryptoFailure, "bootstrap.Commit", "failed generating config_admin Ed25519 key")
	}
	defer crypto.Zeroize(cfgAdminPriv)

	cfgAdminPubHex := hex.EncodeToString(cfgAdminPub)
	auditPubHex := hex.EncodeToString(auditPub)

	// 2. Assemble TransportConfig (materializing local mTLS 1.3 PKI if transport == mtls).
	transportCfg, mtlsPaths, err := s.buildTransportConfig(absDir)
	if err != nil {
		return nil, err
	}

	// 3. Build declarative VerticalConfig (never embedding raw secrets in YAML).
	hasSecret := len(s.apiKey) > 0
	cfg := s.buildVerticalConfig(absDir, cfgAdminPubHex, transportCfg, hasSecret)
	cfg.Normalize()
	if err := config.Validate(cfg); err != nil {
		return nil, err
	}

	// 4. Write 0600 key artifacts.
	masterKeyPath := filepath.Join(absDir, "master.key")
	auditKeyPath := filepath.Join(absDir, "audit.key")
	cfgAdminKeyPath := filepath.Join(absDir, "config_admin.key")
	cfgAdminPubPath := filepath.Join(absDir, "config_admin.pub")

	if err := writeFileMode0600(masterKeyPath, masterKey); err != nil {
		return nil, err
	}
	if err := writeFileMode0600(auditKeyPath, auditPriv); err != nil {
		return nil, err
	}
	if err := writeFileMode0600(cfgAdminKeyPath, cfgAdminPriv); err != nil {
		return nil, err
	}
	if err := writeFileMode0600(cfgAdminPubPath, []byte(cfgAdminPubHex+"\n")); err != nil {
		return nil, err
	}

	// 5. If an API key was provided, store it encrypted in storage.SecretStore and zeroize immediately.
	if hasSecret {
		if err := persistSecret(context.Background(), cfg, masterKey, apiKeySecretRefName, s.apiKey); err != nil {
			return nil, err
		}
		s.zeroSecretLocked()
	}

	// 6. Marshal YAML, sign exact raw bytes with config_admin.key, and round-trip verify fail-closed.
	yamlBytes, err := yaml.Marshal(&cfg)
	if err != nil {
		return nil, fmt.Errorf("bootstrap.Commit: marshal config.yaml: %w", err)
	}
	cfgPath := filepath.Join(absDir, "config.yaml")
	cfgSigPath := cfgPath + ".sig"
	sigHex := hex.EncodeToString(ed25519.Sign(cfgAdminPriv, yamlBytes))

	if err := writeFileMode0600(cfgPath, yamlBytes); err != nil {
		return nil, err
	}
	if err := writeFileMode0600(cfgSigPath, []byte(sigHex+"\n")); err != nil {
		return nil, err
	}

	if _, err := config.LoadAndVerifyYAML(cfgPath, config.LoadOptions{
		RequireSignedConfig:  true,
		TrustedConfigPubKeys: []ed25519.PublicKey{cfgAdminPub},
	}); err != nil {
		return nil, fmt.Errorf("bootstrap.Commit: post-write signed config verification failed: %w", err)
	}

	return &CommitResult{
		OutDir:             absDir,
		ConfigPath:         cfgPath,
		ConfigSigPath:      cfgSigPath,
		MasterKeyPath:      masterKeyPath,
		AuditKeyPath:       auditKeyPath,
		ConfigAdminKeyPath: cfgAdminKeyPath,
		ConfigAdminPubPath: cfgAdminPubPath,
		ConfigAdminPubHex:  cfgAdminPubHex,
		AuditPubHex:        auditPubHex,
		SQLitePath:         cfg.Security.Crypto.SQLitePath,
		AuditJSONLPath:     cfg.Security.Crypto.AuditJSONLPath,
		SocketPath:         cfg.Transport.UDS.SocketPath,
		MTLSAddr:           cfg.Transport.MTLS.ListenAddr,
		ClientCertPath:     mtlsPaths.clientCertPath,
		ClientKeyPath:      mtlsPaths.clientKeyPath,
		SecretSeeded:       hasSecret,
	}, nil
}

func (s *Session) buildVerticalConfig(absDir, cfgAdminPubHex string, transportCfg config.TransportConfig, hasSecret bool) config.VerticalConfig {
	cog := config.CognitiveConfig{Enabled: false}
	if s.profile != ProfileDeterministic {
		cog = config.CognitiveConfig{
			Enabled:             true,
			Provider:            s.provider,
			Model:               s.model,
			BaseURL:             s.baseURL,
			RequestTimeout:      20 * time.Second,
			MaxTokensPerCycle:   2048,
			TokenWindowBudget:   32000,
			TokenWindowDuration: time.Hour,
			CircuitBreaker: config.CircuitBreakerConfig{
				FailureThreshold: 3,
				ResetTimeout:     30 * time.Second,
				HalfOpenProbes:   1,
				MaxRetries:       2,
				BaseBackoff:      200 * time.Millisecond,
				MaxBackoff:       2 * time.Second,
			},
		}
		if hasSecret {
			cog.APIKeySecretRef = apiKeySecretRefName
		}
		if s.provider == config.LLMProviderVLLM {
			cog.VLLM.GuidedDecoding = true
		}
		if s.provider.IsLocalCapable() && isPrivateBaseURL(s.baseURL) {
			cog.AllowPrivateEndpoint = true
		}
	}

	return config.VerticalConfig{
		TenantID:    s.tenantID,
		VerticalID:  s.verticalID,
		DisplayName: "Vraxter " + s.verticalID,
		OODA:        config.OODAConfig{MaxParallelActions: config.DefaultMaxParallelActions},
		StateLimits: config.StateLimitsConfig{
			MaxEntities:     512,
			MaxRecentEvents: 256,
			MaxEntityBytes:  4096,
		},
		Cognitive: cog,
		Security: config.SecurityConfig{
			AirgapMode:           s.profile == ProfileAirgap,
			RequireSignedConfig:  true,
			TrustedConfigPubKeys: []string{cfgAdminPubHex},
			RBAC: config.RBACConfig{
				Bindings: []config.RoleBinding{
					{
						PrincipalID: s.adminPrincipal,
						TenantID:    s.tenantID,
						VerticalID:  s.verticalID,
						Role:        kernel.RoleSecurityAdmin,
					},
				},
			},
			Policy: config.PolicyConfig{
				DefaultEffect: kernel.EffectDeny,
			},
			Network: config.NetworkAllowlistConfig{
				DefaultMode: kernel.NetworkModeNone,
			},
			Crypto: config.CryptoConfig{
				SQLitePath:        filepath.Join(absDir, "state.db"),
				AuditJSONLPath:    filepath.Join(absDir, "audit.jsonl"),
				AuditMaxFileBytes: 10 << 20,
				AuditMaxBackups:   5,
				SandboxWorkDir:    filepath.Join(absDir, "sandbox"),
			},
		},
		DefaultSandboxLimits: kernel.ResourceLimits{
			MaxFuel:        1_000_000_000,
			MaxMemoryPages: 256,
			Timeout:        15 * time.Second,
			MaxDiskBytes:   1 << 20,
			MaxFiles:       16,
			MaxFileBytes:   256 << 10,
			MaxStdoutBytes: 64 << 10,
			MaxStderrBytes: 16 << 10,
		},
		Transport: transportCfg,
	}
}

func (s *Session) buildTransportConfig(absDir string) (config.TransportConfig, mtlsBundlePaths, error) {
	if s.transport == TransportUDS {
		return config.TransportConfig{
			UDS: config.UDSConfig{
				Enabled:    true,
				SocketPath: filepath.Join(absDir, "vraxterd.sock"),
				FileMode:   0o600,
			},
			MaxRecvMsgBytes: config.DefaultMaxRecvMsgBytes,
			MaxSendMsgBytes: config.DefaultMaxSendMsgBytes,
		}, mtlsBundlePaths{}, nil
	}
	certsDir := filepath.Join(absDir, "certs")
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		return config.TransportConfig{}, mtlsBundlePaths{}, err
	}
	paths, err := generateLocalMTLSBundle(certsDir, s.tenantID, s.verticalID, s.adminPrincipal)
	if err != nil {
		return config.TransportConfig{}, mtlsBundlePaths{}, err
	}
	return config.TransportConfig{
		MTLS: config.MTLSConfig{
			Enabled:        true,
			ListenAddr:     "127.0.0.1:8443",
			ServerCertPath: paths.srvCertPath,
			ServerKeyPath:  paths.srvKeyPath,
			ClientCAPath:   paths.caPath,
			MinTLSVersion:  tls.VersionTLS13,
		},
		MaxRecvMsgBytes: config.DefaultMaxRecvMsgBytes,
		MaxSendMsgBytes: config.DefaultMaxSendMsgBytes,
	}, paths, nil
}

func persistSecret(ctx context.Context, cfg config.VerticalConfig, masterKey []byte, name string, secret []byte) error {
	db, err := storage.Open(ctx, cfg.Security.Crypto.SQLitePath)
	if err != nil {
		return err
	}
	defer db.Close()

	salt, err := db.LoadOrInitSalt(ctx)
	if err != nil {
		return err
	}
	kr, err := crypto.NewKeyRing(masterKey, salt)
	if err != nil {
		return err
	}
	defer kr.Close()

	aead, err := kr.DBFieldAEAD()
	if err != nil {
		return err
	}
	fc, err := storage.NewFieldCipher(aead, 1)
	if err != nil {
		return err
	}
	store, err := storage.NewSecretStore(db, fc)
	if err != nil {
		return err
	}
	return store.Put(ctx, cfg.TenantID, cfg.VerticalID, name, secret)
}
