// Command vraxterd is the standalone headless Vraxter Core daemon executable.
// It boots pkg/runtime.Kernel from a YAML/JSON vertical configuration, enforces
// cryptographic startup invariants, loads signed WASM skills, seeds encrypted
// secrets, and exposes segregated gRPC services over UDS and/or TCP mTLS 1.3.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/vraxter/core/pkg/kernel"
	"github.com/vraxter/core/pkg/runtime"
)

func main() {
	if err := dispatchCommand(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "vraxterd error: %v\n", err)
		os.Exit(1)
	}
}

func dispatchCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "init":
			return runInit(args[1:], stdin, stdout, stderr)
		case "run":
			return run(args[1:], stdout, stderr)
		}
	}
	return run(args, stdout, stderr)
}

func run(args []string, stdout, stderr io.Writer) error {
	var f daemonFlags
	fs := flag.NewFlagSet("vraxterd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&f.configPath, "config", "", "path to vertical config file (.yaml/.yml/.json)")
	fs.StringVar(&f.storageDir, "storage-dir", "", "optional base directory for sqlite, audit.jsonl, and sandbox workdir")
	fs.StringVar(&f.masterKeyFile, "master-key-file", "", "path to 32-byte root master key (raw or 64-char hex)")
	fs.StringVar(&f.auditKeyFile, "audit-key-file", "", "optional path to Ed25519 audit signing seed/private key (raw or hex)")
	fs.StringVar(&f.configPubKey, "config-pubkey", "", "optional Ed25519 public key (64-char hex or file) enforcing signed config")
	fs.StringVar(&f.skillsDir, "skills-dir", "", "optional directory of signed <name>.manifest.json + <name>.wasm skill pairs")
	fs.Var(&f.seedSecrets, "seed-secret", "optional repeatable tenant/vertical/key=value secret seeded into encrypted SecretStore")
	fs.StringVar(&f.udsPrincipal, "uds-principal", "local-operator", "RBAC principal ID mapped to local UDS socket owner")
	fs.StringVar(&f.udsRole, "uds-role", string(kernel.RoleOperator), "RBAC role mapped to local UDS socket owner (viewer|operator|security_admin)")
	fs.StringVar(&f.udsAllowedTenants, "uds-allowed-tenants", "", "optional comma-separated tenant allowlist for local UDS peer")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(f.configPath) == "" {
		return fmt.Errorf("--config is required")
	}

	masterKey, err := loadMasterKey(f.masterKeyFile)
	if err != nil {
		return err
	}
	defer zeroBytes(masterKey)

	opts := []runtime.Option{
		runtime.WithConfigFile(f.configPath),
		runtime.WithMasterKey(masterKey),
	}
	if strings.TrimSpace(f.storageDir) != "" {
		opts = append(opts, runtime.WithStorageDir(f.storageDir))
	}

	var auditKey []byte
	if loadedAuditKey, err := loadAuditSigningKey(f.auditKeyFile); err != nil {
		return err
	} else if len(loadedAuditKey) > 0 {
		auditKey = loadedAuditKey
		defer zeroBytes(auditKey)
		opts = append(opts, runtime.WithAuditSigningKey(auditKey))
	}

	if cfgPub, err := loadConfigPublicKey(f.configPubKey); err != nil {
		return err
	} else if len(cfgPub) > 0 {
		opts = append(opts, runtime.WithRequireSignedConfig(cfgPub))
	}

	bundles, err := loadSignedSkillsDir(f.skillsDir)
	if err != nil {
		return err
	}
	for _, b := range bundles {
		opts = append(opts, runtime.WithSkillBundle(b))
	}

	for _, rawSeed := range f.seedSecrets {
		sec, parseErr := parseSeedSecret(rawSeed)
		if parseErr != nil {
			return parseErr
		}
		opts = append(opts, runtime.WithScopedInitialSecret(sec.tenantID, sec.verticalID, sec.key, sec.value))
		zeroBytes(sec.value)
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	k, err := runtime.NewBuilder(opts...).Build(ctx)
	zeroBytes(masterKey)
	zeroBytes(auditKey)
	if err != nil {
		return fmt.Errorf("build kernel: %w", err)
	}
	if err := k.Start(ctx); err != nil {
		stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = k.Stop(stopCtx)
		cancel()
		return fmt.Errorf("start kernel: %w", err)
	}

	cfg := k.Config()
	var grpcSrv *runtime.GRPCServer
	if cfg.Transport.UDS.Enabled || cfg.Transport.MTLS.Enabled {
		mappings, mapErr := buildLocalPeerMappings(cfg, f)
		if mapErr != nil {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = k.Stop(stopCtx)
			cancel()
			return fmt.Errorf("configure UDS peer mappings: %w", mapErr)
		}
		grpcSrv, err = k.NewGRPCServer(cfg.Transport, mappings)
		if err != nil {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = k.Stop(stopCtx)
			cancel()
			return fmt.Errorf("create gRPC server: %w", err)
		}
		if err := grpcSrv.Start(); err != nil {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = k.Stop(stopCtx)
			cancel()
			return fmt.Errorf("start gRPC server: %w", err)
		}
	}

	readyPayload := map[string]any{
		"status":               "ready",
		"tenant_id":            cfg.TenantID,
		"vertical_id":          cfg.VerticalID,
		"airgap_mode":          cfg.Security.AirgapMode,
		"max_parallel_actions": cfg.OODA.MaxParallelActions,
		"skills_loaded":        len(bundles),
	}
	if grpcSrv != nil {
		readyPayload["uds_path"] = grpcSrv.UDSPath()
		readyPayload["mtls_addr"] = grpcSrv.MTLSAddr()
	}
	if encoded, err := json.Marshal(readyPayload); err == nil {
		fmt.Fprintln(stdout, string(encoded))
	}

	<-ctx.Done()

	if grpcSrv != nil {
		grpcSrv.Stop()
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := k.Stop(shutdownCtx); err != nil {
		return fmt.Errorf("graceful stop: %w", err)
	}
	return nil
}
