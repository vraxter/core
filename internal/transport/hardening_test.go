package transport_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/vraxter/core/internal/transport"
	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func TestHardeningTelemetryHubCloseUnblocksServerStopAndArtifactsProto(t *testing.T) {
	ctx := context.Background()
	hub := transport.NewTelemetryHub()
	ch, cancel := hub.Subscribe("acme", "secops")
	defer cancel()

	hub.Close()
	hub.Close() // idempotent
	if _, ok := <-ch; ok {
		t.Fatal("expected subscriber channel closed after TelemetryHub.Close()")
	}
	ch2, cancel2 := hub.Subscribe("acme", "secops")
	cancel2()
	if _, ok := <-ch2; ok {
		t.Fatal("expected post-close Subscribe channel to be pre-closed")
	}
	hub.Publish(ctx, kernel.TelemetryEvent{TenantID: "acme", VerticalID: "secops", Kind: kernel.TelemetryEventObserved})

	sockDir, err := os.MkdirTemp("", "vx-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "stop.sock")

	mapping, err := transport.CurrentLocalPeerMapping("admin-1", "acme", "secops", kernel.RoleSecurityAdmin, []string{"acme"})
	if err != nil {
		t.Fatal(err)
	}
	backend := &mockBackend{
		cfg: config.VerticalConfig{TenantID: "acme", VerticalID: "secops"},
		converseResp: &kernel.ConverseResponse{
			SessionID:        "sess-art",
			TurnSeq:          1,
			CorrelationID:    "corr-art",
			AssistantMessage: "emitted tf",
			Artifacts: []kernel.ArtifactOutput{{
				ArtifactID:  "art-1",
				Filename:    "fix.tf",
				MediaType:   "text/x-hcl",
				SHA256:      "deadbeef",
				ByteSize:    42,
				StoragePath: "/tmp/fix.tf",
				CreatedAt:   time.Now().UTC(),
			}},
		},
	}

	srv, err := transport.NewServer(backend, transport.ServerConfig{
		Transport:    config.TransportConfig{UDS: config.UDSConfig{Enabled: true, SocketPath: sockPath, FileMode: 0o600}},
		PeerMappings: []transport.PeerCredMapping{mapping},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}

	conn, err := grpc.NewClient("passthrough:///unix",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Verify ConverseResponse proto carries repeated ArtifactOutput artifacts.
	sessCli := vraxterv1.NewSessionServiceClient(conn)
	cResp, err := sessCli.Converse(ctx, &vraxterv1.ConverseRequest{
		TenantId: "acme", VerticalId: "secops", SessionId: "sess-art", Message: "generate patch",
	})
	if err != nil {
		t.Fatalf("Converse RPC failed: %v", err)
	}
	if len(cResp.GetArtifacts()) != 1 || cResp.GetArtifacts()[0].GetFilename() != "fix.tf" || cResp.GetArtifacts()[0].GetSha256() != "deadbeef" {
		t.Fatalf("expected ArtifactOutput in ConverseResponse proto, got: %+v", cResp.GetArtifacts())
	}

	// Open active SubscribeTelemetry stream and confirm srv.Stop() completes rapidly without hanging.
	evCli := vraxterv1.NewEventServiceClient(conn)
	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()
	stream, err := evCli.SubscribeTelemetry(streamCtx, &vraxterv1.SubscribeTelemetryRequest{
		TenantId: "acme", VerticalId: "secops",
	})
	if err != nil {
		t.Fatalf("SubscribeTelemetry: %v", err)
	}
	// Publish telemetry until server handler receives and forwards one event (proving stream is subscribed).
	recvd := make(chan error, 1)
	go func() {
		_, rErr := stream.Recv()
		recvd <- rErr
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		backend.mu.Lock()
		for _, sink := range backend.sinks {
			sink.Publish(ctx, kernel.TelemetryEvent{
				ID: "t-1", TenantID: "acme", VerticalID: "secops",
				Kind: kernel.TelemetryEventObserved, Timestamp: time.Now().UTC(),
			})
		}
		backend.mu.Unlock()
		select {
		case rErr := <-recvd:
			if rErr != nil {
				t.Fatalf("initial stream.Recv: %v", rErr)
			}
			goto streamReady
		case <-time.After(15 * time.Millisecond):
		}
	}
	t.Fatal("timed out waiting for initial telemetry event")

streamReady:
	stopped := make(chan struct{})
	go func() {
		srv.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Server.Stop() hung with active SubscribeTelemetry stream")
	}
}

func TestHardeningDaemonScopeIsolationAndShareSessionRBAC(t *testing.T) {
	ctx := context.Background()
	sockDir, err := os.MkdirTemp("", "vx-sc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "scope.sock")

	// Caller authenticated for tenant-b/finops talking to a daemon hosting tenant-a/secops.
	otherMapping, err := transport.CurrentLocalPeerMapping("bob", "tenant-b", "finops", kernel.RoleSecurityAdmin, []string{"tenant-b"})
	if err != nil {
		t.Fatal(err)
	}
	backend := &mockBackend{
		cfg: config.VerticalConfig{TenantID: "tenant-a", VerticalID: "secops"},
	}
	srv, err := transport.NewServer(backend, transport.ServerConfig{
		Transport:    config.TransportConfig{UDS: config.UDSConfig{Enabled: true, SocketPath: sockPath, FileMode: 0o600}},
		PeerMappings: []transport.PeerCredMapping{otherMapping},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	conn, err := grpc.NewClient("passthrough:///unix",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	cfgCli := vraxterv1.NewConfigServiceClient(conn)
	if _, err := cfgCli.GetConfig(ctx, &vraxterv1.GetConfigRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant GetConfig must return PermissionDenied, got %v", err)
	}
	if _, err := cfgCli.GetHealth(ctx, &vraxterv1.GetHealthRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant GetHealth must return PermissionDenied, got %v", err)
	}
	audCli := vraxterv1.NewAuditServiceClient(conn)
	if _, err := audCli.VerifyChain(ctx, &vraxterv1.VerifyChainRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("cross-tenant VerifyChain must return PermissionDenied, got %v", err)
	}

	// Verify ShareSession gRPC handler strips client-supplied TargetGlobalRole!
	sessCli := vraxterv1.NewSessionServiceClient(conn)
	_, _ = sessCli.ShareSession(ctx, &vraxterv1.ShareSessionRequest{
		TenantId:         "tenant-b",
		VerticalId:       "finops",
		SessionId:        "sess-1",
		TargetPrincipal:  "carol",
		TargetGlobalRole: "operator",
		AccessLevel:      "collaborator",
	})
	backend.mu.Lock()
	gotRole := backend.lastShareInput.TargetGlobalRole
	backend.mu.Unlock()
	if gotRole != "" {
		t.Fatalf("ShareSession gRPC must ignore client TargetGlobalRole, got %q", gotRole)
	}
}
