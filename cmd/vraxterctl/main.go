// Command vraxterctl is a disposable, zero-internal diagnostic CLI communicating
// strictly over gRPC (pkg/api/v1) via UDS or TCP mTLS 1.3.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

type connOpts struct {
	uds, addr, cert, key, ca, serverName, tenant, vertical string
	timeout                                                time.Duration
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "vraxterctl error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("vraxterctl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opt connOpts
	fs.StringVar(&opt.uds, "uds", "", "Unix domain socket path")
	fs.StringVar(&opt.addr, "addr", "", "TCP mTLS address (host:port)")
	fs.StringVar(&opt.cert, "cert", "", "Client mTLS certificate PEM")
	fs.StringVar(&opt.key, "key", "", "Client mTLS private key PEM")
	fs.StringVar(&opt.ca, "ca", "", "Server CA certificate PEM")
	fs.StringVar(&opt.serverName, "server-name", "localhost", "TLS server name")
	fs.StringVar(&opt.tenant, "tenant", "default", "Tenant ID")
	fs.StringVar(&opt.vertical, "vertical", "", "Vertical ID")
	fs.DurationVar(&opt.timeout, "timeout", 10*time.Second, "RPC timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rem := fs.Args()
	if len(rem) == 0 {
		return errors.New("usage: vraxterctl [flags] <health | event emit | telemetry tail | approval list|resolve | audit verify | session ...>")
	}
	conn, err := dialGRPC(opt)
	if err != nil {
		return err
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), opt.timeout)
	defer cancel()

	switch rem[0] {
	case "health":
		resp, err := vraxterv1.NewConfigServiceClient(conn).GetHealth(ctx, &vraxterv1.GetHealthRequest{TenantId: opt.tenant, VerticalId: opt.vertical})
		return printJSON(stdout, resp, err)
	case "event":
		return runEvent(ctx, conn, opt, rem[1:], stdout, stderr)
	case "telemetry":
		return runTelemetry(ctx, conn, opt, rem[1:], stdout, stderr)
	case "approval":
		return runApproval(ctx, conn, opt, rem[1:], stdout, stderr)
	case "audit":
		return runAudit(ctx, conn, opt, rem[1:], stdout)
	case "session":
		return runSession(ctx, conn, opt, rem[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown command %q", rem[0])
	}
}

func dialGRPC(opt connOpts) (*grpc.ClientConn, error) {
	if strings.TrimSpace(opt.uds) != "" {
		return grpc.NewClient("passthrough:///unix",
			grpc.WithTransportCredentials(insecure.NewCredentials()),
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", opt.uds)
			}),
		)
	}
	if strings.TrimSpace(opt.addr) == "" {
		return nil, errors.New("either --uds or --addr must be specified")
	}
	cert, err := tls.LoadX509KeyPair(opt.cert, opt.key)
	if err != nil {
		return nil, fmt.Errorf("load client keypair: %w", err)
	}
	caPEM, err := os.ReadFile(opt.ca)
	if err != nil {
		return nil, fmt.Errorf("read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid CA PEM")
	}
	creds := credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: opt.serverName,
		Certificates: []tls.Certificate{cert}, RootCAs: pool,
	})
	return grpc.NewClient(opt.addr, grpc.WithTransportCredentials(creds))
}

func runEvent(ctx context.Context, conn *grpc.ClientConn, opt connOpts, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "emit" {
		return errors.New("usage: event emit --source S --kind K --payload JSON [--sync]")
	}
	fs := flag.NewFlagSet("event emit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var src, kind, payload string
	var syncMode bool
	fs.StringVar(&src, "source", "vraxterctl", "Event source")
	fs.StringVar(&kind, "kind", "", "Event kind")
	fs.StringVar(&payload, "payload", "{}", "JSON payload")
	fs.BoolVar(&syncMode, "sync", true, "Synchronous fast-path execution")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	resp, err := vraxterv1.NewEventServiceClient(conn).IngestEvent(ctx, &vraxterv1.IngestEventRequest{
		Sync: syncMode,
		Event: &vraxterv1.Event{
			TenantId: opt.tenant, VerticalId: opt.vertical, Source: src, Kind: kind,
			TimestampUnixNs: time.Now().UTC().UnixNano(), PayloadJson: []byte(payload),
		},
	})
	return printJSON(stdout, resp, err)
}

func runTelemetry(ctx context.Context, conn *grpc.ClientConn, opt connOpts, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "tail" {
		return errors.New("usage: telemetry tail [--limit N]")
	}
	fs := flag.NewFlagSet("telemetry tail", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var limit int
	fs.IntVar(&limit, "limit", 0, "Stop after N events (0 = stream until timeout)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	stream, err := vraxterv1.NewEventServiceClient(conn).SubscribeTelemetry(ctx, &vraxterv1.SubscribeTelemetryRequest{
		TenantId: opt.tenant, VerticalId: opt.vertical,
	})
	if err != nil {
		return err
	}
	for count := 0; limit == 0 || count < limit; count++ {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) || errors.Is(ctx.Err(), context.DeadlineExceeded) || status.Code(err) == codes.DeadlineExceeded {
			return nil
		}
		if err != nil {
			return err
		}
		if err := printJSON(stdout, msg.GetEvent(), nil); err != nil {
			return err
		}
	}
	return nil
}

func runApproval(ctx context.Context, conn *grpc.ClientConn, opt connOpts, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: approval <list|resolve>")
	}
	cli := vraxterv1.NewApprovalServiceClient(conn)
	switch args[0] {
	case "list":
		resp, err := cli.ListPending(ctx, &vraxterv1.ListPendingRequest{TenantId: opt.tenant, VerticalId: opt.vertical})
		return printJSON(stdout, resp, err)
	case "resolve":
		fs := flag.NewFlagSet("approval resolve", flag.ContinueOnError)
		fs.SetOutput(stderr)
		var id, nonce, decision, reason string
		fs.StringVar(&id, "id", "", "Approval ticket ID")
		fs.StringVar(&nonce, "nonce", "", "Single-use nonce")
		fs.StringVar(&decision, "decision", "approve", "approve or reject")
		fs.StringVar(&reason, "reason", "resolved via vraxterctl", "Audit rationale")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		resp, err := cli.ResolveApproval(ctx, &vraxterv1.ResolveApprovalRequest{
			TenantId: opt.tenant, VerticalId: opt.vertical,
			ApprovalId: id, Nonce: nonce, Decision: decision, Reason: reason,
		})
		return printJSON(stdout, resp, err)
	default:
		return fmt.Errorf("unknown approval subcommand %q", args[0])
	}
}

func runAudit(ctx context.Context, conn *grpc.ClientConn, opt connOpts, args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "verify" {
		return errors.New("usage: audit verify")
	}
	resp, err := vraxterv1.NewAuditServiceClient(conn).VerifyChain(ctx, &vraxterv1.VerifyChainRequest{
		TenantId: opt.tenant, VerticalId: opt.vertical,
	})
	return printJSON(stdout, resp, err)
}

func printJSON(w io.Writer, v any, err error) error {
	if err != nil {
		return err
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
