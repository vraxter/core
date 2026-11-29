package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

func runSession(ctx context.Context, conn *grpc.ClientConn, opt connOpts, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: session <create|list|show|say|ask|plan-approve|plan-reject|share|revoke|close>")
	}
	cli := vraxterv1.NewSessionServiceClient(conn)
	switch args[0] {
	case "create":
		return runSessionCreate(ctx, cli, opt, args[1:], stdout, stderr)
	case "list":
		resp, err := cli.ListSessions(ctx, &vraxterv1.ListSessionsRequest{
			TenantId: opt.tenant, VerticalId: opt.vertical,
		})
		return printJSON(stdout, resp, err)
	case "show":
		return runSessionShow(ctx, cli, opt, args[1:], stdout, stderr)
	case "say":
		return runSessionSay(ctx, cli, opt, args[1:], stdout, stderr)
	case "ask":
		return runSessionAsk(ctx, cli, opt, args[1:], stdout, stderr)
	case "plan-approve":
		return runSessionResolvePlan(ctx, cli, opt, args[1:], true, stdout, stderr)
	case "plan-reject":
		return runSessionResolvePlan(ctx, cli, opt, args[1:], false, stdout, stderr)
	case "share":
		return runSessionShare(ctx, cli, opt, args[1:], stdout, stderr)
	case "revoke":
		return runSessionRevoke(ctx, cli, opt, args[1:], stdout, stderr)
	case "close":
		return runSessionClose(ctx, cli, opt, args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown session subcommand %q", args[0])
	}
}

func runSessionCreate(ctx context.Context, cli vraxterv1.SessionServiceClient, opt connOpts, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("session create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var title, corrID string
	var maxTurns int
	var ttl time.Duration
	fs.StringVar(&title, "title", "", "Session title")
	fs.StringVar(&corrID, "correlation-id", "", "Optional correlation ID")
	fs.IntVar(&maxTurns, "max-turns", 50, "Sliding window maximum turns")
	fs.DurationVar(&ttl, "ttl", 24*time.Hour, "Session TTL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	resp, err := cli.CreateSession(ctx, &vraxterv1.CreateSessionRequest{
		TenantId:      opt.tenant,
		VerticalId:    opt.vertical,
		CorrelationId: corrID,
		Title:         title,
		MaxTurns:      int32(maxTurns),
		TtlNs:         ttl.Nanoseconds(),
	})
	return printJSON(stdout, resp, err)
}

func runSessionShow(ctx context.Context, cli vraxterv1.SessionServiceClient, opt connOpts, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("session show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var id string
	var last int
	fs.StringVar(&id, "id", "", "Session ID")
	fs.IntVar(&last, "last", 50, "Number of recent turns to retrieve")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	resp, err := cli.GetSession(ctx, &vraxterv1.GetSessionRequest{
		TenantId: opt.tenant, VerticalId: opt.vertical, SessionId: id, LastTurns: int32(last),
	})
	return printJSON(stdout, resp, err)
}

func runSessionSay(ctx context.Context, cli vraxterv1.SessionServiceClient, opt connOpts, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("session say", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var id, text, expectedSeqStr string
	var handoff bool
	fs.StringVar(&id, "id", "", "Session ID")
	fs.StringVar(&text, "text", "", "Message content")
	fs.BoolVar(&handoff, "handoff", false, "Mark turn as collaborative handoff")
	fs.StringVar(&expectedSeqStr, "expected-seq", "", "Optional optimistic concurrency sequence number")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if text == "" && fs.NArg() > 0 {
		text = strings.Join(fs.Args(), " ")
	}
	kind := "user"
	if handoff {
		kind = "handoff"
	}
	req := &vraxterv1.AppendTurnRequest{
		TenantId: opt.tenant, VerticalId: opt.vertical,
		SessionId: id, Kind: kind, Content: text,
	}
	if strings.TrimSpace(expectedSeqStr) != "" {
		v, err := strconv.ParseUint(strings.TrimSpace(expectedSeqStr), 10, 64)
		if err != nil {
			return fmt.Errorf("invalid --expected-seq: %w", err)
		}
		req.ExpectedSeq = &v
	}
	resp, err := cli.AppendTurn(ctx, req)
	return printJSON(stdout, resp, err)
}

func runSessionShare(ctx context.Context, cli vraxterv1.SessionServiceClient, opt connOpts, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("session share", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var id, principal, level, targetTenant, targetRole string
	fs.StringVar(&id, "id", "", "Session ID")
	fs.StringVar(&principal, "principal", "", "Target principal ID")
	fs.StringVar(&level, "level", "observer", "Access level: collaborator|observer")
	fs.StringVar(&targetTenant, "target-tenant", "", "Optional target tenant check")
	fs.StringVar(&targetRole, "target-role", "", "Optional target global RBAC role")
	if err := fs.Parse(args); err != nil {
		return err
	}
	resp, err := cli.ShareSession(ctx, &vraxterv1.ShareSessionRequest{
		TenantId:         opt.tenant,
		VerticalId:       opt.vertical,
		SessionId:        id,
		TargetPrincipal:  principal,
		TargetTenantId:   targetTenant,
		TargetGlobalRole: targetRole,
		AccessLevel:      level,
	})
	return printJSON(stdout, resp, err)
}

func runSessionRevoke(ctx context.Context, cli vraxterv1.SessionServiceClient, opt connOpts, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("session revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var id, principal string
	fs.StringVar(&id, "id", "", "Session ID")
	fs.StringVar(&principal, "principal", "", "Principal ID to revoke")
	if err := fs.Parse(args); err != nil {
		return err
	}
	resp, err := cli.RevokeParticipant(ctx, &vraxterv1.RevokeParticipantRequest{
		TenantId: opt.tenant, VerticalId: opt.vertical, SessionId: id, TargetPrincipal: principal,
	})
	return printJSON(stdout, resp, err)
}

func runSessionClose(ctx context.Context, cli vraxterv1.SessionServiceClient, opt connOpts, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("session close", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var id string
	fs.StringVar(&id, "id", "", "Session ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if id == "" && fs.NArg() > 0 {
		id = fs.Arg(0)
	}
	resp, err := cli.CloseSession(ctx, &vraxterv1.CloseSessionRequest{
		TenantId: opt.tenant, VerticalId: opt.vertical, SessionId: id,
	})
	return printJSON(stdout, resp, err)
}
