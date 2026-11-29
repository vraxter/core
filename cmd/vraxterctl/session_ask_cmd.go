package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	vraxterv1 "github.com/vraxter/core/pkg/api/v1"
)

type progressStream interface {
	Recv() (*vraxterv1.ConverseProgressEvent, error)
}

func runSessionAsk(ctx context.Context, cli vraxterv1.SessionServiceClient, opt connOpts, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("session ask", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var sessionID, planMode, modelOverride string
	fs.StringVar(&sessionID, "session", "", "Existing session ID (empty creates a new session)")
	fs.StringVar(&planMode, "plan-mode", "auto", "Plan confirmation mode: auto|plan_first|smart")
	fs.StringVar(&modelOverride, "model-profile", "", "Optional cognitive model profile override")
	if err := fs.Parse(args); err != nil {
		return err
	}
	message := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if message == "" {
		return errors.New("usage: session ask [--session ID] [--plan-mode auto|plan_first|smart] \"message\"")
	}
	stream, err := cli.ConverseStream(ctx, &vraxterv1.ConverseRequest{
		TenantId:             opt.tenant,
		VerticalId:           opt.vertical,
		SessionId:            sessionID,
		Message:              message,
		ModelProfileOverride: modelOverride,
		PlanMode:             planMode,
	})
	if err != nil {
		return err
	}
	return consumeProgressStream(stream, stdout, stderr)
}

func runSessionResolvePlan(ctx context.Context, cli vraxterv1.SessionServiceClient, opt connOpts, args []string, approved bool, stdout, stderr io.Writer) error {
	name := "session plan-reject"
	if approved {
		name = "session plan-approve"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var sessionID, planID string
	fs.StringVar(&sessionID, "session", "", "Session ID")
	fs.StringVar(&planID, "plan", "", "Execution plan ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pos := fs.Args()
	if sessionID == "" && len(pos) > 0 {
		sessionID = pos[0]
	}
	if planID == "" && len(pos) > 1 {
		planID = pos[1]
	}
	if sessionID == "" || planID == "" {
		return fmt.Errorf("usage: %s <session_id> <plan_id>", name)
	}
	stream, err := cli.ResolvePlan(ctx, &vraxterv1.ResolvePlanRequest{
		TenantId:   opt.tenant,
		VerticalId: opt.vertical,
		SessionId:  sessionID,
		PlanId:     planID,
		Approved:   approved,
	})
	if err != nil {
		return err
	}
	return consumeProgressStream(stream, stdout, stderr)
}

func consumeProgressStream(stream progressStream, stdout, stderr io.Writer) error {
	var finalResp *vraxterv1.ConverseResponse
	for {
		ev, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if ev.GetStepIndex() > 0 {
			fmt.Fprintf(stderr, "[%s] (%d/%d) %s: %s (%dms)\n",
				ev.GetStage(), ev.GetStepIndex(), ev.GetTotalSteps(), ev.GetTarget(), ev.GetDetail(), ev.GetDurationMs())
		} else {
			fmt.Fprintf(stderr, "[%s] %s\n", ev.GetStage(), ev.GetDetail())
		}
		if ev.GetStage() == "awaiting_plan_approval" && ev.GetPlan() != nil {
			printPlanTable(stderr, ev.GetPlan())
		}
		if ev.GetFinalResponse() != nil {
			finalResp = ev.GetFinalResponse()
		}
	}
	if finalResp == nil {
		return nil
	}
	return printJSON(stdout, finalResp, nil)
}

func printPlanTable(w io.Writer, plan *vraxterv1.ExecutionPlan) {
	fmt.Fprintf(w, "\nExecution Plan %s (hash=%s status=%s):\n", plan.GetPlanId(), plan.GetPlanHash(), plan.GetStatus())
	fmt.Fprintf(w, "  %-4s %-16s %-24s %-6s %s\n", "STEP", "KIND", "TARGET", "HITL", "RATIONALE")
	for _, st := range plan.GetSteps() {
		fmt.Fprintf(w, "  %-4d %-16s %-24s %-6v %s\n",
			st.GetStepIndex(), st.GetKind(), st.GetTarget(), st.GetRequiresHitl(), st.GetRationale())
	}
	fmt.Fprintf(w, "Approve: vraxterctl session plan-approve %s %s\n", plan.GetSessionId(), plan.GetPlanId())
	fmt.Fprintf(w, "Reject:  vraxterctl session plan-reject %s %s\n\n", plan.GetSessionId(), plan.GetPlanId())
}
