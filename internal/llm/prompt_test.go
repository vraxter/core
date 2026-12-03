package llm

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/vraxter/core/pkg/kernel"
)

func TestBuildInteractiveAndSynthesisMessagesAndSchemas(t *testing.T) {
	req := kernel.CognitiveRequest{
		TenantID:   "default",
		VerticalID: "vraxter-sentinel",
		SessionID:  "sess-1",
		Event: kernel.Event{
			ID:      "evt-2",
			Kind:    "converse_message",
			Payload: json.RawMessage(`{"message":"What happened?","turn_seq":3}`),
		},
		SessionHistory: []string{
			"[local-admin (user)]: Audit TLS on 127.0.0.1:8443",
			"[assistant (assistant)]: The TLS probe failed because the port was unreachable.",
			"[local-admin (user)]: What happened?",
		},
		AvailableTargets: []kernel.TargetSpec{
			{
				ActionKind:  kernel.ActionKindWASMSkill,
				Target:      "tls-cert-audit",
				Description: "Audit TLS certificates",
			},
		},
	}

	msgs, err := buildStructuredMessages(req)
	if err != nil {
		t.Fatalf("buildStructuredMessages interactive: %v", err)
	}
	// system + user(turn1) + assistant(turn1) + user(current)
	if len(msgs) != 4 {
		t.Fatalf("expected 4 multi-turn messages, got %d: %+v", len(msgs), msgs)
	}
	if msgs[0].Role != "system" || !strings.Contains(msgs[0].Content, "CONVERSATION & Q&A") {
		t.Fatalf("unexpected interactive system prompt: %q", msgs[0].Content)
	}
	if msgs[1].Role != "user" || msgs[2].Role != "assistant" || msgs[3].Role != "user" {
		t.Fatalf("unexpected role sequence: %s, %s, %s", msgs[1].Role, msgs[2].Role, msgs[3].Role)
	}
	if !strings.Contains(msgs[3].Content, "OPERATOR MESSAGE:\nWhat happened?") {
		t.Fatalf("current operator message not highlighted: %q", msgs[3].Content)
	}

	intSchema := DecisionJSONSchemaFor(req)
	reqTop, _ := intSchema["required"].([]string)
	if !slices.Contains(reqTop, "proposals") || !slices.Contains(reqTop, "assistant_message") {
		t.Fatalf("interactive schema must require proposals and assistant_message, got %v", reqTop)
	}
	propsMap := intSchema["properties"].(map[string]any)["proposals"].(map[string]any)
	itemReq, _ := propsMap["items"].(map[string]any)["required"].([]string)
	if !slices.Contains(itemReq, "rationale") {
		t.Fatalf("interactive proposal items must require rationale, got %v", itemReq)
	}

	// Synthesis mode (AvailableTargets empty, as in ConverseEngine synthesis) must grammatically lock proposals maxItems=0!
	synthReq := req
	synthReq.AvailableTargets = nil
	synthReq.Event.Kind = "plan_approved"
	synthReq.SynthesisResults = []kernel.ActionResult{
		{ProposalID: "p-1", Status: kernel.ActionStatusSucceeded, Output: json.RawMessage(`{"overall_severity":"FAIL"}`)},
	}
	synthMsgs, err := buildStructuredMessages(synthReq)
	if err != nil {
		t.Fatalf("buildStructuredMessages synthesis: %v", err)
	}
	if synthMsgs[0].Role != "system" || !strings.Contains(synthMsgs[0].Content, `"proposals": []`) {
		t.Fatalf("unexpected synthesis system prompt: %q", synthMsgs[0].Content)
	}
	synthSchema := DecisionJSONSchemaFor(synthReq)
	synthProps := synthSchema["properties"].(map[string]any)["proposals"].(map[string]any)
	if maxItems, ok := synthProps["maxItems"].(int); !ok || maxItems != 0 {
		t.Fatalf("synthesis schema must enforce proposals maxItems=0, got %#v", synthProps["maxItems"])
	}

	// Autonomous OODA slow-path keeps baseline schema.
	autoReq := kernel.CognitiveRequest{
		TenantID:   "acme",
		VerticalID: "sentinel",
		Event:      kernel.Event{ID: "evt-3", Kind: "process_exec", Payload: json.RawMessage(`{"pid":99}`)},
	}
	autoSchema := DecisionJSONSchemaFor(autoReq)
	autoTop, _ := autoSchema["required"].([]string)
	if len(autoTop) != 1 || autoTop[0] != "proposals" {
		t.Fatalf("autonomous schema should keep baseline required=[proposals], got %v", autoTop)
	}
}
