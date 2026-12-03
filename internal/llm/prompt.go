package llm

import (
	"encoding/json"
	"strings"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	maxInteractiveHistoryTurns = 8
	maxSynthesisHistoryTurns   = 6
)

const (
	systemPromptInteractive = "You are Vraxter, a deterministic sovereign security operations assistant operating inside a Zero-Egress Execution Trust Kernel. " +
		"Emit ONLY valid JSON conforming strictly to the vraxter_decision schema (always include \"proposals\" and \"assistant_message\"). " +
		"RULES: " +
		"(1) CONVERSATION & Q&A (DEFAULT): If the operator's CURRENT message is a greeting, presence check (e.g. \"you there?\", \"hi\"), status question, follow-up question (e.g. \"what happened?\", \"why did it fail?\"), explanation request, or does NOT explicitly ask to execute an action/skill right now, you MUST emit \"proposals\": [], \"requires_synthesis\": false, and answer clearly, accurately, and concisely in \"assistant_message\" using ONLY facts from the conversation history and kernel context. NEVER re-run or propose a skill just because it appeared in earlier turns. " +
		"(2) EXPLICIT SKILL EXECUTION: Emit non-empty \"proposals\" ONLY when the operator's CURRENT message explicitly asks to run, audit, probe, scan, check, or remediate something covered by available_targets. Use the exact action_kind and target from available_targets, fill parameters strictly per input_schema, write a clear human-readable \"rationale\" explaining what the step will do and on which target, set \"requires_synthesis\": true for read-only audits, and briefly summarize the plan in \"assistant_message\". " +
		"(3) TRUST KERNEL INVARIANTS: Never claim an action was run or initiated when \"proposals\" is empty. Only reference targets explicitly listed in available_targets; never invent targets or parameters outside input_schema. Always omit \"secret_refs\" (or set []) unless the target explicitly lists allowed secret_refs."

	systemPromptSynthesis = "You are Vraxter, a deterministic sovereign security operations assistant. " +
		"Emit ONLY valid JSON conforming strictly to the vraxter_decision schema with \"proposals\": [] and a clear, accurate, factual \"assistant_message\". " +
		"Summarize the real execution outputs in synthesis_results concisely, addressing the operator's request. Never invent facts not present in synthesis_results."

	systemPromptAutonomous = "You are a deterministic Vraxter security decision and synthesis module. Emit ONLY valid JSON conforming strictly to the vraxter_decision schema. " +
		"RULES: (1) If synthesis_results is NOT present and the event requires an action covered by available_targets, emit concrete items in proposals using the exact action_kind and target from available_targets, filling parameters strictly according to input_schema, with a concise rationale. " +
		"(2) If no action is needed, emit proposals=[] and explain briefly in assistant_message. " +
		"(3) Only use targets explicitly listed in available_targets; never invent targets or parameters outside input_schema, and always set secret_refs=[] (or omit it) unless the target explicitly lists allowed_secret_refs."
)

func isInteractiveEvent(kind string) bool {
	return kind == "converse_message" || kind == "plan_approved"
}

func buildStructuredMessages(req kernel.CognitiveRequest) ([]chatMessage, error) {
	if len(req.SynthesisResults) > 0 && isInteractiveEvent(req.Event.Kind) {
		return buildSynthesisMessages(req)
	}
	if req.Event.Kind == "converse_message" {
		return buildInteractiveMessages(req)
	}
	return buildAutonomousMessages(req)
}

func buildInteractiveMessages(req kernel.CognitiveRequest) ([]chatMessage, error) {
	opMsg := extractOperatorMessage(req.Event.Payload)
	historyMsgs := parseBoundedHistory(req.SessionHistory, maxInteractiveHistoryTurns, opMsg)

	ctxPayload := map[string]any{
		"tenant_id":         kernel.NormalizeTenantID(req.TenantID),
		"vertical_id":       req.VerticalID,
		"available_targets": req.AvailableTargets,
	}
	if len(req.Specialists) > 0 {
		ctxPayload["specialists"] = req.Specialists
	}
	if len(req.RelevantPlaybooks) > 0 {
		ctxPayload["relevant_playbooks"] = req.RelevantPlaybooks
	}
	if hasSnapshotData(req.Snapshot) {
		ctxPayload["state_snapshot"] = req.Snapshot
	}
	if strings.TrimSpace(req.ModelProfileOverride) != "" {
		ctxPayload["model_profile_override"] = strings.TrimSpace(req.ModelProfileOverride)
	}
	encodedCtx, err := json.Marshal(ctxPayload)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "buildInteractiveMessages", "failed to marshal kernel context")
	}

	userContent := "OPERATOR MESSAGE:\n" + opMsg + "\n\nKERNEL CONTEXT (read-only JSON):\n" + string(encodedCtx)
	msgs := make([]chatMessage, 0, 2+len(historyMsgs))
	msgs = append(msgs, chatMessage{Role: "system", Content: systemPromptInteractive})
	msgs = append(msgs, historyMsgs...)
	msgs = append(msgs, chatMessage{Role: "user", Content: userContent})
	return collapseAdjacentRoles(msgs), nil
}

func buildSynthesisMessages(req kernel.CognitiveRequest) ([]chatMessage, error) {
	historyMsgs := parseBoundedHistory(req.SessionHistory, maxSynthesisHistoryTurns, "")
	payload := map[string]any{
		"tenant_id":         kernel.NormalizeTenantID(req.TenantID),
		"vertical_id":       req.VerticalID,
		"synthesis_results": req.SynthesisResults,
	}
	if opMsg := extractOperatorMessage(req.Event.Payload); opMsg != "" {
		payload["operator_request"] = opMsg
	}
	if strings.TrimSpace(req.SessionID) != "" {
		payload["session_id"] = strings.TrimSpace(req.SessionID)
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "buildSynthesisMessages", "failed to marshal synthesis payload")
	}
	msgs := make([]chatMessage, 0, 2+len(historyMsgs))
	msgs = append(msgs, chatMessage{Role: "system", Content: systemPromptSynthesis})
	msgs = append(msgs, historyMsgs...)
	msgs = append(msgs, chatMessage{Role: "user", Content: "SYNTHESIS INPUT (JSON):\n" + string(encoded)})
	return collapseAdjacentRoles(msgs), nil
}

func buildAutonomousMessages(req kernel.CognitiveRequest) ([]chatMessage, error) {
	payload := map[string]any{
		"tenant_id":         kernel.NormalizeTenantID(req.TenantID),
		"vertical_id":       req.VerticalID,
		"event":             req.Event,
		"state_snapshot":    req.Snapshot,
		"fast_path_summary": req.FastPathSummary,
		"available_targets": req.AvailableTargets,
	}
	if strings.TrimSpace(req.SessionID) != "" {
		payload["session_id"] = strings.TrimSpace(req.SessionID)
	}
	if len(req.SessionHistory) > 0 {
		payload["session_history"] = req.SessionHistory
	}
	if len(req.Specialists) > 0 {
		payload["specialists"] = req.Specialists
	}
	if len(req.RelevantPlaybooks) > 0 {
		payload["relevant_playbooks"] = req.RelevantPlaybooks
	}
	if strings.TrimSpace(req.ModelProfileOverride) != "" {
		payload["model_profile_override"] = strings.TrimSpace(req.ModelProfileOverride)
	}
	if len(req.SynthesisResults) > 0 {
		payload["synthesis_results"] = req.SynthesisResults
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrInvalidInput, "buildAutonomousMessages", "failed to marshal cognitive request")
	}
	return []chatMessage{
		{Role: "system", Content: systemPromptAutonomous},
		{Role: "user", Content: string(encoded)},
	}, nil
}

func extractOperatorMessage(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var obj struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil && strings.TrimSpace(obj.Message) != "" {
		return strings.TrimSpace(obj.Message)
	}
	return strings.TrimSpace(string(raw))
}

func hasSnapshotData(snap kernel.StateSnapshot) bool {
	return len(snap.Entities) > 0 || len(snap.RecentEventIDs) > 0 || len(snap.Counters) > 0
}

// parseBoundedHistory converts attributed turns "[principal (kind)]: content" into
// bounded multi-turn user/assistant chat messages, omitting a trailing duplicate
// of the current operator message so it is sent once with fresh kernel context.
func parseBoundedHistory(raw []string, maxTurns int, currentOpMsg string) []chatMessage {
	if len(raw) == 0 || maxTurns <= 0 {
		return nil
	}
	trimmed := raw
	if currentOpMsg != "" {
		lastRole, lastContent := parseAttributedTurn(trimmed[len(trimmed)-1])
		if lastRole == "user" && strings.TrimSpace(lastContent) == strings.TrimSpace(currentOpMsg) {
			trimmed = trimmed[:len(trimmed)-1]
		}
	}
	if len(trimmed) == 0 {
		return nil
	}
	if len(trimmed) > maxTurns {
		trimmed = trimmed[len(trimmed)-maxTurns:]
	}
	out := make([]chatMessage, 0, len(trimmed))
	for _, entry := range trimmed {
		role, content := parseAttributedTurn(entry)
		if strings.TrimSpace(content) == "" {
			continue
		}
		out = append(out, chatMessage{Role: role, Content: content})
	}
	// Ensure conversation history starts on a user turn (required by Anthropic/Gemini).
	for len(out) > 0 && out[0].Role != "user" {
		out = out[1:]
	}
	return out
}

func parseAttributedTurn(entry string) (role, content string) {
	s := strings.TrimSpace(entry)
	if strings.HasPrefix(s, "[") {
		if idx := strings.Index(s, "]: "); idx > 0 {
			header := strings.ToLower(s[1:idx])
			body := strings.TrimSpace(s[idx+3:])
			if strings.Contains(header, "(assistant)") {
				return "assistant", body
			}
			return "user", body
		}
	}
	return "user", s
}

// collapseAdjacentRoles merges consecutive non-system messages with the same role
// so strict alternating-role providers (Anthropic, Gemini) never reject the request.
func collapseAdjacentRoles(msgs []chatMessage) []chatMessage {
	if len(msgs) <= 2 {
		return msgs
	}
	out := make([]chatMessage, 0, len(msgs))
	for _, m := range msgs {
		if len(out) > 0 && m.Role != "system" && out[len(out)-1].Role == m.Role {
			out[len(out)-1].Content += "\n\n" + m.Content
			continue
		}
		out = append(out, m)
	}
	return out
}
