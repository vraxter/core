package workflow

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/vraxter/core/internal/sandbox"
	"github.com/vraxter/core/pkg/kernel"
)

// ResolveNodeInput builds the concrete JSON payload for spec by merging
// StaticInput with every explicit typed FieldMapping from upstream outputs,
// then strictly validates the resulting payload against inputSchema (Draft-07)
// BEFORE the action ever enters PolicyGate.
func ResolveNodeInput(
	spec kernel.WorkflowNodeSpec,
	states map[string]kernel.WorkflowNodeRecord,
	inputSchema json.RawMessage,
) (json.RawMessage, error) {
	payload := map[string]any{}
	if len(spec.StaticInput) > 0 {
		if err := json.Unmarshal(spec.StaticInput, &payload); err != nil {
			return nil, kernel.WrapError(kernel.ErrMappingFailed, "ResolveNodeInput", fmt.Sprintf("node %q static_input must be a JSON object: %v", spec.NodeID, err))
		}
	}

	for _, m := range spec.Mappings {
		srcRec, ok := states[m.SourceNode]
		if !ok {
			if m.Required {
				return nil, kernel.WrapError(kernel.ErrMappingFailed, "ResolveNodeInput", fmt.Sprintf("node %q missing upstream output for %q", spec.NodeID, m.SourceNode))
			}
			continue
		}
		val, found, err := extractJSONPath(srcRec.Output, m.SourcePath)
		if err != nil {
			return nil, kernel.WrapError(kernel.ErrMappingFailed, "ResolveNodeInput", fmt.Sprintf("node %q mapping %s.%s -> %s: %v", spec.NodeID, m.SourceNode, m.SourcePath, m.TargetField, err))
		}
		if !found {
			if m.Required {
				return nil, kernel.WrapError(kernel.ErrMappingFailed, "ResolveNodeInput", fmt.Sprintf("node %q required mapping path %s.%s not found", spec.NodeID, m.SourceNode, m.SourcePath))
			}
			continue
		}
		if err := setJSONField(payload, m.TargetField, val); err != nil {
			return nil, kernel.WrapError(kernel.ErrMappingFailed, "ResolveNodeInput", fmt.Sprintf("node %q target_field %q: %v", spec.NodeID, m.TargetField, err))
		}
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrMappingFailed, "ResolveNodeInput", err.Error())
	}

	if len(inputSchema) > 0 {
		validator, err := sandbox.CompileOfflineDraft07(inputSchema)
		if err != nil {
			return nil, kernel.WrapError(kernel.ErrContractViolation, "ResolveNodeInput", fmt.Sprintf("node %q invalid input_schema: %v", spec.NodeID, err))
		}
		if err := validator.Validate(raw); err != nil {
			return nil, kernel.WrapError(kernel.ErrContractViolation, "ResolveNodeInput", fmt.Sprintf("node %q mapped input failed input_schema: %v", spec.NodeID, err))
		}
	}
	return json.RawMessage(raw), nil
}

// extractJSONPath navigates a dot-separated path (e.g. "report.findings.0.id"
// or "$" for the entire JSON document) over rawJSON.
func extractJSONPath(rawJSON json.RawMessage, path string) (any, bool, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, false, fmt.Errorf("empty source_path")
	}
	if len(rawJSON) == 0 {
		return nil, false, nil
	}
	var root any
	if err := json.Unmarshal(rawJSON, &root); err != nil {
		return nil, false, fmt.Errorf("upstream output is not valid JSON: %w", err)
	}
	if path == "$" || path == "." {
		return root, true, nil
	}
	path = strings.TrimPrefix(path, "$.")
	cur := root
	for _, seg := range strings.Split(path, ".") {
		if seg == "" {
			return nil, false, fmt.Errorf("empty segment in source_path %q", path)
		}
		switch typed := cur.(type) {
		case map[string]any:
			next, ok := typed[seg]
			if !ok {
				return nil, false, nil
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(seg)
			if err != nil || idx < 0 || idx >= len(typed) {
				return nil, false, nil
			}
			cur = typed[idx]
		default:
			return nil, false, nil
		}
	}
	return cur, true, nil
}

func setJSONField(dst map[string]any, targetPath string, val any) error {
	targetPath = strings.TrimSpace(targetPath)
	if targetPath == "" || targetPath == "$" {
		obj, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("cannot replace root object with non-object value")
		}
		for k, v := range obj {
			dst[k] = v
		}
		return nil
	}
	parts := strings.Split(targetPath, ".")
	cur := dst
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		if seg == "" {
			return fmt.Errorf("empty segment in target_field %q", targetPath)
		}
		next, exists := cur[seg]
		if !exists {
			child := map[string]any{}
			cur[seg] = child
			cur = child
			continue
		}
		child, ok := next.(map[string]any)
		if !ok {
			return fmt.Errorf("cannot descend into non-object field %q", seg)
		}
		cur = child
	}
	last := parts[len(parts)-1]
	if last == "" {
		return fmt.Errorf("empty final segment in target_field %q", targetPath)
	}
	cur[last] = val
	return nil
}
