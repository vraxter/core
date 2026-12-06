package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/vraxter/core/pkg/kernel"
)

const (
	decisionSchemaURI  = "vraxter://local/decision_schema.json"
	decisionSchemaName = "vraxter_decision"
)

type offlineSchemaLoader struct{}

func (offlineSchemaLoader) Load(url string) (any, error) {
	return nil, kernel.WrapError(kernel.ErrAirgapViolation, "offlineSchemaLoader.Load", "external schema $ref forbidden: "+url)
}

// DecisionJSONSchema returns the strict Draft-07 JSON Schema enforced both in
// provider Guided Decoding / Native Tool Calling and locally in StrictSchemaValidator.
func DecisionJSONSchema() map[string]any {
	return buildDecisionJSONSchema(false, false)
}

// DecisionJSONSchemaFor selects the strictest schema applicable to req:
//   - Synthesis calls enforce proposals maxItems=0 + required assistant_message so
//     guided decoders cannot emit unauthorized proposals during synthesis.
//   - Interactive conversational turns require both proposals and assistant_message,
//     plus a non-empty human-readable rationale on every planned step.
//   - Autonomous OODA slow-path calls use the baseline DecisionJSONSchema.
func DecisionJSONSchemaFor(req kernel.CognitiveRequest) map[string]any {
	if len(req.SynthesisResults) > 0 && len(req.AvailableTargets) == 0 {
		return buildDecisionJSONSchema(true, true)
	}
	if req.Event.Kind == "converse_message" {
		return buildDecisionJSONSchema(false, true)
	}
	return DecisionJSONSchema()
}

func buildDecisionJSONSchema(forbidProposals, interactive bool) map[string]any {
	requiredTop := []string{"proposals"}
	assistantProp := map[string]any{
		"type":      "string",
		"maxLength": 8192,
	}
	if interactive {
		requiredTop = []string{"proposals", "assistant_message"}
		assistantProp["minLength"] = 1
	}

	requiredProposal := []string{"action_kind", "target", "parameters"}
	rationaleProp := map[string]any{
		"type":      "string",
		"maxLength": 512,
	}
	if interactive && !forbidProposals {
		requiredProposal = []string{"action_kind", "target", "parameters", "rationale"}
		rationaleProp["minLength"] = 1
	}

	maxItems := 16
	if forbidProposals {
		maxItems = 0
	}

	return map[string]any{
		"$schema":              "http://json-schema.org/draft-07/schema#",
		"type":                 "object",
		"additionalProperties": false,
		"required":             requiredTop,
		"properties": map[string]any{
			"proposals": map[string]any{
				"type":     "array",
				"maxItems": maxItems,
				"items": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             requiredProposal,
					"properties": map[string]any{
						"action_kind": map[string]any{
							"type": "string",
							"enum": []string{string(kernel.ActionKindWASMSkill), string(kernel.ActionKindNativeActuator)},
						},
						"target": map[string]any{
							"type":      "string",
							"minLength": 1,
							"maxLength": 128,
						},
						"parameters": map[string]any{
							"type": "object",
						},
						"secret_refs": map[string]any{
							"type": "array",
							"items": map[string]any{
								"type":      "string",
								"minLength": 1,
								"maxLength": 128,
							},
						},
						"rationale": rationaleProp,
					},
				},
			},
			"assistant_message": assistantProp,
			"requires_synthesis": map[string]any{
				"type": "boolean",
			},
			"artifacts": map[string]any{
				"type":     "array",
				"maxItems": 8,
				"items": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []string{"filename", "media_type", "content"},
					"properties": map[string]any{
						"filename":    map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
						"media_type":  map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
						"content":     map[string]any{"type": "string"},
						"description": map[string]any{"type": "string", "maxLength": 512},
					},
				},
			},
		},
	}
}

type rawDecisionEnvelope struct {
	Proposals         []rawProposalItem     `json:"proposals"`
	Artifacts         []kernel.ArtifactSpec `json:"artifacts,omitempty"`
	AssistantMessage  string                `json:"assistant_message,omitempty"`
	RequiresSynthesis bool                  `json:"requires_synthesis,omitempty"`
}

// ParsedDecision carries validated ActionProposals plus optional conversational
// assistant_message, requires_synthesis, and typed artifacts from the cognitive plane.
type ParsedDecision struct {
	Proposals         []kernel.ActionProposal
	Artifacts         []kernel.ArtifactSpec
	AssistantMessage  string
	RequiresSynthesis bool
}

type rawProposalItem struct {
	ActionKind kernel.ActionKind `json:"action_kind"`
	Target     string            `json:"target"`
	Parameters json.RawMessage   `json:"parameters"`
	SecretRefs []string          `json:"secret_refs,omitempty"`
	Rationale  string            `json:"rationale,omitempty"`
}

// StrictSchemaValidator validates raw cognitive JSON outputs strictly offline
// against the strictest DecisionJSONSchemaFor(req) and cross-checks every
// proposal against the request's advertised AvailableTargets and parameter schemas.
type StrictSchemaValidator struct {
	schema            *jsonschema.Schema
	interactiveSchema *jsonschema.Schema
	synthesisSchema   *jsonschema.Schema
}

// NewStrictSchemaValidator compiles baseline, interactive, and synthesis
// (proposals maxItems=0) DecisionJSONSchemas strictly offline.
func NewStrictSchemaValidator() (*StrictSchemaValidator, error) {
	compileMap := func(m map[string]any) (*jsonschema.Schema, error) {
		raw, err := json.Marshal(m)
		if err != nil {
			return nil, kernel.WrapError(kernel.ErrSchemaViolation, "NewStrictSchemaValidator", "marshal decision schema failed")
		}
		return compileOfflineSchema(raw)
	}
	base, err := compileMap(buildDecisionJSONSchema(false, false))
	if err != nil {
		return nil, err
	}
	inter, err := compileMap(buildDecisionJSONSchema(false, true))
	if err != nil {
		return nil, err
	}
	synth, err := compileMap(buildDecisionJSONSchema(true, true))
	if err != nil {
		return nil, err
	}
	return &StrictSchemaValidator{
		schema:            base,
		interactiveSchema: inter,
		synthesisSchema:   synth,
	}, nil
}

func (v *StrictSchemaValidator) schemaFor(req kernel.CognitiveRequest) *jsonschema.Schema {
	if len(req.SynthesisResults) > 0 && len(req.AvailableTargets) == 0 && v.synthesisSchema != nil {
		return v.synthesisSchema
	}
	if req.Event.Kind == "converse_message" && v.interactiveSchema != nil {
		return v.interactiveSchema
	}
	return v.schema
}

// ParseAndValidate strictly parses rawJSON and returns validated ActionProposals.
func (v *StrictSchemaValidator) ParseAndValidate(rawJSON []byte, req kernel.CognitiveRequest) ([]kernel.ActionProposal, error) {
	parsed, err := v.ParseAndValidateDecision(rawJSON, req)
	if err != nil {
		return nil, err
	}
	return parsed.Proposals, nil
}

// ParseAndValidateDecision strictly parses rawJSON (rejecting prose, unknown
// fields, trailing tokens, prompt-injected targets, undeclared secret_refs, and
// invalid parameters) and returns proposals alongside assistant_message and requires_synthesis.
func (v *StrictSchemaValidator) ParseAndValidateDecision(rawJSON []byte, req kernel.CognitiveRequest) (ParsedDecision, error) {
	trimmed := bytes.TrimSpace(rawJSON)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return ParsedDecision{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "StrictSchemaValidator", "cognitive output is not strict JSON")
	}

	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(trimmed))
	if err != nil {
		return ParsedDecision{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "StrictSchemaValidator", "failed decoding JSON output")
	}
	if err := v.schemaFor(req).Validate(inst); err != nil {
		return ParsedDecision{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "StrictSchemaValidator", "schema violation: "+err.Error())
	}

	var env rawDecisionEnvelope
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return ParsedDecision{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "StrictSchemaValidator", "strict decode failed: "+err.Error())
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return ParsedDecision{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "StrictSchemaValidator", "trailing non-JSON content rejected")
	}

	targetIndex := make(map[string]kernel.TargetSpec, len(req.AvailableTargets))
	for _, spec := range req.AvailableTargets {
		key := string(spec.ActionKind) + "|" + strings.TrimSpace(spec.Target)
		targetIndex[key] = spec
	}

	tenantID := kernel.NormalizeTenantID(req.TenantID)
	out := make([]kernel.ActionProposal, 0, len(env.Proposals))
	for i, item := range env.Proposals {
		target := strings.TrimSpace(item.Target)
		spec, allowed := targetIndex[string(item.ActionKind)+"|"+target]
		if !allowed {
			return ParsedDecision{}, kernel.WrapError(
				kernel.ErrCognitiveInvalidOutput,
				"StrictSchemaValidator",
				fmt.Sprintf("proposal[%d] references unauthorized target %s/%s", i, item.ActionKind, target),
			)
		}
		for _, ref := range item.SecretRefs {
			if !slices.Contains(spec.SecretRefs, ref) {
				return ParsedDecision{}, kernel.WrapError(
					kernel.ErrCognitiveInvalidOutput,
					"StrictSchemaValidator",
					fmt.Sprintf("proposal[%d] references undeclared secret_ref %q", i, ref),
				)
			}
		}
		if len(spec.ParametersSchema) > 0 {
			if err := validateAgainstOfflineSchema(spec.ParametersSchema, item.Parameters); err != nil {
				return ParsedDecision{}, kernel.WrapError(
					kernel.ErrCognitiveInvalidOutput,
					"StrictSchemaValidator",
					fmt.Sprintf("proposal[%d] parameters violated target schema: %v", i, err),
				)
			}
		}
		propID, err := uuid.NewV7()
		if err != nil {
			return ParsedDecision{}, kernel.WrapError(kernel.ErrCryptoFailure, "StrictSchemaValidator", "UUIDv7 generation failed")
		}
		prop := kernel.ActionProposal{
			ProposalID: propID.String(),
			TenantID:   tenantID,
			VerticalID: req.VerticalID,
			EventID:    req.Event.ID,
			Origin:     kernel.OriginCognitive,
			ActionKind: item.ActionKind,
			Target:     target,
			Parameters: slices.Clone(item.Parameters),
			SecretRefs: slices.Clone(item.SecretRefs),
			Rationale:  strings.TrimSpace(item.Rationale),
		}
		if err := prop.Validate(); err != nil {
			return ParsedDecision{}, kernel.WrapError(kernel.ErrCognitiveInvalidOutput, "StrictSchemaValidator", err.Error())
		}
		out = append(out, prop)
	}
	return ParsedDecision{
		Proposals:         out,
		Artifacts:         slices.Clone(env.Artifacts),
		AssistantMessage:  strings.TrimSpace(env.AssistantMessage),
		RequiresSynthesis: env.RequiresSynthesis,
	}, nil
}

func compileOfflineSchema(raw json.RawMessage) (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrSchemaViolation, "compileOfflineSchema", "invalid JSON schema")
	}
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft7)
	compiler.UseLoader(offlineSchemaLoader{})
	if err := compiler.AddResource(decisionSchemaURI, doc); err != nil {
		return nil, kernel.WrapError(kernel.ErrSchemaViolation, "compileOfflineSchema", err.Error())
	}
	compiled, err := compiler.Compile(decisionSchemaURI)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrSchemaViolation, "compileOfflineSchema", err.Error())
	}
	return compiled, nil
}

func validateAgainstOfflineSchema(schemaRaw, payloadRaw json.RawMessage) error {
	compiled, err := compileOfflineSchema(schemaRaw)
	if err != nil {
		return err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(payloadRaw))
	if err != nil {
		return err
	}
	return compiled.Validate(inst)
}
