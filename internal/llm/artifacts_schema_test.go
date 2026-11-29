package llm_test

import (
	"errors"
	"testing"

	"github.com/vraxter/core/internal/llm"
	"github.com/vraxter/core/pkg/kernel"
)

func TestStrictSchemaValidatorArtifactsAcceptanceAndFailClosed(t *testing.T) {
	v, err := llm.NewStrictSchemaValidator()
	if err != nil {
		t.Fatal(err)
	}
	req := kernel.CognitiveRequest{
		TenantID:   "acme",
		VerticalID: "secops",
		Event:      kernel.Event{ID: "ev-1"},
	}

	validJSON := `{
		"assistant_message": "Patch generated",
		"proposals": [],
		"artifacts": [
			{
				"filename": "patch_sg.tf",
				"media_type": "text/x-hcl",
				"content": "resource \"aws_security_group_rule\" \"lock\" {}",
				"description": "Lock down ingress"
			}
		]
	}`
	parsed, err := v.ParseAndValidateDecision([]byte(validJSON), req)
	if err != nil {
		t.Fatalf("valid artifacts payload rejected: %v", err)
	}
	if len(parsed.Artifacts) != 1 || parsed.Artifacts[0].Filename != "patch_sg.tf" || parsed.Artifacts[0].MediaType != "text/x-hcl" {
		t.Fatalf("unexpected parsed artifacts: %+v", parsed.Artifacts)
	}

	// Missing required content or unknown field MUST fail closed.
	for name, bad := range map[string]string{
		"missing_content": `{"proposals":[],"artifacts":[{"filename":"a.tf","media_type":"text/plain"}]}`,
		"extra_field":     `{"proposals":[],"artifacts":[{"filename":"a.tf","media_type":"text/plain","content":"x","evil":true}]}`,
	} {
		if _, err := v.ParseAndValidateDecision([]byte(bad), req); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
			t.Fatalf("%s must fail closed with ErrCognitiveInvalidOutput, got: %v", name, err)
		}
	}
}
