package sandbox

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/vraxter/core/pkg/kernel"
)

const localSchemaURI = "vraxter://local/schema.json"

// offlineURLLoader implements jsonschema.URLLoader and fails closed on ANY
// attempt to dereference an external URI (http://, https://, file://, etc.),
// guaranteeing zero outbound network or DNS traffic during schema compilation.
type offlineURLLoader struct{}

func (offlineURLLoader) Load(url string) (any, error) {
	return nil, kernel.WrapError(
		kernel.ErrAirgapViolation,
		"offlineURLLoader.Load",
		"remote or external $ref is unconditionally forbidden: "+url,
	)
}

// SchemaValidator validates JSON payloads against a compiled offline Draft-07 schema.
type SchemaValidator struct {
	schema *jsonschema.Schema
}

// CompileOfflineDraft07 compiles a JSON Schema Draft-07 document strictly
// offline, rejecting any remote ($ref http:// or https://) or external reference.
func CompileOfflineDraft07(rawSchema json.RawMessage) (*SchemaValidator, error) {
	if len(rawSchema) == 0 || !json.Valid(rawSchema) {
		return nil, kernel.WrapError(kernel.ErrSchemaViolation, "CompileOfflineDraft07", "schema must be valid JSON")
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(rawSchema))
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrSchemaViolation, "CompileOfflineDraft07", "failed to decode JSON schema")
	}
	if err := rejectExternalRefs(doc); err != nil {
		return nil, err
	}

	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft7)
	compiler.UseLoader(offlineURLLoader{})
	if err := compiler.AddResource(localSchemaURI, doc); err != nil {
		return nil, kernel.WrapError(kernel.ErrSchemaViolation, "CompileOfflineDraft07", "failed to register schema resource: "+err.Error())
	}
	compiled, err := compiler.Compile(localSchemaURI)
	if err != nil {
		return nil, kernel.WrapError(kernel.ErrSchemaViolation, "CompileOfflineDraft07", "schema compilation failed: "+err.Error())
	}
	return &SchemaValidator{schema: compiled}, nil
}

// Validate checks rawJSON against the compiled Draft-07 schema.
func (v *SchemaValidator) Validate(rawJSON []byte) error {
	if v == nil || v.schema == nil {
		return kernel.WrapError(kernel.ErrSchemaViolation, "SchemaValidator.Validate", "validator is not initialized")
	}
	if len(rawJSON) == 0 || !json.Valid(rawJSON) {
		return kernel.WrapError(kernel.ErrSchemaViolation, "SchemaValidator.Validate", "payload is not valid JSON")
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(rawJSON))
	if err != nil {
		return kernel.WrapError(kernel.ErrSchemaViolation, "SchemaValidator.Validate", "failed to decode payload JSON")
	}
	if err := v.schema.Validate(inst); err != nil {
		return kernel.WrapError(kernel.ErrSchemaViolation, "SchemaValidator.Validate", err.Error())
	}
	return nil
}

// rejectExternalRefs recursively inspects a decoded schema tree to fail closed
// immediately on any non-local $ref (such as http://, https://, file://, etc.).
func rejectExternalRefs(node any) error {
	switch val := node.(type) {
	case map[string]any:
		if refRaw, ok := val["$ref"]; ok {
			if refStr, isStr := refRaw.(string); isStr {
				trimmed := strings.TrimSpace(refStr)
				if !strings.HasPrefix(trimmed, "#") {
					return kernel.WrapError(
						kernel.ErrAirgapViolation,
						"rejectExternalRefs",
						"external $ref is forbidden in offline schema validation: "+trimmed,
					)
				}
			}
		}
		for _, child := range val {
			if err := rejectExternalRefs(child); err != nil {
				return err
			}
		}
	case []any:
		for _, elem := range val {
			if err := rejectExternalRefs(elem); err != nil {
				return err
			}
		}
	}
	return nil
}
