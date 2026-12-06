package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/vraxter/core/pkg/kernel"
)

// LoadAndVerifyFile auto-detects YAML (.yaml/.yml) vs JSON (.json) configuration
// files, enforces Ed25519 signature verification over the exact raw file bytes
// before parsing, decodes strictly without unknown fields, normalizes, and validates.
func LoadAndVerifyFile(configPath string, opts LoadOptions) (VerticalConfig, error) {
	ext := strings.ToLower(strings.TrimSpace(filepath.Ext(configPath)))
	switch ext {
	case ".yaml", ".yml":
		return LoadAndVerifyYAML(configPath, opts)
	case ".json":
		return LoadAndVerifyJSON(configPath, opts)
	default:
		raw, err := os.ReadFile(configPath)
		if err != nil {
			return VerticalConfig{}, kernel.WrapError(kernel.ErrInvalidConfig, "LoadAndVerifyFile", "failed to read config file")
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			return LoadAndVerifyJSON(configPath, opts)
		}
		return LoadAndVerifyYAML(configPath, opts)
	}
}

// LoadAndVerifyYAML reads a YAML VerticalConfig atomically, verifies the
// detached Ed25519 signature (<configPath>.sig) over the exact raw file bytes
// whenever required by host options or by the config itself, rejects duplicate
// keys, multi-document smuggling, and unknown fields, normalizes, and validates.
func LoadAndVerifyYAML(configPath string, opts LoadOptions) (VerticalConfig, error) {
	var rawConfig []byte
	var err error
	if opts.RequireSignedConfig {
		rawConfig, err = VerifyConfigFileSignature(configPath, opts.TrustedConfigPubKeys)
		if err != nil {
			return VerticalConfig{}, err
		}
	} else {
		rawConfig, err = os.ReadFile(configPath)
		if err != nil {
			return VerticalConfig{}, kernel.WrapError(kernel.ErrInvalidConfig, "LoadAndVerifyYAML", "failed to read config file")
		}
	}

	cfg, err := DecodeYAMLStrict(rawConfig)
	if err != nil {
		return VerticalConfig{}, err
	}
	cfg.Normalize()
	applyStorageDirDefaults(&cfg, opts.StorageDir)

	if !opts.RequireSignedConfig && cfg.Security.RequireSignedConfig {
		keys := opts.TrustedConfigPubKeys
		if len(keys) == 0 {
			keys, err = DecodeEd25519PublicKeys(cfg.Security.TrustedConfigPubKeys)
			if err != nil {
				return VerticalConfig{}, err
			}
		}
		rawSig, sigErr := os.ReadFile(configPath + ".sig")
		if sigErr != nil {
			return VerticalConfig{}, kernel.WrapError(kernel.ErrConfigSignatureInvalid, "LoadAndVerifyYAML", "require_signed_config is enabled but .sig file is missing")
		}
		if err := VerifyConfigSignature(rawConfig, rawSig, keys); err != nil {
			return VerticalConfig{}, err
		}
	}

	if err := Validate(cfg); err != nil {
		return VerticalConfig{}, err
	}
	return cfg, nil
}

// DecodeYAMLStrict parses a single YAML document into VerticalConfig, rejecting
// duplicate keys, trailing documents, invalid durations, and unknown fields.
func DecodeYAMLStrict(rawYAML []byte) (VerticalConfig, error) {
	if len(bytes.TrimSpace(rawYAML)) == 0 {
		return VerticalConfig{}, kernel.WrapError(kernel.ErrInvalidConfig, "DecodeYAMLStrict", "YAML configuration is empty")
	}

	dec := yaml.NewDecoder(bytes.NewReader(rawYAML))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return VerticalConfig{}, kernel.WrapError(kernel.ErrInvalidConfig, "DecodeYAMLStrict", "invalid YAML syntax: "+err.Error())
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return VerticalConfig{}, kernel.WrapError(kernel.ErrInvalidConfig, "DecodeYAMLStrict", "multiple YAML documents are forbidden")
	}

	val, err := yamlNodeToJSONValue(&doc, "")
	if err != nil {
		return VerticalConfig{}, kernel.WrapError(kernel.ErrInvalidConfig, "DecodeYAMLStrict", err.Error())
	}
	jsonBytes, err := json.Marshal(val)
	if err != nil {
		return VerticalConfig{}, kernel.WrapError(kernel.ErrInvalidConfig, "DecodeYAMLStrict", "failed converting YAML to JSON: "+err.Error())
	}

	var cfg VerticalConfig
	jDec := json.NewDecoder(bytes.NewReader(jsonBytes))
	jDec.DisallowUnknownFields()
	if err := jDec.Decode(&cfg); err != nil {
		return VerticalConfig{}, kernel.WrapError(kernel.ErrInvalidConfig, "DecodeYAMLStrict", "invalid configuration schema: "+err.Error())
	}
	if err := ensureNoTrailingJSON(jDec); err != nil {
		return VerticalConfig{}, err
	}
	return cfg, nil
}

func yamlNodeToJSONValue(n *yaml.Node, fieldName string) (any, error) {
	if n == nil {
		return nil, nil
	}
	if n.Kind == yaml.DocumentNode {
		if len(n.Content) == 0 {
			return nil, fmt.Errorf("empty YAML document")
		}
		return yamlNodeToJSONValue(n.Content[0], fieldName)
	}
	if n.Kind == yaml.AliasNode {
		return nil, fmt.Errorf("YAML aliases/anchors are forbidden in security configurations")
	}

	switch n.Kind {
	case yaml.MappingNode:
		if len(n.Content)%2 != 0 {
			return nil, fmt.Errorf("malformed YAML mapping")
		}
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			keyNode := n.Content[i]
			valNode := n.Content[i+1]
			if keyNode.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("non-scalar YAML mapping key is forbidden")
			}
			key := keyNode.Value
			if _, dup := out[key]; dup {
				return nil, fmt.Errorf("duplicate YAML key %q is forbidden", key)
			}
			converted, err := yamlNodeToJSONValue(valNode, key)
			if err != nil {
				return nil, err
			}
			out[key] = converted
		}
		return out, nil

	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, elem := range n.Content {
			converted, err := yamlNodeToJSONValue(elem, "")
			if err != nil {
				return nil, err
			}
			out = append(out, converted)
		}
		return out, nil

	case yaml.ScalarNode:
		return decodeYAMLScalar(n, fieldName)

	default:
		return nil, fmt.Errorf("unsupported YAML node kind %d", n.Kind)
	}
}

func decodeYAMLScalar(n *yaml.Node, fieldName string) (any, error) {
	if n.Tag == "!!null" {
		return nil, nil
	}
	if isDurationField(fieldName) && n.Tag == "!!str" {
		d, err := time.ParseDuration(strings.TrimSpace(n.Value))
		if err != nil {
			return nil, fmt.Errorf("invalid duration for %q: %w", fieldName, err)
		}
		return int64(d), nil
	}
	if fieldName == "parameters_template" && n.Tag == "!!str" {
		trimmed := strings.TrimSpace(n.Value)
		if trimmed == "" {
			return nil, nil
		}
		var raw any
		if err := json.Unmarshal([]byte(trimmed), &raw); err != nil {
			return nil, fmt.Errorf("parameters_template string must contain valid JSON: %w", err)
		}
		return raw, nil
	}
	var v any
	if err := n.Decode(&v); err != nil {
		return nil, fmt.Errorf("failed decoding YAML scalar %q: %w", fieldName, err)
	}
	return v, nil
}

func isDurationField(name string) bool {
	switch name {
	case "timeout", "request_timeout", "token_window_duration",
		"reset_timeout", "base_backoff", "max_backoff",
		"require_approval_ttl", "window", "interval", "jitter",
		"max_ttl":
		return true
	default:
		return false
	}
}
