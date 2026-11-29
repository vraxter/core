package llm

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

type mapSecretResolver struct {
	mu      sync.Mutex
	secrets map[string][]byte
	err     error
}

func (r *mapSecretResolver) Get(_ context.Context, tenantID, verticalID, name string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return nil, r.err
	}
	v, ok := r.secrets[tenantID+"|"+verticalID+"|"+name]
	if !ok {
		return nil, kernel.WrapError(kernel.ErrSecretNotFound, "mapSecretResolver.Get", name)
	}
	cp := make([]byte, len(v))
	copy(cp, v)
	return cp, nil
}

type staticPublicResolver struct {
	ip netip.Addr
}

func (r staticPublicResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	return []netip.Addr{r.ip}, nil
}

func cloudDialerOptsForTLSServer(srv *httptest.Server) []netshield.DialerOption {
	addr := srv.Listener.Addr().String()
	return []netshield.DialerOption{
		netshield.WithResolver(staticPublicResolver{ip: netip.MustParseAddr("93.184.216.34")}),
		netshield.WithRawDialFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
		}),
	}
}

func trustTLSServer(t *testing.T, hc *netshield.HTTPClient, srv *httptest.Server) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	tr, ok := hc.StandardClient().Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected transport type %T", hc.StandardClient().Transport)
	}
	tr.TLSClientConfig.RootCAs = pool
}

func richCognitiveRequest() kernel.CognitiveRequest {
	return kernel.CognitiveRequest{
		TenantID:   "acme",
		VerticalID: "sentinel",
		SessionID:  "sess-42",
		SessionHistory: []string{
			"operator: inspect suspicious outbound beacon",
			"assistant: gathering telemetry",
		},
		Event: kernel.Event{
			ID:         "evt-77",
			TenantID:   "acme",
			VerticalID: "sentinel",
			Source:     "edr",
			Kind:       "process_exec",
			Timestamp:  time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC),
			Payload:    json.RawMessage(`{"pid":4242}`),
		},
		Snapshot: kernel.StateSnapshot{
			TenantID:   "acme",
			VerticalID: "sentinel",
			Version:    3,
		},
		FastPathSummary: "escalated: unknown binary hash",
		AvailableTargets: []kernel.TargetSpec{
			{
				ActionKind:       kernel.ActionKindWASMSkill,
				Target:           "quarantine-process",
				Description:      "Quarantine process by PID",
				ParametersSchema: json.RawMessage(`{"type":"object","properties":{"pid":{"type":"integer"}},"required":["pid"],"additionalProperties":false}`),
				SecretRefs:       []string{"EDR_TOKEN"},
			},
		},
		Specialists: []kernel.SpecialistProfile{
			{ID: "dfir", Name: "DFIR Analyst", Description: "Host forensics", Targets: []string{"quarantine-process"}},
		},
		RelevantPlaybooks: []kernel.Playbook{
			{
				PlaybookID: "pb-1",
				TenantID:   "acme",
				VerticalID: "sentinel",
				Title:      "Beacon containment",
				Tags:       []string{"edr", "c2"},
				Resolution: "Isolate PID and export IOC report",
				VerifiedBy: "sec-admin",
			},
		},
		ModelProfileOverride: "reasoning-high",
		SynthesisResults: []kernel.ActionResult{
			{
				ProposalID: "p-1",
				DecisionID: "d-1",
				Status:     kernel.ActionStatusSucceeded,
				Output:     json.RawMessage(`{"isolated":true}`),
			},
		},
		MaxTokens: 512,
	}
}

const fullValidDecisionJSON = `{
	"proposals": [
		{
			"action_kind": "wasm_skill",
			"target": "quarantine-process",
			"parameters": {"pid": 4242},
			"secret_refs": ["EDR_TOKEN"],
			"rationale": "confirmed beacon"
		}
	],
	"assistant_message": "Quarantining PID 4242 and attaching IOC report.",
	"requires_synthesis": true,
	"artifacts": [
		{
			"filename": "ioc_report.md",
			"media_type": "text/markdown",
			"content": "# IOC\nPID 4242",
			"description": "Forensic summary"
		}
	]
}`

func TestNegativeNewDeciderFromConfigAllProvidersAndErrors(t *testing.T) {
	secrets := &mapSecretResolver{secrets: map[string][]byte{
		"acme|sentinel|API_KEY": []byte("sk-test-secret"),
	}}

	// Disabled returns (nil, nil).
	dec, err := NewDeciderFromConfig(config.CognitiveConfig{Enabled: false}, true, nil, nil)
	if err != nil || dec != nil {
		t.Fatalf("disabled cognitive must return (nil, nil), got dec=%v err=%v", dec, err)
	}

	// Unsupported provider -> ErrInvalidConfig.
	if _, err := NewDeciderFromConfig(config.CognitiveConfig{
		Enabled:             true,
		Provider:            config.LLMProvider("unknown-llm"),
		Model:               "m",
		MaxTokensPerCycle:   256,
		TokenWindowBudget:   1024,
		TokenWindowDuration: time.Minute,
	}, false, secrets, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("unsupported provider must fail with ErrInvalidConfig, got %v", err)
	}

	// Invalid budget configuration after valid adapter creation -> ErrInvalidConfig.
	if _, err := NewDeciderFromConfig(config.CognitiveConfig{
		Enabled:              true,
		Provider:             config.LLMProviderOllama,
		Model:                "llama3",
		BaseURL:              "http://127.0.0.1:11434/v1",
		AllowPrivateEndpoint: true,
		MaxTokensPerCycle:    0, // invalid
		TokenWindowBudget:    1024,
		TokenWindowDuration:  time.Minute,
	}, true, nil, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
		t.Fatalf("invalid budget config must fail with ErrInvalidConfig, got %v", err)
	}

	// All 5 providers succeed under valid configs (cloud providers with airgap=false and default BaseURL).
	baseBudget := config.CognitiveConfig{
		Enabled:             true,
		Model:               "test-model",
		APIKeySecretRef:     "API_KEY",
		MaxTokensPerCycle:   256,
		TokenWindowBudget:   1024,
		TokenWindowDuration: time.Minute,
	}

	t.Run("vllm_and_ollama_and_cloud_providers", func(t *testing.T) {
		vllmCfg := baseBudget
		vllmCfg.Provider = config.LLMProviderVLLM
		vllmCfg.BaseURL = "http://127.0.0.1:8000/v1"
		vllmCfg.AllowPrivateEndpoint = true
		vllmCfg.VLLM.GuidedDecoding = true
		vllmDec, err := NewDeciderFromConfig(vllmCfg, true, secrets, nil)
		if err != nil || vllmDec == nil || vllmDec.Breaker() == nil || vllmDec.Budget() == nil {
			t.Fatalf("vLLM NewDeciderFromConfig failed: dec=%v err=%v", vllmDec, err)
		}
		if va, ok := vllmDec.inner.(*VLLMAdapter); !ok || va.Endpoint().Host != "127.0.0.1" || va.Endpoint().Port != 8000 {
			t.Fatalf("unexpected vLLM endpoint: %+v", va.Endpoint())
		}

		ollamaCfg := baseBudget
		ollamaCfg.Provider = config.LLMProviderOllama
		ollamaCfg.BaseURL = "http://127.0.0.1:11434/v1"
		ollamaCfg.AllowPrivateEndpoint = true
		if d, err := NewDeciderFromConfig(ollamaCfg, true, nil, nil); err != nil || d == nil {
			t.Fatalf("Ollama NewDeciderFromConfig failed: err=%v", err)
		}

		for _, prov := range []config.LLMProvider{config.LLMProviderOpenAI, config.LLMProviderAnthropic, config.LLMProviderGemini} {
			cfg := baseBudget
			cfg.Provider = prov
			cfg.BaseURL = "" // exercises default cloud BaseURL & default RequestTimeout
			d, err := NewDeciderFromConfig(cfg, false, secrets, nil)
			if err != nil || d == nil {
				t.Fatalf("cloud provider %s with airgap=false failed: err=%v", prov, err)
			}
			// Airgap=true rejects all cloud providers.
			if _, err := NewDeciderFromConfig(cfg, true, secrets, nil); !errors.Is(err, kernel.ErrAirgapViolation) {
				t.Fatalf("cloud provider %s with airgap=true must fail with ErrAirgapViolation, got %v", prov, err)
			}
		}
	})

	// Constructor negative checks for vLLM, Ollama, OpenAI, Anthropic, Gemini, and openAICompatClient.
	t.Run("adapter_constructor_negative_cases", func(t *testing.T) {
		// vLLM guided_decoding=false.
		if _, err := NewVLLMAdapter(config.CognitiveConfig{
			Provider: config.LLMProviderVLLM, BaseURL: "http://127.0.0.1:8000/v1", Model: "m",
			AllowPrivateEndpoint: true, VLLM: config.VLLMConfig{GuidedDecoding: false},
		}, true, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("vLLM guided_decoding=false must fail with ErrInvalidConfig, got %v", err)
		}

		// parseScopedEndpoint negative URLs across vLLM & Ollama.
		badScopedURLs := []string{
			"",
			"ftp://127.0.0.1:8000/v1",
			"http://user:pass@127.0.0.1:8000/v1",
			"http://127.0.0.1/v1",
			"http://127.0.0.1:0/v1",
			"http://127.0.0.1:99999/v1",
		}
		for _, u := range badScopedURLs {
			if _, err := NewVLLMAdapter(config.CognitiveConfig{
				BaseURL: u, Model: "m", AllowPrivateEndpoint: true, VLLM: config.VLLMConfig{GuidedDecoding: true},
			}, true, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
				t.Fatalf("NewVLLMAdapter(%q) expected ErrInvalidConfig, got %v", u, err)
			}
			if _, err := NewOllamaAdapter(config.CognitiveConfig{
				BaseURL: u, Model: "m", AllowPrivateEndpoint: true,
			}, true, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
				t.Fatalf("NewOllamaAdapter(%q) expected ErrInvalidConfig, got %v", u, err)
			}
		}

		// Empty model fails newOpenAICompatClient for vLLM & Ollama.
		if _, err := NewVLLMAdapter(config.CognitiveConfig{
			BaseURL: "http://127.0.0.1:8000/v1", Model: "", AllowPrivateEndpoint: true, VLLM: config.VLLMConfig{GuidedDecoding: true},
		}, true, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("vLLM empty model expected ErrInvalidConfig, got %v", err)
		}
		if _, err := NewOllamaAdapter(config.CognitiveConfig{
			BaseURL: "http://127.0.0.1:11434/v1", Model: "", AllowPrivateEndpoint: true,
		}, true, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("Ollama empty model expected ErrInvalidConfig, got %v", err)
		}

		// Cloud provider invalid BaseURLs & missing APIKeySecretRef.
		badCloudURLs := []string{
			"http://api.example.com/v1",
			"https://",
			"https://user:pass@api.example.com/v1",
			"https://api.example.com:0/v1",
			"https://api.example.com:99999/v1",
		}
		for _, u := range badCloudURLs {
			cfg := config.CognitiveConfig{Model: "m", APIKeySecretRef: "API_KEY", BaseURL: u}
			if _, err := NewOpenAIAdapter(cfg, false, secrets); !errors.Is(err, kernel.ErrInvalidConfig) {
				t.Fatalf("NewOpenAIAdapter(%q) expected ErrInvalidConfig, got %v", u, err)
			}
			if _, err := NewAnthropicAdapter(cfg, false, secrets); !errors.Is(err, kernel.ErrInvalidConfig) {
				t.Fatalf("NewAnthropicAdapter(%q) expected ErrInvalidConfig, got %v", u, err)
			}
			if _, err := NewGeminiAdapter(cfg, false, secrets); !errors.Is(err, kernel.ErrInvalidConfig) {
				t.Fatalf("NewGeminiAdapter(%q) expected ErrInvalidConfig, got %v", u, err)
			}
		}

		// Missing APIKeySecretRef on cloud providers.
		noRef := config.CognitiveConfig{Model: "m"}
		if _, err := NewOpenAIAdapter(noRef, false, secrets); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("OpenAI missing api_key_secret_ref expected ErrInvalidConfig, got %v", err)
		}
		if _, err := NewAnthropicAdapter(noRef, false, secrets); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("Anthropic missing api_key_secret_ref expected ErrInvalidConfig, got %v", err)
		}
		if _, err := NewGeminiAdapter(noRef, false, secrets); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("Gemini missing api_key_secret_ref expected ErrInvalidConfig, got %v", err)
		}

		// Direct newOpenAICompatClient guards.
		if _, err := newOpenAICompatClient(openAICompatConfig{}); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("nil HTTPClient expected ErrInvalidConfig, got %v", err)
		}
		compatDirect := &openAICompatClient{cfg: openAICompatConfig{Provider: "test", RequireAPIKey: true}}
		if err := compatDirect.attachOptionalAuth(context.Background(), "acme", "sentinel", map[string]string{}); !errors.Is(err, kernel.ErrSecretNotFound) {
			t.Fatalf("attachOptionalAuth missing ref with RequireAPIKey expected ErrSecretNotFound, got %v", err)
		}
	})
}

func TestNegativeOpenAIAndCompatHTTPPaths(t *testing.T) {
	ctx := context.Background()
	req := richCognitiveRequest()

	var (
		mu             sync.Mutex
		statusCode     = http.StatusOK
		responseBody   string
		capturedBody   map[string]any
		capturedAuth   string
		capturedPath   string
	)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(raw, &decoded)
		mu.Lock()
		capturedBody = decoded
		capturedAuth = r.Header.Get("Authorization")
		capturedPath = r.URL.Path
		sc := statusCode
		body := responseBody
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(sc)
		_, _ = w.Write([]byte(body))
	}))
	defer tlsSrv.Close()

	secrets := &mapSecretResolver{secrets: map[string][]byte{
		"acme|sentinel|OPENAI_KEY": []byte("sk-openai-live"),
	}}
	cfg := config.CognitiveConfig{
		Provider:        config.LLMProviderOpenAI,
		Model:           "gpt-4.1-mini",
		BaseURL:         "https://api.example.com:443/v1",
		APIKeySecretRef: "OPENAI_KEY",
		RequestTimeout:  5 * time.Second,
	}
	oa, err := NewOpenAIAdapter(cfg, false, secrets, cloudDialerOptsForTLSServer(tlsSrv)...)
	if err != nil {
		t.Fatalf("NewOpenAIAdapter: %v", err)
	}
	trustTLSServer(t, oa.compat.cfg.HTTPClient, tlsSrv)

	// Happy path with ToolCalling, full prompt fields, Artifacts + AssistantMessage + RequiresSynthesis.
	argJSON, _ := json.Marshal(fullValidDecisionJSON)
	mu.Lock()
	statusCode = http.StatusOK
	responseBody = `{"choices":[{"message":{"tool_calls":[{"function":{"name":"vraxter_decision","arguments":` + string(argJSON) + `}}]}}],"usage":{"prompt_tokens":200,"completion_tokens":80,"total_tokens":280}}`
	mu.Unlock()

	resp, err := oa.Decide(ctx, req)
	if err != nil {
		t.Fatalf("OpenAI Decide happy path failed: %v", err)
	}
	if resp.Provider != "openai" || len(resp.Proposals) != 1 || len(resp.Artifacts) != 1 || !resp.RequiresSynthesis || resp.AssistantMessage == "" || resp.Usage.TotalTokens != 280 {
		t.Fatalf("unexpected OpenAI response: %+v", resp)
	}

	mu.Lock()
	if capturedAuth != "Bearer sk-openai-live" || capturedPath != "/v1/chat/completions" {
		t.Fatalf("unexpected auth/path: auth=%q path=%q", capturedAuth, capturedPath)
	}
	msgs, _ := capturedBody["messages"].([]any)
	userMsg, _ := msgs[1].(map[string]any)["content"].(string)
	for _, needle := range []string{"session_id", "session_history", "specialists", "relevant_playbooks", "model_profile_override", "synthesis_results"} {
		if !strings.Contains(userMsg, needle) {
			t.Fatalf("expected prompt user message to include %q, got: %s", needle, userMsg)
		}
	}
	mu.Unlock()

	// HTTP 429 & 500 -> RetryableError.
	for _, code := range []int{http.StatusTooManyRequests, http.StatusInternalServerError} {
		mu.Lock()
		statusCode = code
		responseBody = `{"error":"rate or server"}`
		mu.Unlock()
		_, err := oa.Decide(ctx, req)
		var retryErr *RetryableError
		if !errors.As(err, &retryErr) {
			t.Fatalf("OpenAI HTTP %d must return *RetryableError, got %v", code, err)
		}
		if retryErr.Error() == "" || retryErr.Unwrap() == nil {
			t.Fatalf("RetryableError Error/Unwrap invalid: %v", retryErr)
		}
	}

	// HTTP 400 & 401 -> ErrCognitiveInvalidOutput (non-retryable).
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized} {
		mu.Lock()
		statusCode = code
		responseBody = `{"error":"bad request"}`
		mu.Unlock()
		_, err := oa.Decide(ctx, req)
		var retryErr *RetryableError
		if !errors.Is(err, kernel.ErrCognitiveInvalidOutput) || errors.As(err, &retryErr) {
			t.Fatalf("OpenAI HTTP %d must return non-retryable ErrCognitiveInvalidOutput, got %v", code, err)
		}
	}

	// Malformed JSON, empty choices, missing tool_calls, wrong tool name, schema violation in arguments.
	compatBadBodies := map[string]string{
		"malformed_json":  `{not-json`,
		"empty_choices":   `{"choices":[]}`,
		"no_tool_calls":   `{"choices":[{"message":{"content":"hello"}}]}`,
		"wrong_tool_name": `{"choices":[{"message":{"tool_calls":[{"function":{"name":"other_fn","arguments":"{}"}}]}}]}`,
		"schema_fail":     `{"choices":[{"message":{"tool_calls":[{"function":{"name":"vraxter_decision","arguments":"{\"proposals\":[{\"action_kind\":\"wasm_skill\",\"target\":\"unauthorized\",\"parameters\":{}}]}"}}]}}]}`,
	}
	for name, body := range compatBadBodies {
		t.Run("openai_"+name, func(t *testing.T) {
			mu.Lock()
			statusCode = http.StatusOK
			responseBody = body
			mu.Unlock()
			if _, err := oa.Decide(ctx, req); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
				t.Fatalf("OpenAI %s must fail with ErrCognitiveInvalidOutput, got %v", name, err)
			}
		})
	}

	// Missing secret & nil secret resolver on OpenAI/compat.
	secrets.mu.Lock()
	secrets.err = kernel.WrapError(kernel.ErrSecretNotFound, "test", "missing")
	secrets.mu.Unlock()
	if _, err := oa.Decide(ctx, req); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("OpenAI secret resolution error must propagate ErrSecretNotFound, got %v", err)
	}
	noSecretsOA, err := NewOpenAIAdapter(cfg, false, nil, cloudDialerOptsForTLSServer(tlsSrv)...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noSecretsOA.Decide(ctx, req); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("OpenAI nil SecretResolver must fail with ErrSecretNotFound, got %v", err)
	}

	// GuidedJSON mode empty content & schema error via local Ollama httptest.Server.
	guidedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"   "}}]}`))
	}))
	defer guidedSrv.Close()
	ollama, err := NewOllamaAdapter(config.CognitiveConfig{
		Provider:             config.LLMProviderOllama,
		Model:                "llama3",
		BaseURL:              guidedSrv.URL + "/v1",
		AllowPrivateEndpoint: true,
	}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ollama.Decide(ctx, req); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
		t.Fatalf("GuidedJSON empty content must fail with ErrCognitiveInvalidOutput, got %v", err)
	}
}

func TestNegativeAnthropicHTTPPaths(t *testing.T) {
	ctx := context.Background()
	req := richCognitiveRequest()

	var (
		mu              sync.Mutex
		statusCode      = http.StatusOK
		responseBody    string
		capturedBody    map[string]any
		capturedKey     string
		capturedVersion string
	)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(raw, &decoded)
		mu.Lock()
		capturedBody = decoded
		capturedKey = r.Header.Get("x-api-key")
		capturedVersion = r.Header.Get("anthropic-version")
		sc := statusCode
		body := responseBody
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(sc)
		_, _ = w.Write([]byte(body))
	}))
	defer tlsSrv.Close()

	secrets := &mapSecretResolver{secrets: map[string][]byte{
		"acme|sentinel|ANTHROPIC_KEY": []byte("sk-ant-live"),
	}}
	cfg := config.CognitiveConfig{
		Provider:        config.LLMProviderAnthropic,
		Model:           "claude-3-7-sonnet",
		BaseURL:         "https://api.example.com:443/v1",
		APIKeySecretRef: "ANTHROPIC_KEY",
		RequestTimeout:  5 * time.Second,
	}
	ant, err := NewAnthropicAdapter(cfg, false, secrets, cloudDialerOptsForTLSServer(tlsSrv)...)
	if err != nil {
		t.Fatalf("NewAnthropicAdapter: %v", err)
	}
	trustTLSServer(t, ant.httpClient, tlsSrv)

	// Nil SecretResolver fails closed before making HTTP call.
	nilSecAnt, err := NewAnthropicAdapter(cfg, false, nil, cloudDialerOptsForTLSServer(tlsSrv)...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nilSecAnt.Decide(ctx, req); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("Anthropic nil SecretResolver expected ErrSecretNotFound, got %v", err)
	}

	// Happy path with MaxTokens <= 0 defaulting to 1024, full decision response.
	mu.Lock()
	statusCode = http.StatusOK
	responseBody = `{"content":[{"type":"text","text":"ignored"},{"type":"tool_use","name":"vraxter_decision","input":` + fullValidDecisionJSON + `}],"usage":{"input_tokens":150,"output_tokens":75}}`
	mu.Unlock()

	reqZeroMax := req
	reqZeroMax.MaxTokens = 0
	resp, err := ant.Decide(ctx, reqZeroMax)
	if err != nil {
		t.Fatalf("Anthropic Decide happy path failed: %v", err)
	}
	if resp.Provider != "anthropic" || resp.Usage.TotalTokens != 225 || len(resp.Proposals) != 1 || len(resp.Artifacts) != 1 || !resp.RequiresSynthesis || resp.AssistantMessage == "" {
		t.Fatalf("unexpected Anthropic response: %+v", resp)
	}
	mu.Lock()
	if capturedKey != "sk-ant-live" || capturedVersion != anthropicAPIVersion {
		t.Fatalf("unexpected Anthropic headers: key=%q ver=%q", capturedKey, capturedVersion)
	}
	if maxTok, _ := capturedBody["max_tokens"].(float64); maxTok != 1024 {
		t.Fatalf("expected default max_tokens=1024, got %#v", capturedBody["max_tokens"])
	}
	mu.Unlock()

	// HTTP 429 & 500 -> RetryableError.
	for _, code := range []int{http.StatusTooManyRequests, http.StatusInternalServerError} {
		mu.Lock()
		statusCode = code
		responseBody = `{"error":"overloaded"}`
		mu.Unlock()
		_, err := ant.Decide(ctx, req)
		var retryErr *RetryableError
		if !errors.As(err, &retryErr) {
			t.Fatalf("Anthropic HTTP %d must return *RetryableError, got %v", code, err)
		}
	}

	// HTTP 400 & 401 -> ErrCognitiveInvalidOutput (non-retryable).
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized} {
		mu.Lock()
		statusCode = code
		responseBody = `{"error":"unauthorized"}`
		mu.Unlock()
		_, err := ant.Decide(ctx, req)
		var retryErr *RetryableError
		if !errors.Is(err, kernel.ErrCognitiveInvalidOutput) || errors.As(err, &retryErr) {
			t.Fatalf("Anthropic HTTP %d must return non-retryable ErrCognitiveInvalidOutput, got %v", code, err)
		}
	}

	// Malformed JSON, missing tool_use block, empty input, schema violation.
	antBadBodies := map[string]string{
		"malformed_json":  `{broken`,
		"no_tool_use":     `{"content":[{"type":"text","text":"nope"}]}`,
		"wrong_tool_name": `{"content":[{"type":"tool_use","name":"other","input":{"proposals":[]}}]}`,
		"missing_input":   `{"content":[{"type":"tool_use","name":"vraxter_decision"}]}`,
		"schema_fail":     `{"content":[{"type":"tool_use","name":"vraxter_decision","input":{"proposals":[{"action_kind":"wasm_skill","target":"evil","parameters":{}}]}}]}`,
	}
	for name, body := range antBadBodies {
		t.Run("anthropic_"+name, func(t *testing.T) {
			mu.Lock()
			statusCode = http.StatusOK
			responseBody = body
			mu.Unlock()
			if _, err := ant.Decide(ctx, req); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
				t.Fatalf("Anthropic %s expected ErrCognitiveInvalidOutput, got %v", name, err)
			}
		})
	}

	// Secret resolution error propagated.
	secrets.mu.Lock()
	secrets.err = kernel.WrapError(kernel.ErrSecretNotFound, "test", "missing")
	secrets.mu.Unlock()
	if _, err := ant.Decide(ctx, req); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("Anthropic missing secret expected ErrSecretNotFound, got %v", err)
	}

	// Transport error when server is closed.
	secrets.mu.Lock()
	secrets.err = nil
	secrets.mu.Unlock()
	tlsSrv.Close()
	if _, err := ant.Decide(ctx, req); err == nil {
		t.Fatal("Anthropic Decide against closed server must return error")
	}
}

func TestNegativeGeminiHTTPPaths(t *testing.T) {
	ctx := context.Background()
	req := richCognitiveRequest()

	var (
		mu            sync.Mutex
		statusCode    = http.StatusOK
		responseBody  string
		capturedBody  map[string]any
		capturedKey   string
		capturedQuery string
		capturedPath  string
	)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(raw, &decoded)
		mu.Lock()
		capturedBody = decoded
		capturedKey = r.Header.Get("x-goog-api-key")
		capturedQuery = r.URL.RawQuery
		capturedPath = r.URL.Path
		sc := statusCode
		body := responseBody
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(sc)
		_, _ = w.Write([]byte(body))
	}))
	defer tlsSrv.Close()

	secrets := &mapSecretResolver{secrets: map[string][]byte{
		"acme|sentinel|GEMINI_KEY": []byte("AIza-test-key"),
	}}
	cfg := config.CognitiveConfig{
		Provider:        config.LLMProviderGemini,
		Model:           "gemini-2.5-pro",
		BaseURL:         "https://api.example.com:443/v1beta",
		APIKeySecretRef: "GEMINI_KEY",
		RequestTimeout:  5 * time.Second,
	}
	gem, err := NewGeminiAdapter(cfg, false, secrets, cloudDialerOptsForTLSServer(tlsSrv)...)
	if err != nil {
		t.Fatalf("NewGeminiAdapter: %v", err)
	}
	trustTLSServer(t, gem.httpClient, tlsSrv)

	// Nil SecretResolver fails closed.
	nilSecGem, err := NewGeminiAdapter(cfg, false, nil, cloudDialerOptsForTLSServer(tlsSrv)...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nilSecGem.Decide(ctx, req); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("Gemini nil SecretResolver expected ErrSecretNotFound, got %v", err)
	}

	// Happy path with full response & header auth (never query param).
	mu.Lock()
	statusCode = http.StatusOK
	responseBody = `{"candidates":[{"content":{"parts":[{"functionCall":{"name":"vraxter_decision","args":` + fullValidDecisionJSON + `}}]}}],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":60,"totalTokenCount":160}}`
	mu.Unlock()

	resp, err := gem.Decide(ctx, req)
	if err != nil {
		t.Fatalf("Gemini Decide happy path failed: %v", err)
	}
	if resp.Provider != "gemini" || resp.Usage.TotalTokens != 160 || len(resp.Proposals) != 1 || len(resp.Artifacts) != 1 || !resp.RequiresSynthesis || resp.AssistantMessage == "" {
		t.Fatalf("unexpected Gemini response: %+v", resp)
	}
	mu.Lock()
	if capturedKey != "AIza-test-key" || capturedQuery != "" || capturedPath != "/v1beta/models/gemini-2.5-pro:generateContent" {
		t.Fatalf("unexpected Gemini auth/query/path: key=%q query=%q path=%q", capturedKey, capturedQuery, capturedPath)
	}
	genCfg, _ := capturedBody["generationConfig"].(map[string]any)
	if maxOut, _ := genCfg["maxOutputTokens"].(float64); maxOut != 512 {
		t.Fatalf("expected maxOutputTokens=512, got %#v", genCfg["maxOutputTokens"])
	}
	mu.Unlock()

	// HTTP 429 & 500 -> RetryableError.
	for _, code := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		mu.Lock()
		statusCode = code
		responseBody = `{"error":"unavailable"}`
		mu.Unlock()
		_, err := gem.Decide(ctx, req)
		var retryErr *RetryableError
		if !errors.As(err, &retryErr) {
			t.Fatalf("Gemini HTTP %d must return *RetryableError, got %v", code, err)
		}
	}

	// HTTP 400 & 401 -> ErrCognitiveInvalidOutput (non-retryable).
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized} {
		mu.Lock()
		statusCode = code
		responseBody = `{"error":"invalid"}`
		mu.Unlock()
		_, err := gem.Decide(ctx, req)
		var retryErr *RetryableError
		if !errors.Is(err, kernel.ErrCognitiveInvalidOutput) || errors.As(err, &retryErr) {
			t.Fatalf("Gemini HTTP %d must return non-retryable ErrCognitiveInvalidOutput, got %v", code, err)
		}
	}

	// Malformed JSON, empty candidates, missing functionCall, wrong name, schema failure.
	gemBadBodies := map[string]string{
		"malformed_json":   `{bad`,
		"empty_candidates": `{"candidates":[]}`,
		"no_function_call": `{"candidates":[{"content":{"parts":[{}]}}]}`,
		"wrong_fn_name":    `{"candidates":[{"content":{"parts":[{"functionCall":{"name":"wrong","args":{"proposals":[]}}}]}}]}`,
		"missing_args":     `{"candidates":[{"content":{"parts":[{"functionCall":{"name":"vraxter_decision"}}]}}]}`,
		"schema_fail":      `{"candidates":[{"content":{"parts":[{"functionCall":{"name":"vraxter_decision","args":{"proposals":[{"action_kind":"wasm_skill","target":"evil","parameters":{}}]}}}]}}]}`,
	}
	for name, body := range gemBadBodies {
		t.Run("gemini_"+name, func(t *testing.T) {
			mu.Lock()
			statusCode = http.StatusOK
			responseBody = body
			mu.Unlock()
			if _, err := gem.Decide(ctx, req); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
				t.Fatalf("Gemini %s expected ErrCognitiveInvalidOutput, got %v", name, err)
			}
		})
	}

	// Secret resolution error propagated.
	secrets.mu.Lock()
	secrets.err = kernel.WrapError(kernel.ErrSecretNotFound, "test", "missing")
	secrets.mu.Unlock()
	if _, err := gem.Decide(ctx, req); !errors.Is(err, kernel.ErrSecretNotFound) {
		t.Fatalf("Gemini missing secret expected ErrSecretNotFound, got %v", err)
	}

	// Transport error when server is closed.
	secrets.mu.Lock()
	secrets.err = nil
	secrets.mu.Unlock()
	tlsSrv.Close()
	if _, err := gem.Decide(ctx, req); err == nil {
		t.Fatal("Gemini Decide against closed server must return error")
	}
}

func TestNegativeStrictSchemaValidatorEdgeCases(t *testing.T) {
	v, err := NewStrictSchemaValidator()
	if err != nil {
		t.Fatal(err)
	}
	req := richCognitiveRequest()

	// Offline schema loader unconditionally blocks external $ref URLs.
	if _, err := (offlineSchemaLoader{}).Load("https://evil.example.com/schema.json"); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("offlineSchemaLoader.Load must fail with ErrAirgapViolation, got %v", err)
	}

	// Valid ParseAndValidate happy path returns slice of proposals.
	props, err := v.ParseAndValidate([]byte(fullValidDecisionJSON), req)
	if err != nil || len(props) != 1 || props[0].Target != "quarantine-process" {
		t.Fatalf("ParseAndValidate happy path failed: props=%+v err=%v", props, err)
	}

	// All negative JSON / schema / boundary inputs.
	oversizedMsg := `{"proposals":[],"assistant_message":"` + strings.Repeat("a", 8193) + `"}`
	oversizedTarget := `{"proposals":[{"action_kind":"wasm_skill","target":"` + strings.Repeat("t", 129) + `","parameters":{}}]}`
	oversizedRationale := `{"proposals":[{"action_kind":"wasm_skill","target":"quarantine-process","parameters":{"pid":1},"rationale":"` + strings.Repeat("r", 513) + `"}]}`
	cases := map[string]string{
		"empty":                  "",
		"whitespace":             "   \n\t ",
		"non_object_array":       `[]`,
		"non_object_string":      `"hello"`,
		"non_object_number":      `42`,
		"non_object_null":        `null`,
		"missing_proposals":      `{"assistant_message":"hi"}`,
		"trailing_tokens":        `{"proposals":[]} trailing`,
		"trailing_object":        `{"proposals":[]}{"proposals":[]}`,
		"unknown_top_field":      `{"proposals":[],"evil":1}`,
		"unknown_proposal_field": `{"proposals":[{"action_kind":"wasm_skill","target":"quarantine-process","parameters":{"pid":1},"extra":true}]}`,
		"empty_target":           `{"proposals":[{"action_kind":"wasm_skill","target":"","parameters":{"pid":1}}]}`,
		"oversized_target":       oversizedTarget,
		"non_object_params":      `{"proposals":[{"action_kind":"wasm_skill","target":"quarantine-process","parameters":[1,2]}]}`,
		"empty_secret_ref":       `{"proposals":[{"action_kind":"wasm_skill","target":"quarantine-process","parameters":{"pid":1},"secret_refs":[""]}]}`,
		"oversized_rationale":    oversizedRationale,
		"oversized_assistant":    oversizedMsg,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := v.ParseAndValidateDecision([]byte(raw), req); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
				t.Fatalf("case %q expected ErrCognitiveInvalidOutput, got %v", name, err)
			}
		})
	}

	// External $ref in TargetSpec.ParametersSchema blocked offline by offlineSchemaLoader.
	reqExternalRef := req
	reqExternalRef.AvailableTargets = []kernel.TargetSpec{
		{
			ActionKind:       kernel.ActionKindWASMSkill,
			Target:           "quarantine-process",
			ParametersSchema: json.RawMessage(`{"$ref":"https://attacker.example/schema.json"}`),
		},
	}
	validPropJSON := `{"proposals":[{"action_kind":"wasm_skill","target":"quarantine-process","parameters":{"pid":1}}]}`
	if _, err := v.ParseAndValidateDecision([]byte(validPropJSON), reqExternalRef); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
		t.Fatalf("external $ref in target ParametersSchema must fail closed with ErrCognitiveInvalidOutput, got %v", err)
	}

	// Invalid JSON in TargetSpec.ParametersSchema fails closed.
	reqBrokenSchema := req
	reqBrokenSchema.AvailableTargets = []kernel.TargetSpec{
		{
			ActionKind:       kernel.ActionKindWASMSkill,
			Target:           "quarantine-process",
			ParametersSchema: json.RawMessage(`{invalid-schema`),
		},
	}
	if _, err := v.ParseAndValidateDecision([]byte(validPropJSON), reqBrokenSchema); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
		t.Fatalf("malformed target ParametersSchema must fail closed with ErrCognitiveInvalidOutput, got %v", err)
	}

	// Invalid request VerticalID triggers prop.Validate() failure.
	reqBadVert := req
	reqBadVert.VerticalID = "bad/vertical"
	if _, err := v.ParseAndValidateDecision([]byte(validPropJSON), reqBadVert); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
		t.Fatalf("invalid vertical in request causing prop.Validate failure expected ErrCognitiveInvalidOutput, got %v", err)
	}
}

func TestNegativeCircuitBreakerTokenBudgetAndGuardedDecider(t *testing.T) {
	ctx := context.Background()

	t.Run("circuit_breaker_retries_backoff_ctx_cancel_and_half_open_reopen", func(t *testing.T) {
		// Zero config defaults.
		defaultCB := NewCircuitBreaker(config.CircuitBreakerConfig{}, nil)
		if defaultCB.State("acme", "sentinel", "vllm") != CircuitClosed {
			t.Fatal("unseen scope must report CircuitClosed")
		}

		now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }
		cb := NewCircuitBreaker(config.CircuitBreakerConfig{
			FailureThreshold: 2,
			ResetTimeout:     5 * time.Second,
			HalfOpenProbes:   2,
			MaxRetries:       3,
			BaseBackoff:      2 * time.Millisecond,
			MaxBackoff:       3 * time.Millisecond,
		}, clock)

		// Compute backoff reaches cap.
		if d := cb.computeBackoff(0); d != 2*time.Millisecond {
			t.Fatalf("expected 2ms backoff, got %v", d)
		}
		if d := cb.computeBackoff(5); d != 3*time.Millisecond {
			t.Fatalf("expected capped 3ms backoff, got %v", d)
		}

		// Retryable error succeeds on 3rd attempt (exercises retry backoff loop + success).
		var attempts atomic.Int32
		err := cb.Execute(ctx, "acme", "sentinel", "openai", func(context.Context) error {
			if attempts.Add(1) < 3 {
				return &RetryableError{Err: errors.New("429")}
			}
			return nil
		})
		if err != nil || attempts.Load() != 3 || cb.State("acme", "sentinel", "openai") != CircuitClosed {
			t.Fatalf("expected retry recovery on attempt 3, attempts=%d err=%v state=%s", attempts.Load(), err, cb.State("acme", "sentinel", "openai"))
		}

		// Non-retryable error stops immediately on attempt 1 (no retries).
		attempts.Store(0)
		err = cb.Execute(ctx, "acme", "sentinel", "openai", func(context.Context) error {
			attempts.Add(1)
			return errors.New("400 bad request")
		})
		if err == nil || attempts.Load() != 1 {
			t.Fatalf("non-retryable error must not retry, attempts=%d err=%v", attempts.Load(), err)
		}

		// Context canceled during retry backoff records failure and opens breaker (2nd consecutive failure).
		slowCB := NewCircuitBreaker(config.CircuitBreakerConfig{
			FailureThreshold: 1,
			ResetTimeout:     5 * time.Second,
			HalfOpenProbes:   1,
			MaxRetries:       3,
			BaseBackoff:      500 * time.Millisecond,
			MaxBackoff:       time.Second,
		}, clock)
		cancelCtx, cancel := context.WithCancel(ctx)
		go func() {
			time.Sleep(15 * time.Millisecond)
			cancel()
		}()
		err = slowCB.Execute(cancelCtx, "acme", "sentinel", "gemini", func(context.Context) error {
			return &RetryableError{Err: errors.New("503")}
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled during backoff, got %v", err)
		}
		if slowCB.State("acme", "sentinel", "gemini") != CircuitOpen {
			t.Fatalf("canceled backoff must record failure and open circuit, state=%s", slowCB.State("acme", "sentinel", "gemini"))
		}

		// Advance past ResetTimeout -> HalfOpen probe FAILS -> immediately re-opens circuit!
		now = now.Add(6 * time.Second)
		if slowCB.State("acme", "sentinel", "gemini") != CircuitHalfOpen {
			t.Fatalf("expected HalfOpen after ResetTimeout, got %s", slowCB.State("acme", "sentinel", "gemini"))
		}
		err = slowCB.Execute(ctx, "acme", "sentinel", "gemini", func(context.Context) error {
			return errors.New("still failing")
		})
		if err == nil || slowCB.State("acme", "sentinel", "gemini") != CircuitOpen {
			t.Fatalf("failed HalfOpen probe must re-open breaker, state=%s err=%v", slowCB.State("acme", "sentinel", "gemini"), err)
		}

		// HalfOpen capacity check: with HalfOpenProbes=1, 2nd concurrent probe gets ErrCircuitOpen.
		now = now.Add(6 * time.Second)
		started := make(chan struct{})
		release := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = slowCB.Execute(ctx, "acme", "sentinel", "gemini", func(context.Context) error {
				close(started)
				<-release
				return nil
			})
		}()
		<-started
		if err := slowCB.Execute(ctx, "acme", "sentinel", "gemini", func(context.Context) error { return nil }); !errors.Is(err, kernel.ErrCircuitOpen) {
			t.Fatalf("exceeding HalfOpenProbes capacity must fail with ErrCircuitOpen, got %v", err)
		}
		close(release)
		wg.Wait()
		if slowCB.State("acme", "sentinel", "gemini") != CircuitClosed {
			t.Fatalf("expected Closed after probe succeeded, got %s", slowCB.State("acme", "sentinel", "gemini"))
		}

		// HalfOpenProbes=2 requires 2 successes to close.
		_ = cb.Execute(ctx, "acme", "sentinel", "openai", func(context.Context) error { return errors.New("fail 2") })
		if cb.State("acme", "sentinel", "openai") != CircuitOpen {
			t.Fatalf("expected Open after 2nd failure, got %s", cb.State("acme", "sentinel", "openai"))
		}
		now = now.Add(6 * time.Second)
		if err := cb.Execute(ctx, "acme", "sentinel", "openai", func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if cb.State("acme", "sentinel", "openai") != CircuitHalfOpen {
			t.Fatalf("expected HalfOpen after 1 of 2 probes, got %s", cb.State("acme", "sentinel", "openai"))
		}
		if err := cb.Execute(ctx, "acme", "sentinel", "openai", func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if cb.State("acme", "sentinel", "openai") != CircuitClosed {
			t.Fatalf("expected Closed after 2 of 2 probes, got %s", cb.State("acme", "sentinel", "openai"))
		}

		// Invalid breaker state fails closed.
		cb.mu.Lock()
		cb.buckets[breakerKey("acme", "sentinel", "corrupt")] = &breakerBucket{state: CircuitState("bogus")}
		cb.mu.Unlock()
		if err := cb.Execute(ctx, "acme", "sentinel", "corrupt", func(context.Context) error { return nil }); !errors.Is(err, kernel.ErrCircuitOpen) {
			t.Fatalf("invalid circuit state must fail closed with ErrCircuitOpen, got %v", err)
		}
	})

	t.Run("token_budget_invalid_configs_max_calls_usage_and_window", func(t *testing.T) {
		badConfigs := []BudgetConfig{
			{MaxTokensPerCycle: 0, WindowTokenBudget: 100, WindowDuration: time.Minute},
			{MaxTokensPerCycle: 200, WindowTokenBudget: 100, WindowDuration: time.Minute},
			{MaxTokensPerCycle: 100, WindowTokenBudget: 200, WindowDuration: 0},
		}
		for _, bc := range badConfigs {
			if _, err := NewTokenBudget(bc, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
				t.Fatalf("invalid BudgetConfig %+v expected ErrInvalidConfig, got %v", bc, err)
			}
		}

		now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time { return now }
		b, err := NewTokenBudget(BudgetConfig{
			MaxTokensPerCycle: 200,
			WindowTokenBudget: 1000,
			WindowDuration:    time.Minute,
			MaxCallsPerWindow: 2,
		}, clock)
		if err != nil {
			t.Fatal(err)
		}

		// Default clock constructor check.
		if _, err := NewTokenBudget(BudgetConfig{MaxTokensPerCycle: 10, WindowTokenBudget: 20, WindowDuration: time.Second}, nil); err != nil {
			t.Fatalf("NewTokenBudget nil clock failed: %v", err)
		}

		// requestedMaxTokens <= 0 defaults to MaxTokensPerCycle.
		capped, err := b.CheckBeforeCall("acme", "sentinel", 0)
		if err != nil || capped != 200 {
			t.Fatalf("expected 200 for requestedMaxTokens=0, got %d err=%v", capped, err)
		}

		// Record usage with TotalTokens=0 uses PromptTokens+CompletionTokens.
		b.RecordUsage("acme", "sentinel", kernel.TokenUsage{PromptTokens: 30, CompletionTokens: 20})
		// Record usage with all zeros records minimum 1 token.
		b.RecordUsage("acme", "sentinel", kernel.TokenUsage{})

		toks, calls := b.UsedInWindow("acme", "sentinel")
		if toks != 51 || calls != 2 {
			t.Fatalf("expected (51, 2) in window, got (%d, %d)", toks, calls)
		}

		// MaxCallsPerWindow=2 exceeded even though token budget still has 949 remaining.
		if _, err := b.CheckBeforeCall("acme", "sentinel", 10); !errors.Is(err, kernel.ErrTokenBudgetExceeded) {
			t.Fatalf("max calls per window exceeded must fail with ErrTokenBudgetExceeded, got %v", err)
		}

		now = now.Add(61 * time.Second)
		toks, calls = b.UsedInWindow("acme", "sentinel")
		if toks != 0 || calls != 0 {
			t.Fatalf("expected (0, 0) after window elapsed, got (%d, %d)", toks, calls)
		}
	})

	t.Run("guarded_decider_nil_inner_budget_and_breaker_errors", func(t *testing.T) {
		if _, err := NewGuardedDecider("openai", nil, nil, nil); !errors.Is(err, kernel.ErrInvalidConfig) {
			t.Fatalf("nil inner StructuredDecider must fail with ErrInvalidConfig, got %v", err)
		}

		var innerCalls int
		var innerErr error
		inner := deciderFunc(func(_ context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
			innerCalls++
			if innerErr != nil {
				return kernel.CognitiveResponse{}, innerErr
			}
			return kernel.CognitiveResponse{
				Usage:    kernel.TokenUsage{TotalTokens: 50},
				Provider: "mock",
				Model:    "m",
			}, nil
		})

		// Without budget or breaker.
		bare, err := NewGuardedDecider("mock", inner, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bare.Decide(ctx, richCognitiveRequest()); err != nil || innerCalls != 1 {
			t.Fatalf("bare GuardedDecider failed: calls=%d err=%v", innerCalls, err)
		}

		// With budget and breaker.
		budget, _ := NewTokenBudget(BudgetConfig{
			MaxTokensPerCycle: 100, WindowTokenBudget: 100, WindowDuration: time.Minute, MaxCallsPerWindow: 2,
		}, nil)
		breaker := NewCircuitBreaker(config.CircuitBreakerConfig{FailureThreshold: 1, ResetTimeout: time.Hour}, nil)
		gd, err := NewGuardedDecider("mock", inner, budget, breaker)
		if err != nil {
			t.Fatal(err)
		}
		if gd.Breaker() != breaker || gd.Budget() != budget {
			t.Fatal("Breaker()/Budget() accessors returned wrong pointers")
		}

		// Inner failure trips breaker and does NOT record token usage.
		innerErr = errors.New("upstream boom")
		if _, err := gd.Decide(ctx, richCognitiveRequest()); err == nil {
			t.Fatal("expected inner error")
		}
		if toks, calls := budget.UsedInWindow("acme", "sentinel"); toks != 0 || calls != 0 {
			t.Fatalf("failed call must not consume budget, got toks=%d calls=%d", toks, calls)
		}

		// Open breaker rejects without invoking inner.
		callsBefore := innerCalls
		if _, err := gd.Decide(ctx, richCognitiveRequest()); !errors.Is(err, kernel.ErrCircuitOpen) || innerCalls != callsBefore {
			t.Fatalf("open breaker must reject with ErrCircuitOpen without calling inner, err=%v", err)
		}

		// Exhausted budget rejects without invoking inner.
		budget.RecordUsage("acme", "sentinel", kernel.TokenUsage{TotalTokens: 100})
		if _, err := gd.Decide(ctx, richCognitiveRequest()); !errors.Is(err, kernel.ErrTokenBudgetExceeded) || innerCalls != callsBefore {
			t.Fatalf("exhausted budget must reject with ErrTokenBudgetExceeded, err=%v", err)
		}
	})
}

type deciderFunc func(context.Context, kernel.CognitiveRequest) (kernel.CognitiveResponse, error)

func (f deciderFunc) Decide(ctx context.Context, req kernel.CognitiveRequest) (kernel.CognitiveResponse, error) {
	return f(ctx, req)
}
