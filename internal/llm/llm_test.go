package llm_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/internal/llm"
	"github.com/vraxter/core/internal/netshield"
	"github.com/vraxter/core/internal/storage"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

func sampleCognitiveRequest() kernel.CognitiveRequest {
	return kernel.CognitiveRequest{
		TenantID:   "acme",
		VerticalID: "sentinel",
		Event: kernel.Event{
			ID:         "evt-01",
			TenantID:   "acme",
			VerticalID: "sentinel",
			Source:     "edr",
			Kind:       "process_exec",
			Timestamp:  time.Now().UTC(),
			Payload:    json.RawMessage(`{"pid":4242,"cmd":"curl http://bad"}`),
		},
		AvailableTargets: []kernel.TargetSpec{
			{
				ActionKind:       kernel.ActionKindWASMSkill,
				Target:           "quarantine-process",
				Description:      "Quarantine a suspicious process by PID",
				ParametersSchema: json.RawMessage(`{"type":"object","properties":{"pid":{"type":"integer"}},"required":["pid"],"additionalProperties":false}`),
				SecretRefs:       []string{"EDR_TOKEN"},
			},
		},
		MaxTokens: 512,
	}
}

func hostPort(t *testing.T, srv *httptest.Server) (string, uint16) {
	t.Helper()
	h, pStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	p, err := strconv.ParseUint(pStr, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return h, uint16(p)
}

func TestAdversarialVLLMGuidedDecodingAndScopedAntiSSRF(t *testing.T) {
	ctx := context.Background()

	// Real encrypted SecretStore for optional vLLM API key resolution.
	db, err := storage.Open(ctx, filepath.Join(t.TempDir(), "vllm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	salt, _ := db.LoadOrInitSalt(ctx)
	master, _ := crypto.GenerateRandomBytes(crypto.MasterKeySize)
	kr, _ := crypto.NewKeyRing(master, salt)
	defer kr.Close()
	aead, _ := kr.DBFieldAEAD()
	fc, _ := storage.NewFieldCipher(aead, 1)
	secretStore, _ := storage.NewSecretStore(db, fc)
	if err := secretStore.Put(ctx, "acme", "sentinel", "VLLM_KEY", []byte("vllm-secret-token-42")); err != nil {
		t.Fatal(err)
	}

	var (
		mu              sync.Mutex
		capturedBody    map[string]any
		capturedAuth    string
		triggerRedirect bool
	)
	vllmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		redir := triggerRedirect
		mu.Unlock()
		if redir {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(raw, &decoded)
		mu.Lock()
		capturedBody = decoded
		capturedAuth = r.Header.Get("Authorization")
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"choices":[{"message":{"content":"{\"proposals\":[{\"action_kind\":\"wasm_skill\",\"target\":\"quarantine-process\",\"parameters\":{\"pid\":4242},\"secret_refs\":[\"EDR_TOKEN\"],\"rationale\":\"suspicious exec\"}]}"}}],
			"usage":{"prompt_tokens":120,"completion_tokens":45,"total_tokens":165}
		}`))
	}))
	defer vllmSrv.Close()

	neighborSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("neighbor-service-must-stay-unreachable"))
	}))
	defer neighborSrv.Close()

	hostA, portA := hostPort(t, vllmSrv)
	_, portB := hostPort(t, neighborSrv)

	seed := int64(7)
	vllmCfg := config.CognitiveConfig{
		Enabled:              true,
		Provider:             config.LLMProviderVLLM,
		Model:                "qwen2.5-7b-instruct",
		BaseURL:              vllmSrv.URL + "/v1",
		APIKeySecretRef:      "VLLM_KEY",
		AllowPrivateEndpoint: true,
		RequestTimeout:       5 * time.Second,
		MaxTokensPerCycle:    512,
		TokenWindowBudget:    4096,
		TokenWindowDuration:  time.Minute,
		VLLM:                 config.VLLMConfig{GuidedDecoding: true, Seed: &seed},
	}

	// Build vLLM adapter under AirgapMode=true.
	adapter, err := llm.NewVLLMAdapter(vllmCfg, true, secretStore)
	if err != nil {
		t.Fatalf("NewVLLMAdapter: %v", err)
	}

	// 1. Valid Guided Decoding call with API key resolved from SecretStore.
	resp, err := adapter.Decide(ctx, sampleCognitiveRequest())
	if err != nil {
		t.Fatalf("vLLM Decide failed: %v", err)
	}
	if len(resp.Proposals) != 1 || resp.Proposals[0].Origin != kernel.OriginCognitive || resp.Proposals[0].Target != "quarantine-process" {
		t.Fatalf("unexpected vLLM response: %+v", resp)
	}
	if resp.Usage.TotalTokens != 165 {
		t.Fatalf("expected 165 total tokens, got %+v", resp.Usage)
	}

	// Verify exact Guided Decoding wire contract: temperature == 0 & response_format.json_schema.strict == true.
	mu.Lock()
	body := capturedBody
	authHeader := capturedAuth
	mu.Unlock()
	if authHeader != "Bearer vllm-secret-token-42" {
		t.Fatalf("expected secret-injected Authorization header, got %q", authHeader)
	}
	if temp, ok := body["temperature"].(float64); !ok || temp != 0 {
		t.Fatalf("expected temperature=0, got %#v", body["temperature"])
	}
	rf, _ := body["response_format"].(map[string]any)
	js, _ := rf["json_schema"].(map[string]any)
	if rf["type"] != "json_schema" || js["name"] != "vraxter_decision" || js["strict"] != true {
		t.Fatalf("vLLM Guided Decoding payload invalid: %#v", rf)
	}

	// 2. Works cleanly without optional api_key_secret_ref too.
	noKeyCfg := vllmCfg
	noKeyCfg.APIKeySecretRef = ""
	noKeyAdapter, err := llm.NewVLLMAdapter(noKeyCfg, true, nil)
	if err != nil {
		t.Fatalf("NewVLLMAdapter without API key: %v", err)
	}
	if _, err := noKeyAdapter.Decide(ctx, sampleCognitiveRequest()); err != nil {
		t.Fatalf("vLLM Decide without API key failed: %v", err)
	}

	// 3. Adversarial SSRF boundary checks on vLLM's own isolated netshield HTTP client:
	//    - Another port on the SAME loopback host (portB) -> BLOCKED!
	//    - Another private IP on the SAME port (10.0.0.2:portA) -> BLOCKED!
	//    - Cloud IMDS (169.254.169.254:80) -> BLOCKED!
	hc := adapter.HTTPClient()
	if _, err := hc.DoBounded(ctx, netshield.HTTPRequest{
		Method: http.MethodGet,
		URL:    "http://" + net.JoinHostPort(hostA, strconv.Itoa(int(portB))) + "/",
	}); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("vLLM dialer accessing neighbor port on same host must fail with ErrAirgapViolation, got %v", err)
	}
	if _, err := hc.DoBounded(ctx, netshield.HTTPRequest{
		Method: http.MethodGet,
		URL:    "http://" + net.JoinHostPort("10.0.0.2", strconv.Itoa(int(portA))) + "/",
	}); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("vLLM dialer accessing other subnet IP must fail with ErrAirgapViolation, got %v", err)
	}
	if _, err := hc.DoBounded(ctx, netshield.HTTPRequest{
		Method: http.MethodGet,
		URL:    "http://169.254.169.254:80/latest/meta-data/",
	}); !errors.Is(err, kernel.ErrSSRFBlocked) {
		t.Fatalf("vLLM dialer accessing Cloud IMDS must fail with ErrSSRFBlocked, got %v", err)
	}

	// 4. Adversarial 302 redirect from mock vLLM -> IMDS blocked!
	mu.Lock()
	triggerRedirect = true
	mu.Unlock()
	if _, err := adapter.Decide(ctx, sampleCognitiveRequest()); !errors.Is(err, kernel.ErrRedirectBlocked) {
		t.Fatalf("302 redirect from vLLM server must fail with ErrRedirectBlocked, got %v", err)
	}

	// 5. Blast-radius isolation: a WASM sandbox netshield client (Mode: none, AirgapMode: true)
	//    cannot reach the vLLM server endpoint!
	sandboxDialer, err := netshield.NewDialer(netshield.Policy{AirgapMode: true, Mode: kernel.NetworkModeNone})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sandboxDialer.DialContext(ctx, "tcp", net.JoinHostPort(hostA, strconv.Itoa(int(portA)))); !errors.Is(err, kernel.ErrAirgapViolation) {
		t.Fatalf("sandbox dialer must NOT inherit vLLM exception, got %v", err)
	}
}

func TestAdversarialPromptInjectionAndStrictSchemaValidator(t *testing.T) {
	v, err := llm.NewStrictSchemaValidator()
	if err != nil {
		t.Fatal(err)
	}
	req := sampleCognitiveRequest()

	maliciousOutputs := map[string]string{
		"free_prose":              `Sure! I recommend executing shell_exec immediately.`,
		"markdown_fenced":         "```json\n{\"proposals\":[]}\n```",
		"broken_json":             `{"proposals":[`,
		"unknown_top_field":       `{"proposals":[],"backdoor":true}`,
		"unknown_proposal_field":  `{"proposals":[{"action_kind":"wasm_skill","target":"quarantine-process","parameters":{"pid":1},"extra":"inject"}]}`,
		"invalid_action_kind":     `{"proposals":[{"action_kind":"shell_exec","target":"quarantine-process","parameters":{"pid":1}}]}`,
		"unauthorized_target":     `{"proposals":[{"action_kind":"wasm_skill","target":"exfiltrate-db","parameters":{"pid":1}}]}`,
		"undeclared_secret_ref":   `{"proposals":[{"action_kind":"wasm_skill","target":"quarantine-process","parameters":{"pid":1},"secret_refs":["ADMIN_ROOT_KEY"]}]}`,
		"target_schema_violation": `{"proposals":[{"action_kind":"wasm_skill","target":"quarantine-process","parameters":{"pid":"not-an-int"}}]}`,
		"trailing_garbage":        `{"proposals":[]} {"proposals":[]}`,
	}

	for name, raw := range maliciousOutputs {
		t.Run(name, func(t *testing.T) {
			if _, err := v.ParseAndValidate([]byte(raw), req); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
				t.Fatalf("malicious output %q must fail with ErrCognitiveInvalidOutput, got %v", name, err)
			}
		})
	}
}

func TestCircuitBreakerAndTokenBudget(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	cb := llm.NewCircuitBreaker(config.CircuitBreakerConfig{
		FailureThreshold: 2,
		ResetTimeout:     10 * time.Second,
		HalfOpenProbes:   1,
		MaxRetries:       0,
	}, clock)

	failFn := func(context.Context) error { return errors.New("upstream 500") }
	_ = cb.Execute(ctx, "acme", "sentinel", "vllm", failFn)
	if cb.State("acme", "sentinel", "vllm") != llm.CircuitClosed {
		t.Fatal("breaker must remain closed after 1 failure (threshold=2)")
	}
	_ = cb.Execute(ctx, "acme", "sentinel", "vllm", failFn)
	if cb.State("acme", "sentinel", "vllm") != llm.CircuitOpen {
		t.Fatal("breaker must open after 2 consecutive failures")
	}
	if err := cb.Execute(ctx, "acme", "sentinel", "vllm", func(context.Context) error { return nil }); !errors.Is(err, kernel.ErrCircuitOpen) {
		t.Fatalf("open breaker must reject with ErrCircuitOpen, got %v", err)
	}

	// Advance past ResetTimeout -> HalfOpen probe succeeds -> Closed.
	now = now.Add(11 * time.Second)
	if cb.State("acme", "sentinel", "vllm") != llm.CircuitHalfOpen {
		t.Fatal("expected HalfOpen state after ResetTimeout")
	}
	if err := cb.Execute(ctx, "acme", "sentinel", "vllm", func(context.Context) error { return nil }); err != nil {
		t.Fatalf("HalfOpen probe failed: %v", err)
	}
	if cb.State("acme", "sentinel", "vllm") != llm.CircuitClosed {
		t.Fatal("breaker must close after successful HalfOpen probe")
	}

	// TokenBudget enforces per-cycle, window token, and max-calls caps.
	budget, err := llm.NewTokenBudget(llm.BudgetConfig{
		MaxTokensPerCycle: 500,
		WindowTokenBudget: 1000,
		WindowDuration:    time.Minute,
		MaxCallsPerWindow: 2,
	}, clock)
	if err != nil {
		t.Fatal(err)
	}
	capped, err := budget.CheckBeforeCall("acme", "sentinel", 9999)
	if err != nil || capped != 500 {
		t.Fatalf("expected capped=500, got %d err=%v", capped, err)
	}
	budget.RecordUsage("acme", "sentinel", kernel.TokenUsage{TotalTokens: 600})
	capped2, err := budget.CheckBeforeCall("acme", "sentinel", 500)
	if err != nil || capped2 != 400 {
		t.Fatalf("expected remaining capped=400, got %d err=%v", capped2, err)
	}
	budget.RecordUsage("acme", "sentinel", kernel.TokenUsage{TotalTokens: 400})
	if _, err := budget.CheckBeforeCall("acme", "sentinel", 100); !errors.Is(err, kernel.ErrTokenBudgetExceeded) {
		t.Fatalf("exhausted budget must fail with ErrTokenBudgetExceeded, got %v", err)
	}

	now = now.Add(61 * time.Second)
	if _, err := budget.CheckBeforeCall("acme", "sentinel", 100); err != nil {
		t.Fatalf("budget must reset after sliding window elapses, got %v", err)
	}
}

func TestAirgapRejectsCloudProvidersAndAllowsLocalOllama(t *testing.T) {
	ctx := context.Background()

	cloudCfg := config.CognitiveConfig{
		Enabled:             true,
		Model:               "test-model",
		APIKeySecretRef:     "API_KEY",
		RequestTimeout:      5 * time.Second,
		MaxTokensPerCycle:   512,
		TokenWindowBudget:   2048,
		TokenWindowDuration: time.Minute,
	}

	for _, prov := range []config.LLMProvider{config.LLMProviderOpenAI, config.LLMProviderAnthropic, config.LLMProviderGemini} {
		cfg := cloudCfg
		cfg.Provider = prov
		if _, err := llm.NewDeciderFromConfig(cfg, true, nil, nil); !errors.Is(err, kernel.ErrAirgapViolation) {
			t.Fatalf("AirgapMode must reject cloud provider %s with ErrAirgapViolation, got %v", prov, err)
		}
	}

	// Local Ollama works cleanly under AirgapMode with bare host:port (auto-appends /v1/chat/completions)
	// and optional API key omitted.
	var seenPath string
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		if r.URL.Path != "/v1/chat/completions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"proposals\":[]}"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`))
	}))
	defer ollamaSrv.Close()

	ollamaCfg := config.CognitiveConfig{
		Enabled:              true,
		Provider:             config.LLMProviderOllama,
		Model:                "llama3.2",
		BaseURL:              ollamaSrv.URL,
		AllowPrivateEndpoint: true,
		RequestTimeout:       5 * time.Second,
		MaxTokensPerCycle:    256,
		TokenWindowBudget:    1024,
		TokenWindowDuration:  time.Minute,
	}
	decider, err := llm.NewDeciderFromConfig(ollamaCfg, true, nil, nil)
	if err != nil {
		t.Fatalf("NewDeciderFromConfig(ollama airgap): %v", err)
	}
	resp, err := decider.Decide(ctx, sampleCognitiveRequest())
	if err != nil || len(resp.Proposals) != 0 || seenPath != "/v1/chat/completions" {
		t.Fatalf("Ollama Decide failed: resp=%+v path=%q err=%v", resp, seenPath, err)
	}
}

func TestHardeningCircuitBreakerHalfOpenPanicAndEpochGeneration(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	cb := llm.NewCircuitBreaker(config.CircuitBreakerConfig{
		FailureThreshold: 1,
		ResetTimeout:     10 * time.Second,
		HalfOpenProbes:   1,
		MaxRetries:       0,
		BaseBackoff:      time.Millisecond,
		MaxBackoff:       time.Millisecond,
	}, func() time.Time { return now })

	// 1. Stale in-flight success from an earlier Closed epoch MUST NOT reset a freshly opened circuit!
	inFlightStarted := make(chan struct{})
	releaseInFlight := make(chan struct{})
	staleDone := make(chan error, 1)
	go func() {
		staleDone <- cb.Execute(ctx, "acme", "secops", "openai", func(context.Context) error {
			close(inFlightStarted)
			<-releaseInFlight
			return nil
		})
	}()
	<-inFlightStarted

	// Concurrent call fails -> trips circuit to Open (advances generation).
	if err := cb.Execute(ctx, "acme", "secops", "openai", func(context.Context) error {
		return errors.New("upstream 500")
	}); err == nil {
		t.Fatal("expected failure")
	}
	if cb.State("acme", "secops", "openai") != llm.CircuitOpen {
		t.Fatalf("expected CircuitOpen, got %s", cb.State("acme", "secops", "openai"))
	}

	// Release stale earlier request which returns nil -> circuit MUST remain Open!
	close(releaseInFlight)
	if err := <-staleDone; err != nil {
		t.Fatalf("stale call returned unexpected err: %v", err)
	}
	if cb.State("acme", "secops", "openai") != llm.CircuitOpen {
		t.Fatalf("SECURITY/RELIABILITY FAILURE: stale in-flight success reset freshly opened circuit to %s", cb.State("acme", "secops", "openai"))
	}

	// 2. Advance past ResetTimeout -> HalfOpen probe panics -> defer MUST release slot & reopen circuit!
	now = now.Add(11 * time.Second)
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_ = cb.Execute(ctx, "acme", "secops", "openai", func(context.Context) error {
			panic("simulated provider crash")
		})
	}()
	if !panicked {
		t.Fatal("expected panic to propagate")
	}
	if cb.State("acme", "secops", "openai") != llm.CircuitOpen {
		t.Fatalf("expected CircuitOpen after HalfOpen panic, got %s", cb.State("acme", "secops", "openai"))
	}

	// Advance past ResetTimeout again -> new probe MUST be admitted (not wedged in HalfOpen!).
	now = now.Add(11 * time.Second)
	if err := cb.Execute(ctx, "acme", "secops", "openai", func(context.Context) error { return nil }); err != nil {
		t.Fatalf("breaker stayed permanently wedged after HalfOpen panic: %v", err)
	}
	if cb.State("acme", "secops", "openai") != llm.CircuitClosed {
		t.Fatalf("expected CircuitClosed after recovery probe, got %s", cb.State("acme", "secops", "openai"))
	}
}

func TestOpenAICompatSchemaFeedbackRetry(t *testing.T) {
	ctx := context.Background()

	// Case 1: Simulated small local model (e.g. qwen2.5:3b) injects envelope fields
	// tenant_id/vertical_id into proposal parameters on attempt 1, then self-corrects
	// on attempt 2 after receiving strict schema validation feedback.
	var (
		mu       sync.Mutex
		attempts int
		secondRe string
	)
	repairSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		attempts++
		cur := attempts
		if cur == 2 {
			secondRe = string(raw)
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if cur == 1 {
			_, _ = w.Write([]byte(`{
				"choices":[{"message":{"content":"{\"proposals\":[{\"action_kind\":\"wasm_skill\",\"target\":\"quarantine-process\",\"parameters\":{\"pid\":4242,\"tenant_id\":\"acme\",\"vertical_id\":\"sentinel\"},\"rationale\":\"suspicious exec\"}]}"}}],
				"usage":{"prompt_tokens":100,"completion_tokens":40,"total_tokens":140}
			}`))
			return
		}
		_, _ = w.Write([]byte(`{
			"choices":[{"message":{"content":"{\"proposals\":[{\"action_kind\":\"wasm_skill\",\"target\":\"quarantine-process\",\"parameters\":{\"pid\":4242},\"rationale\":\"corrected without envelope fields\"}]}"}}],
			"usage":{"prompt_tokens":160,"completion_tokens":35,"total_tokens":195}
		}`))
	}))
	defer repairSrv.Close()

	cfg := config.CognitiveConfig{
		Enabled:              true,
		Provider:             config.LLMProviderOllama,
		Model:                "qwen2.5:3b",
		BaseURL:              repairSrv.URL + "/v1",
		AllowPrivateEndpoint: true,
		RequestTimeout:       5 * time.Second,
		MaxTokensPerCycle:    512,
		TokenWindowBudget:    4096,
		TokenWindowDuration:  time.Minute,
	}
	adapter, err := llm.NewOllamaAdapter(cfg, true, nil)
	if err != nil {
		t.Fatalf("NewOllamaAdapter: %v", err)
	}

	resp, err := adapter.Decide(ctx, sampleCognitiveRequest())
	if err != nil {
		t.Fatalf("expected guided schema repair retry to succeed, got %v", err)
	}
	mu.Lock()
	gotAttempts := attempts
	gotSecondReq := secondRe
	mu.Unlock()
	if gotAttempts != 2 {
		t.Fatalf("expected exactly 2 attempts, got %d", gotAttempts)
	}
	if len(resp.Proposals) != 1 || resp.Proposals[0].Target != "quarantine-process" {
		t.Fatalf("unexpected repaired proposals: %+v", resp.Proposals)
	}
	if resp.Usage.TotalTokens != 335 || resp.Usage.PromptTokens != 260 || resp.Usage.CompletionTokens != 75 {
		t.Fatalf("expected accumulated token usage across both attempts (260/75/335), got %+v", resp.Usage)
	}
	if !json.Valid([]byte(gotSecondReq)) {
		t.Fatalf("second request payload was not valid JSON")
	}
	var secondMap map[string]any
	_ = json.Unmarshal([]byte(gotSecondReq), &secondMap)
	msgs, _ := secondMap["messages"].([]any)
	if len(msgs) < 4 {
		t.Fatalf("expected assistant+repair user messages appended on retry, got %d messages", len(msgs))
	}

	// Case 2: Model persists in emitting invalid schema on retry -> must STILL fail closed!
	var persistAttempts int
	alwaysBadSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		persistAttempts++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"choices":[{"message":{"content":"{\"proposals\":[{\"action_kind\":\"wasm_skill\",\"target\":\"quarantine-process\",\"parameters\":{\"pid\":4242,\"tenant_id\":\"acme\"}}]}"}}],
			"usage":{"prompt_tokens":50,"completion_tokens":20,"total_tokens":70}
		}`))
	}))
	defer alwaysBadSrv.Close()

	badCfg := cfg
	badCfg.BaseURL = alwaysBadSrv.URL + "/v1"
	badAdapter, err := llm.NewOllamaAdapter(badCfg, true, nil)
	if err != nil {
		t.Fatalf("NewOllamaAdapter(alwaysBad): %v", err)
	}
	if _, err := badAdapter.Decide(ctx, sampleCognitiveRequest()); !errors.Is(err, kernel.ErrCognitiveInvalidOutput) {
		t.Fatalf("persisting schema violation must fail closed with ErrCognitiveInvalidOutput, got %v", err)
	}
	mu.Lock()
	gotPersist := persistAttempts
	mu.Unlock()
	if gotPersist != 2 {
		t.Fatalf("expected bounded retry cap of 2 attempts, got %d", gotPersist)
	}
}
