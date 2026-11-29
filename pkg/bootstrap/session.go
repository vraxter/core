package bootstrap

import (
	"strings"
	"sync"

	"github.com/vraxter/core/internal/crypto"
	"github.com/vraxter/core/pkg/config"
	"github.com/vraxter/core/pkg/kernel"
)

// Session is a deterministic, UI-agnostic state machine driving Vraxter Core
// initialization through CurrentStep -> Submit -> Commit.
type Session struct {
	mu             sync.Mutex
	profile        Profile
	profileSet     bool
	tenantID       string
	tenantSet      bool
	verticalID     string
	verticalSet    bool
	provider       config.LLMProvider
	providerSet    bool
	model          string
	modelSet       bool
	baseURL        string
	baseURLSet     bool
	apiKey         []byte
	apiKeySet      bool
	adminPrincipal string
	adminSet       bool
	transport      TransportMode
	transportSet   bool
}

// NewSession constructs a fresh bootstrap state machine at the first step.
func NewSession() *Session {
	return &Session{}
}

// Reset clears all collected answers and explicitly zeroizes any in-memory
// secret material before returning the state machine to step 1.
func (s *Session) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.zeroSecretLocked()
	s.profile = ""
	s.profileSet = false
	s.tenantID = ""
	s.tenantSet = false
	s.verticalID = ""
	s.verticalSet = false
	s.provider = ""
	s.providerSet = false
	s.model = ""
	s.modelSet = false
	s.baseURL = ""
	s.baseURLSet = false
	s.apiKeySet = false
	s.adminPrincipal = ""
	s.adminSet = false
	s.transport = ""
	s.transportSet = false
}

// CurrentStep returns the next unanswered Step descriptor and true, or (nil, false)
// once all steps required for the active profile/branch have been completed.
func (s *Session) CurrentStep() (*Step, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.currentStepLocked()
}

// Submit validates and applies answer to the active step. Invalid inputs leave
// the state machine unchanged and return a typed sentinel kernel error.
func (s *Session) Submit(answer string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	step, ok := s.currentStepLocked()
	if !ok {
		return kernel.WrapError(kernel.ErrInvalidInput, "bootstrap.Submit", "bootstrap session is already complete")
	}

	raw := answer
	if step.Kind != StepSecret {
		raw = strings.TrimSpace(answer)
		if raw == "" && step.Default != "" {
			raw = step.Default
		}
	}

	switch step.ID {
	case StepIDProfile:
		p := Profile(strings.ToLower(raw))
		if p != ProfileAirgap && p != ProfileCloud && p != ProfileDeterministic {
			return kernel.WrapError(kernel.ErrInvalidInput, "bootstrap.Submit", "profile must be airgap, cloud, or deterministic")
		}
		s.profile = p
		s.profileSet = true
		return nil

	case StepIDTenantID:
		t := kernel.NormalizeTenantID(raw)
		if err := kernel.ValidateTenantID(t); err != nil {
			return err
		}
		s.tenantID = t
		s.tenantSet = true
		return nil

	case StepIDVerticalID:
		if err := kernel.ValidateVerticalID(raw); err != nil {
			return err
		}
		s.verticalID = raw
		s.verticalSet = true
		return nil

	case StepIDProvider:
		prov := config.LLMProvider(strings.ToLower(raw))
		if !prov.Valid() {
			return kernel.WrapError(kernel.ErrInvalidInput, "bootstrap.Submit", "unsupported LLM provider: "+raw)
		}
		if s.profile == ProfileAirgap && prov.IsRemoteCloud() {
			return kernel.WrapError(kernel.ErrAirgapViolation, "bootstrap.Submit", "remote cloud provider "+string(prov)+" is forbidden under airgap profile")
		}
		s.provider = prov
		s.providerSet = true
		return nil

	case StepIDModel:
		if raw == "" {
			return kernel.WrapError(kernel.ErrInvalidInput, "bootstrap.Submit", "model name is required")
		}
		s.model = raw
		s.modelSet = true
		return nil

	case StepIDBaseURL:
		if err := validateStepBaseURL(s.profile, s.provider, raw); err != nil {
			return err
		}
		s.baseURL = raw
		s.baseURLSet = true
		return nil

	case StepIDAPIKey:
		trimmed := strings.TrimSpace(raw)
		if step.Required && trimmed == "" {
			return kernel.WrapError(kernel.ErrInvalidInput, "bootstrap.Submit", "api_key is required for cloud provider "+string(s.provider))
		}
		s.zeroSecretLocked()
		if trimmed != "" {
			s.apiKey = []byte(trimmed)
		}
		s.apiKeySet = true
		return nil

	case StepIDAdminPrincipal:
		if raw == "" || strings.Contains(raw, "*") || strings.ContainsAny(raw, " \t\r\n") {
			return kernel.WrapError(kernel.ErrInvalidInput, "bootstrap.Submit", "admin_principal must be non-empty and contain no wildcards or whitespace")
		}
		s.adminPrincipal = raw
		s.adminSet = true
		return nil

	case StepIDTransport:
		tm := TransportMode(strings.ToLower(raw))
		if tm != TransportUDS && tm != TransportMTLS {
			return kernel.WrapError(kernel.ErrInvalidInput, "bootstrap.Submit", "transport must be uds or mtls")
		}
		s.transport = tm
		s.transportSet = true
		return nil

	default:
		return kernel.WrapError(kernel.ErrInvalidInput, "bootstrap.Submit", "unknown bootstrap step "+step.ID)
	}
}

func (s *Session) currentStepLocked() (*Step, bool) {
	if !s.profileSet {
		return &Step{
			ID:        StepIDProfile,
			Kind:      StepSelect,
			PromptKey: "bootstrap.profile.prompt",
			Default:   string(ProfileAirgap),
			Required:  true,
			Options: []StepOption{
				{Value: string(ProfileAirgap), LabelKey: "bootstrap.profile.airgap"},
				{Value: string(ProfileCloud), LabelKey: "bootstrap.profile.cloud"},
				{Value: string(ProfileDeterministic), LabelKey: "bootstrap.profile.deterministic"},
			},
		}, true
	}
	if !s.tenantSet {
		return &Step{
			ID:        StepIDTenantID,
			Kind:      StepText,
			PromptKey: "bootstrap.tenant_id.prompt",
			Default:   kernel.DefaultTenantID,
			Required:  true,
		}, true
	}
	if !s.verticalSet {
		return &Step{
			ID:        StepIDVerticalID,
			Kind:      StepText,
			PromptKey: "bootstrap.vertical_id.prompt",
			Default:   "vraxter-sentinel",
			Required:  true,
		}, true
	}

	if s.profile != ProfileDeterministic {
		if !s.providerSet {
			opts := []StepOption{
				{Value: string(config.LLMProviderVLLM), LabelKey: "bootstrap.provider.vllm"},
				{Value: string(config.LLMProviderOllama), LabelKey: "bootstrap.provider.ollama"},
			}
			def := string(config.LLMProviderVLLM)
			if s.profile == ProfileCloud {
				opts = []StepOption{
					{Value: string(config.LLMProviderOpenAI), LabelKey: "bootstrap.provider.openai"},
					{Value: string(config.LLMProviderAnthropic), LabelKey: "bootstrap.provider.anthropic"},
					{Value: string(config.LLMProviderGemini), LabelKey: "bootstrap.provider.gemini"},
					{Value: string(config.LLMProviderVLLM), LabelKey: "bootstrap.provider.vllm"},
					{Value: string(config.LLMProviderOllama), LabelKey: "bootstrap.provider.ollama"},
				}
				def = string(config.LLMProviderOpenAI)
			}
			return &Step{
				ID:        StepIDProvider,
				Kind:      StepSelect,
				PromptKey: "bootstrap.provider.prompt",
				Default:   def,
				Options:   opts,
				Required:  true,
			}, true
		}
		if !s.modelSet {
			return &Step{
				ID:        StepIDModel,
				Kind:      StepText,
				PromptKey: "bootstrap.model.prompt",
				Default:   defaultModelForProvider(s.provider),
				Required:  true,
			}, true
		}
		if !s.baseURLSet {
			req := s.provider.IsLocalCapable()
			return &Step{
				ID:        StepIDBaseURL,
				Kind:      StepText,
				PromptKey: "bootstrap.base_url.prompt",
				Default:   defaultBaseURLForProvider(s.provider),
				Required:  req,
			}, true
		}
		if !s.apiKeySet {
			return &Step{
				ID:        StepIDAPIKey,
				Kind:      StepSecret,
				PromptKey: "bootstrap.api_key.prompt",
				Required:  s.provider.IsRemoteCloud(),
			}, true
		}
	}

	if !s.adminSet {
		return &Step{
			ID:        StepIDAdminPrincipal,
			Kind:      StepText,
			PromptKey: "bootstrap.admin_principal.prompt",
			Default:   "local-admin",
			Required:  true,
		}, true
	}
	if !s.transportSet {
		return &Step{
			ID:        StepIDTransport,
			Kind:      StepSelect,
			PromptKey: "bootstrap.transport.prompt",
			Default:   string(TransportUDS),
			Required:  true,
			Options: []StepOption{
				{Value: string(TransportUDS), LabelKey: "bootstrap.transport.uds"},
				{Value: string(TransportMTLS), LabelKey: "bootstrap.transport.mtls"},
			},
		}, true
	}
	return nil, false
}

func (s *Session) zeroSecretLocked() {
	crypto.Zeroize(s.apiKey)
	s.apiKey = nil
}
