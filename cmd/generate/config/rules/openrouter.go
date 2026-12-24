package rules

import (
	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/cmd/generate/secrets"
	"github.com/zricethezav/gitleaks/v8/config"
)

func OpenRouterAPIKey() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "openrouter-api-key",
		Description: "Identified a potential OpenRouter API Key, which could lead to unauthorized access to OpenRouter services and sensitive data exposure.",
		Regex:       utils.GenerateUniqueTokenRegex(`sk-or-v1-[a-f0-9]{64}`, true),
		Entropy:     3,
		Keywords:    []string{"sk-or-v1-"},
	}

	// validate
	tps := utils.GenerateSampleSecrets("openrouterApiKey", "sk-or-v1-"+secrets.NewSecret(utils.Hex("64")))
	return utils.Validate(r, tps, nil)
}
