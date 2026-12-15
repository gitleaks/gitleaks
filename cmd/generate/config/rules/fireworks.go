package rules

import (
	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"

	"github.com/zricethezav/gitleaks/v8/config"
)

func FireworksAI() *config.Rule {
	// Define Rule
	r := config.Rule{
		RuleID:      "fireworks-ai-api-key",
		Description: "Detected a Fireworks AI API key, which could lead to unauthorized access to Fireworks AI models and data exposure.",
		Regex:       utils.GenerateUniqueTokenRegex(`fw_[a-zA-Z0-9]{20,40}`, false),
		Keywords:    []string{"fw_"},
		Entropy:     3.5,
	}

	// validate
	tps := utils.GenerateSampleSecrets("fireworks", "fw_1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P")
	fps := []string{
		"FIREWORKS_API_KEY=fw_xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
	}
	return utils.Validate(r, tps, fps)
}
