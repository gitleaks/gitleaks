package rules

import (
	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/cmd/generate/secrets"
	"github.com/zricethezav/gitleaks/v8/config"
)

func XenditSecretKey() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "xendit-secret-key",
		Description: "Identified a Xendit Secret API Key, which can perform API requests on behalf of a Xendit account, risking unauthorized payments and payouts.",
		// Live keys start with "xnd_production_", test keys with "xnd_development_".
		// Public keys ("xnd_public_...") are meant for front-end code, so they are not matched.
		Regex:   utils.GenerateUniqueTokenRegex(`xnd_(?:development|production)_[0-9a-zA-Z+/=]{40,100}`, false),
		Entropy: 3,
		Keywords: []string{
			"xnd_development_",
			"xnd_production_",
		},
	}

	// validate
	tps := utils.GenerateSampleSecrets("xendit", "xnd_development_"+secrets.NewSecret(utils.AlphaNumeric("56")))
	tps = append(tps, utils.GenerateSampleSecrets("xendit", "xnd_production_"+secrets.NewSecret(utils.AlphaNumeric("60")))...)
	tps = append(tps,
		// Sample key from the Xendit API docs.
		`XENDIT_SECRET_KEY=xnd_development_P4qDfOss0OCpl8RtKrROHjaQYNCk9dN5lSfk+R1l9Wbe+rSiCwZ3jw==`, // gitleaks:allow
	)
	fps := []string{
		// Public keys are not secret.
		`const publicKey = "xnd_public_development_` + secrets.NewSecret(utils.AlphaNumeric("56")) + `"`,
		// Too short.
		`XENDIT_SECRET_KEY=xnd_development_abc123`,
		// Placeholder.
		`XENDIT_SECRET_KEY=xnd_development_XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX`,
	}
	return utils.Validate(r, tps, fps)
}
