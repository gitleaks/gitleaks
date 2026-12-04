package rules

import (
	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/cmd/generate/secrets"
	"github.com/zricethezav/gitleaks/v8/config"
)

func LaunchDarklyAccessToken() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "launchdarkly-access-token",
		Description: "Uncovered a Launchdarkly Access Token, potentially compromising feature flag management and application functionality.",
		Regex: utils.MergeRegexps(
			utils.GenerateSemiGenericRegex([]string{"launchdarkly"}, utils.AlphaNumericExtended("40"), true),
			// LaunchDarkly API access tokens and SDK keys are UUIDv4s
			// prefixed with `api-` or `sdk-` (e.g. `api-<uuidv4>`).
			// The prefixed format is unique enough to detect on its
			// own, without requiring the word "launchdarkly" nearby.
			// See: https://github.com/gitleaks/gitleaks/issues/1366
			utils.GenerateUniqueTokenRegex(`(?:api|sdk)-[a-z0-9]{8}-[a-z0-9]{4}-4[a-z0-9]{3}-[a-z0-9]{4}-[a-z0-9]{12}`, true),
			// Older API access tokens use the `api-` prefix followed by
			// 40 hexadecimal characters.
			utils.GenerateUniqueTokenRegex(`api-[a-f0-9]{40}`, true),
		),

		Keywords: []string{
			"launchdarkly",
			"api-",
			"sdk-",
		},
	}

	// validate
	// NOTE: true/false positive samples are generated, never literal
	// token-shaped strings, so this file does not trip push protection.
	tps := utils.GenerateSampleSecrets("launchdarkly", secrets.NewSecret(utils.AlphaNumericExtended("40")))
	tps = append(tps,
		// LaunchDarkly API access token (UUIDv4 with `api-` prefix)
		"api-"+secrets.NewSecret(`[a-z0-9]{8}-[a-z0-9]{4}-4[a-z0-9]{3}-[a-z0-9]{4}-[a-z0-9]{12}`),
		// LaunchDarkly SDK key (UUIDv4 with `sdk-` prefix)
		"sdk-"+secrets.NewSecret(`[a-z0-9]{8}-[a-z0-9]{4}-4[a-z0-9]{3}-[a-z0-9]{4}-[a-z0-9]{12}`),
		"Authorization: api-"+secrets.NewSecret(`[a-z0-9]{8}-[a-z0-9]{4}-4[a-z0-9]{3}-[a-z0-9]{4}-[a-z0-9]{12}`),
		// Older API access token format: `api-` + 40 hex characters
		"api-"+secrets.NewSecret(utils.Hex("40")),
	)
	fps := []string{
		// not a UUIDv4 (version digit is 3)
		"api-" + secrets.NewSecret(`[a-z0-9]{8}-[a-z0-9]{4}-3[a-z0-9]{3}-[a-z0-9]{4}-[a-z0-9]{12}`),
		// UUID without a prefix
		secrets.NewSecret(`[a-z0-9]{8}-[a-z0-9]{4}-4[a-z0-9]{3}-[a-z0-9]{4}-[a-z0-9]{12}`),
		// truncated UUID
		"api-" + secrets.NewSecret(`[a-z0-9]{8}-[a-z0-9]{4}-4[a-z0-9]{3}-[a-z0-9]{4}-[a-z0-9]{11}`),
	}
	return utils.Validate(r, tps, fps)
}
