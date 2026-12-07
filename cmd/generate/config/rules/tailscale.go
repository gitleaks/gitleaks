package rules

import (
	"strings"

	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/cmd/generate/secrets"
	"github.com/zricethezav/gitleaks/v8/config"
)

// Tailscale keys are case-sensitive. The documented shape is
// tskey-<type>-<tailnet>-<secret>.
// https://tailscale.com/kb/1277/key-prefixes
// https://tailscale.com/docs/reference/key-prefixes
//
// The current page (last validated Aug 1, 2025) lists five prefixes:
// tskey-api, tskey-auth, tskey-client, tskey-scim, and tskey-webhook.
// Segment lengths are not published. The documented example uses a
// 12-character tailnet id ("abcDEF1CNTRL") and an 18-character secret
// ("091234567890ABCDEF"). The ranges below include that example and
// longer keys, and they reject unbounded fragments such as tskey-api-a-b.
const tailscaleKeyBody = `[0-9A-Za-z]{8,32}-[0-9A-Za-z]{16,64}`

func TailscaleAPIKey() *config.Rule {
	return tailscaleKey(
		"tailscale-api-key",
		"Detected a Tailscale API access token, which can administer a tailnet and its devices.",
		"tskey-api",
	)
}

func TailscaleAuthKey() *config.Rule {
	return tailscaleKey(
		"tailscale-auth-key",
		"Detected a Tailscale auth key, which can enroll new devices into a tailnet.",
		"tskey-auth",
	)
}

func TailscaleClientSecret() *config.Rule {
	return tailscaleKey(
		"tailscale-client-secret",
		"Detected a Tailscale OAuth client secret, which can mint scoped credentials for a tailnet.",
		"tskey-client",
	)
}

func TailscaleSCIMKey() *config.Rule {
	return tailscaleKey(
		"tailscale-scim-key",
		"Detected a Tailscale SCIM key, which can provision and manage user identities for a tailnet.",
		"tskey-scim",
	)
}

func TailscaleWebhookKey() *config.Rule {
	return tailscaleKey(
		"tailscale-webhook-key",
		"Detected a Tailscale webhook secret, which can authenticate webhook requests for tailnet events.",
		"tskey-webhook",
	)
}

func tailscaleKey(ruleID, description, prefix string) *config.Rule {
	r := config.Rule{
		RuleID:      ruleID,
		Description: description,
		Regex:       utils.GenerateUniqueTokenRegex(prefix+`-`+tailscaleKeyBody, false),
		Entropy:     3,
		Keywords:    []string{prefix},
	}

	// Same segments as the documented example, with this rule's prefix.
	// The suffix is the illustrative value from the docs, not a live key.
	documented := prefix + "-abcDEF1CNTRL-091234567890ABCDEF"
	tps := utils.GenerateSampleSecrets("tailscale", documented)
	tps = append(tps, utils.GenerateSampleSecrets("tailscale", prefix+"-"+secrets.NewSecret(`[0-9A-Za-z]{12}-[0-9A-Za-z]{20}`))...)

	fps := []string{
		prefix + "-abc-0123456789abcdef",                             // both segments are too short
		prefix + "-xxxxxxxxxxxx-xxxxxxxxxxxxxxxx",                    // repeated characters, low entropy
		strings.ToUpper(prefix) + "-abcDEF1CNTRL-091234567890ABCDEF", // keys are case-sensitive
		prefix + "-abcDEF1_CNTRL-091234567890ABCDEF",                 // underscore is not in the documented alphabet
		prefix + " tskey-oauth-abcDEF1CNTRL-091234567890ABCDEF",      // keyword is present; tskey-oauth is not a documented prefix
	}

	return utils.Validate(r, tps, fps)
}
