package rules

import (
	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/cmd/generate/secrets"
	"github.com/zricethezav/gitleaks/v8/config"
)

// Paystack keys share Stripe's prefix scheme (`sk_test_`/`sk_live_` and
// `pk_test_`/`pk_live_`) but are always exactly 40 characters after the
// prefix. Because the bare prefix is ambiguous (stripe-access-token already
// matches `sk_(test|live)_[a-zA-Z0-9]{10,99}`), these rules require a
// `paystack` identifier near the key, per the CONTRIBUTING guidance for
// non-unique prefixes.
func PaystackSecretKey() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "paystack-secret-key",
		Description: "Discovered a Paystack Secret Key, posing a risk of unauthorized payment processing and financial data exposure.",
		Regex:       utils.GenerateSemiGenericRegex([]string{"paystack"}, `sk_(?:test|live)_[a-z0-9]{40}`, true),
		Entropy:     2,
		Keywords: []string{
			"paystack",
		},
	}

	// validate
	tps := utils.GenerateSampleSecrets("paystack", "sk_test_"+secrets.NewSecret(utils.AlphaNumeric("40")))
	tps = append(tps, utils.GenerateSampleSecrets("paystack", "sk_live_"+secrets.NewSecret(utils.AlphaNumeric("40")))...)
	fps := []string{
		// too short (Paystack keys are exactly 40 characters after the prefix)
		"paystackKey := \"sk_live_" + secrets.NewSecret(utils.AlphaNumeric("39")) + "\"",
		// no `paystack` identifier near the key (left to stripe-access-token)
		"apiKey := \"sk_live_" + secrets.NewSecret(utils.AlphaNumeric("40")) + "\"",
	}
	return utils.Validate(r, tps, fps)
}

func PaystackPublicKey() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "paystack-public-key",
		Description: "Found a Paystack Public Key, potentially exposing payment integration configurations.",
		Regex:       utils.GenerateSemiGenericRegex([]string{"paystack"}, `pk_(?:test|live)_[a-z0-9]{40}`, true),
		Entropy:     2,
		Keywords: []string{
			"paystack",
		},
	}

	// validate
	tps := utils.GenerateSampleSecrets("paystack", "pk_test_"+secrets.NewSecret(utils.AlphaNumeric("40")))
	tps = append(tps, utils.GenerateSampleSecrets("paystack", "pk_live_"+secrets.NewSecret(utils.AlphaNumeric("40")))...)
	fps := []string{
		// too short (Paystack keys are exactly 40 characters after the prefix)
		"paystackKey := \"pk_live_" + secrets.NewSecret(utils.AlphaNumeric("39")) + "\"",
	}
	return utils.Validate(r, tps, fps)
}
