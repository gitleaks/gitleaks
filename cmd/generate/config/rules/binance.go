package rules

import (
	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/cmd/generate/secrets"
	"github.com/zricethezav/gitleaks/v8/config"
)

func BinanceAPIKey() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "binance-api-key",
		Description: "Detected a Binance API Key or Secret, posing a risk of unauthorized access to cryptocurrency trading accounts and financial transactions.",
		Regex:       utils.GenerateSemiGenericRegex([]string{"binance"}, `[A-Za-z0-9]{64}`, false),
		Entropy:     4,
		Keywords: []string{
			"binance",
		},
	}

	// validate
	tps := utils.GenerateSampleSecrets("binance", secrets.NewSecret(`[A-Za-z0-9]{64}`))
	tps = append(tps,
		`BINANCE_API_KEY=`+secrets.NewSecret(`[A-Za-z0-9]{64}`),
		`BINANCE_API_SECRET="`+secrets.NewSecret(`[A-Za-z0-9]{64}`)+`"`,
	)
	fps := []string{
		`BINANCE_API_KEY=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`,
		`BINANCE_API_KEY=0000000000000000000000000000000000000000000000000000000000000000`,
		`BINANCE_API_KEY=your_binance_api_key_here`,
		`binance_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"`,
		`BINANCE_API_KEY=` + secrets.NewSecret(`[A-Za-z0-9]{65}`),
		`BINANCE_API_KEY=` + secrets.NewSecret(`[A-Za-z0-9]{63}`),
	}
	return utils.Validate(r, tps, fps)
}
