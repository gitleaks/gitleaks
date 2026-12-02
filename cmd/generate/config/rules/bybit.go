package rules

import (
	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/cmd/generate/secrets"
	"github.com/zricethezav/gitleaks/v8/config"
)

func BybitAPIKey() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "bybit-api-key",
		Description: "Detected a Bybit API Key, posing a risk of unauthorized access to cryptocurrency trading accounts and financial transactions.",
		Regex:       utils.GenerateSemiGenericRegex([]string{"bybit"}, `[A-Za-z0-9]{18}`, false),
		Entropy:     3,
		Keywords: []string{
			"bybit",
		},
	}

	// validate
	tps := utils.GenerateSampleSecrets("bybit", secrets.NewSecret(`[A-Za-z0-9]{18}`))
	tps = append(tps,
		`BYBIT_API_KEY=`+secrets.NewSecret(`[A-Za-z0-9]{18}`),
		`BYBIT_API_KEY="`+secrets.NewSecret(`[A-Za-z0-9]{18}`)+`"`,
	)
	fps := []string{
		`BYBIT_API_KEY=xxxxxxxxxxxxxxxxxx`,
		`BYBIT_API_KEY=000000000000000000`,
		`BYBIT_API_KEY=111111111122222222`,
		`BYBIT_API_KEY=your_bybit_api_key`,
		`bybit_md5 = "d41d8cd98f00b204e9800998ecf8427e"`,
		`BYBIT_API_KEY=` + secrets.NewSecret(`[A-Za-z0-9]{19}`),
		`BYBIT_API_KEY=` + secrets.NewSecret(`[A-Za-z0-9]{17}`),
	}
	return utils.Validate(r, tps, fps)
}

func BybitSecretKey() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "bybit-secret-key",
		Description: "Detected a Bybit Secret Key, potentially compromising cryptocurrency trading accounts and financial security.",
		Regex:       utils.GenerateSemiGenericRegex([]string{"bybit"}, `[A-Za-z0-9]{36}`, false),
		Entropy:     3.5,
		Keywords: []string{
			"bybit",
		},
	}

	// validate
	tps := utils.GenerateSampleSecrets("bybit", secrets.NewSecret(`[A-Za-z0-9]{36}`))
	tps = append(tps,
		`BYBIT_API_SECRET=`+secrets.NewSecret(`[A-Za-z0-9]{36}`),
		`BYBIT_SECRET_KEY="`+secrets.NewSecret(`[A-Za-z0-9]{36}`)+`"`,
	)
	fps := []string{
		`BYBIT_API_SECRET=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`,
		`BYBIT_API_SECRET=000000000000000000000000000000000000`,
		`BYBIT_API_SECRET=aaaaaabbbbbbccccccddddddeeeeeeffffff`,
		`BYBIT_API_SECRET=your_bybit_secret_key_here`,
		`bybit_request_id = "00000000-0000-0000-0000-000000000000"`,
		`bybit_md5 = "d41d8cd98f00b204e9800998ecf8427e"`,
		`bybit_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"`,
		`BYBIT_API_SECRET=` + secrets.NewSecret(`[A-Za-z0-9]{37}`),
	}
	return utils.Validate(r, tps, fps)
}
