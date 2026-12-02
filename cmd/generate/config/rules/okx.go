package rules

import (
	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/cmd/generate/secrets"
	"github.com/zricethezav/gitleaks/v8/config"
)

func OKXAPIKey() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "okx-api-key",
		Description: "Detected an OKX API Key, posing a risk of unauthorized access to cryptocurrency trading accounts and financial transactions.",
		Regex:       utils.GenerateSemiGenericRegex([]string{"okx", "okex"}, utils.Hex8_4_4_4_12(), false),
		Entropy:     3,
		Keywords: []string{
			"okx",
			"okex",
		},
	}

	// validate
	tps := utils.GenerateSampleSecrets("okx", secrets.NewSecret(utils.Hex8_4_4_4_12()))
	tps = append(tps, utils.GenerateSampleSecrets("okex", secrets.NewSecret(utils.Hex8_4_4_4_12()))...)
	tps = append(tps,
		`OKX_API_KEY=`+secrets.NewSecret(utils.Hex8_4_4_4_12()),
		`OKEX_API_KEY="`+secrets.NewSecret(utils.Hex8_4_4_4_12())+`"`,
	)
	fps := []string{
		`OKX_API_KEY=00000000-0000-0000-0000-000000000000`,
		`OKX_API_KEY=11111111-1111-1111-1111-111111111111`,
		`OKX_API_KEY=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa`,
		`OKX_API_KEY=your-okx-api-key-here`,
		`OKX_API_KEY=9B1DEB4D-3B7D-4BAD-9BDD-2B0D7B3DCB6D`,
		`okx_md5 = "d41d8cd98f00b204e9800998ecf8427e"`,
		`OKX_API_KEY=` + secrets.NewSecret(utils.Hex8_4_4_4_12()) + `a`,
	}
	return utils.Validate(r, tps, fps)
}

func OKXSecretKey() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "okx-secret-key",
		Description: "Detected an OKX Secret Key, potentially compromising cryptocurrency trading accounts and financial security.",
		Regex:       utils.GenerateSemiGenericRegex([]string{"okx", "okex"}, `[A-F0-9]{32}`, false),
		Entropy:     3,
		Keywords: []string{
			"okx",
			"okex",
		},
	}

	// validate
	tps := utils.GenerateSampleSecrets("okx", secrets.NewSecret(`[A-F0-9]{32}`))
	tps = append(tps, utils.GenerateSampleSecrets("okex", secrets.NewSecret(`[A-F0-9]{32}`))...)
	tps = append(tps,
		`OKX_API_SECRET=`+secrets.NewSecret(`[A-F0-9]{32}`),
		`OKEX_SECRET_KEY="`+secrets.NewSecret(`[A-F0-9]{32}`)+`"`,
	)
	fps := []string{
		`okx_md5 = "d41d8cd98f00b204e9800998ecf8427e"`,
		`OKX_SECRET_KEY=9e107d9d372bb6826bd81d3542a419d6`,
		`OKX_SECRET_KEY=00000000000000000000000000000000`,
		`OKX_SECRET_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA`,
		`OKX_SECRET_KEY=DEADBEEFDEADBEEFDEADBEEFDEADBEEF`,
		`OKX_SECRET_KEY=00000000-0000-0000-0000-000000000000`,
		`okx_sha256 = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"`,
		`OKX_SECRET_KEY=` + secrets.NewSecret(`[A-F0-9]{33}`),
	}
	return utils.Validate(r, tps, fps)
}
