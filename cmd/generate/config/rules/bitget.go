package rules

import (
	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/cmd/generate/secrets"
	"github.com/zricethezav/gitleaks/v8/config"
)

func BitgetAPIKey() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "bitget-api-key",
		Description: "Detected a Bitget API Key, posing a risk of unauthorized access to cryptocurrency trading accounts and financial transactions.",
		Regex:       utils.GenerateSemiGenericRegex([]string{"bitget"}, `bg_`+utils.Hex("32"), false),
		Entropy:     3,
		Keywords: []string{
			"bitget",
		},
	}

	// validate
	tps := utils.GenerateSampleSecrets("bitget", "bg_"+secrets.NewSecret(utils.Hex("32")))
	tps = append(tps,
		`BITGET_API_KEY=bg_`+secrets.NewSecret(utils.Hex("32")),
		`BITGET_API_KEY="bg_`+secrets.NewSecret(utils.Hex("32"))+`"`,
	)
	fps := []string{
		`BITGET_API_KEY=bg_00000000000000000000000000000000`,
		`BITGET_API_KEY=bg_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`,
		`BITGET_API_KEY=your_bitget_api_key_here`,
		`BITGET_API_KEY=bg_9E107D9D372BB6826BD81D3542A419D6`,
		`BITGET_API_KEY=BG_9e107d9d372bb6826bd81d3542a419d6`,
		`bitget_md5 = "d41d8cd98f00b204e9800998ecf8427e"`,
		`BITGET_API_KEY=bg_` + secrets.NewSecret(utils.Hex("33")),
	}
	return utils.Validate(r, tps, fps)
}

func BitgetSecretKey() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "bitget-secret-key",
		Description: "Detected a Bitget Secret Key, potentially compromising cryptocurrency trading accounts and financial security.",
		Regex:       utils.GenerateSemiGenericRegex([]string{"bitget"}, utils.Hex("64"), false),
		Entropy:     3,
		Keywords: []string{
			"bitget",
		},
	}

	// validate
	tps := utils.GenerateSampleSecrets("bitget", secrets.NewSecret(utils.Hex("64")))
	tps = append(tps,
		`BITGET_SECRET_KEY=`+secrets.NewSecret(utils.Hex("64")),
		`BITGET_API_SECRET="`+secrets.NewSecret(utils.Hex("64"))+`"`,
	)
	fps := []string{
		`BITGET_SECRET_KEY=0000000000000000000000000000000000000000000000000000000000000000`,
		`BITGET_SECRET_KEY=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`,
		`BITGET_SECRET_KEY=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef`,
		`BITGET_SECRET_KEY=your_bitget_secret_key_here`,
		`BITGET_SECRET_KEY=E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855`,
		`bitget_md5 = "d41d8cd98f00b204e9800998ecf8427e"`,
		`BITGET_SECRET_KEY=` + secrets.NewSecret(utils.Hex("65")),
	}
	return utils.Validate(r, tps, fps)
}
