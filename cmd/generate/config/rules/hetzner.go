package rules

import (
	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/cmd/generate/secrets"
	"github.com/zricethezav/gitleaks/v8/config"
)

// Reference: https://docs.hetzner.com/ai/inference-api/
// https://docs.hetzner.com/ai/inference-api/getting-started/creating-an-inference-token/
func HetznerInferenceToken() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "hetzner-inference-token",
		Description: "Discovered a Hetzner Cloud Inference token, which could lead to unauthorized access to AI inference APIs and billing exposure.",
		Regex:       utils.GenerateUniqueTokenRegex("hit_[a-zA-Z0-9]{48}", false),
		Entropy:     3,
		Keywords: []string{
			"hit_",
		},
	}

	// validate
	tps := utils.GenerateSampleSecrets("hetzner", "hit_"+secrets.NewSecret("[a-zA-Z0-9]{48}"))
	tps = append(tps,
		`HETZNER_INFERENCE_TOKEN="hit_UxzfYMjVnWGBHYsFseaPsg9o6RgBM3q9tpfXcrTD86rUJ9mY"`,
		`Authorization: Bearer hit_1LKd8lowfb0GLrDrXQKgIL4oav0Ac9SowOUxHSiQAOYejizr`,
		`HETZNER_API_TOKEN=hit_47pJBgORascnf5Gfi4MPd02FYoP1oI9NQAvSnFaGQsKmungP`,
	)
	fps := []string{
		`hit_something`, // too short
		`hit_111111111111111111111111111111111111111111111111`, // low entropy
	}
	return utils.Validate(r, tps, fps)
}
