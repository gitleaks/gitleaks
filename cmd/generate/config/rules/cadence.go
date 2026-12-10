package rules

import (
	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/cmd/generate/secrets"
	"github.com/zricethezav/gitleaks/v8/config"
)

func CadenceCIToken() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "cadence-ci-token",
		Description: "Detected a Cadence.CI token, which may give access to an organization's runs, machines, clusters or artifacts.",
		Regex:       utils.GenerateUniqueTokenRegex(`cad_[a-z]{1,2}_[0-9A-Za-z]{48}_[0-9A-Za-z]{6}`, false),
		Entropy:     3,
		Keywords:    []string{"cad_"},
	}

	// validate
	tps := utils.GenerateSampleSecrets("cadence", "cad_r_"+secrets.NewSecret(`[0-9A-Za-z]{48}`)+"_"+secrets.NewSecret(`[0-9A-Za-z]{6}`))
	tps = append(tps,
		"CADENCE_TOKEN=cad_cc_"+secrets.NewSecret(`[0-9A-Za-z]{48}`)+"_"+secrets.NewSecret(`[0-9A-Za-z]{6}`),
	)
	fps := []string{
		`token = "cad_r_<random>_<checksum>"`,
		`cad_abc_Hl8AIen6RBIWm6qyyEkVTcFQDCoeW60ZcSpRdNdmiL0rCHoE_LwAThq`,
		`cad_r_Hl8AIen6RBIWm6qyyEkVTcFQDCoeW60ZcSpRdNdmiL0rCHo_LwAThq`,
	}
	return utils.Validate(r, tps, fps)
}
