package rules

import (
	"fmt"

	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/cmd/generate/secrets"
	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/regexp"
)

func HashiCorpTerraform() *config.Rule {
	// define rule
	r := config.Rule{
		RuleID:      "hashicorp-tf-api-token",
		Description: "Uncovered a HashiCorp Terraform user/org API token, which may lead to unauthorized infrastructure management and security breaches.",
		Regex:       regexp.MustCompile(`(?i)[a-z0-9]{14}\.(?-i:atlasv1)\.[a-z0-9\-_=]{60,70}`),
		Entropy:     3.5,
		Keywords:    []string{"atlasv1"},
	}

	// validate
	tps := utils.GenerateSampleSecrets("hashicorpToken", secrets.NewSecret(utils.Hex("14"))+".atlasv1."+secrets.NewSecret(utils.AlphaNumericExtended("60,70")))
	tps = append(tps,
		`#token = "hE1hlYILrSqpqh.atlasv1.ARjZuyzl33F71WR55s6ln5GQ1HWIwTDDH3MiRjz7OnpCfaCb1RCF5zGaSncCWmJdcYA"`,
	)
	fps := []string{
		`token        = "xxxxxxxxxxxxxx.atlasv1.xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"`, // low entropy
	}
	return utils.Validate(r, tps, fps)
}

func HashicorpField() *config.Rule {
	keywords := []string{"administrator_login_password", "password"}
	// define rule
	r := config.Rule{
		RuleID:      "hashicorp-tf-password",
		Description: "Identified a HashiCorp Terraform password field, risking unauthorized infrastructure configuration and security breaches.",
		Regex:       utils.GenerateSemiGenericRegex(keywords, fmt.Sprintf(`"%s"`, utils.AlphaNumericExtended("8,20")), true),
		Entropy:     2,
		Path:        regexp.MustCompile(`(?i)\.(?:tf|hcl)$`),
		Keywords:    keywords,
		Allowlists: []*config.Allowlist{
			{
				Description: "Ignore non-password Terraform attributes such as secret/key names, references, and metadata.",
				RegexTarget: "match",
				Regexes: []*regexp.Regexp{
					regexp.MustCompile(`(?i)password[_.-]?(?:secret[_.-]?(?:name|id|ref|arn|version)|key[_.-]?(?:vault[_.-]?secret[_.-]?id|name|id|ref|arn)|name|id|ref|arn|file|path|env|var|version|policy|length|type|format)\b[\s'"]{0,3}(?:=|>|:{1,3}=|\|\||:|=>|\?=|,)`),
				},
			},
		},
	}

	tps := map[string]string{
		// Example from: https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/sql_server.html
		"file.tf": "administrator_login_password = " + `"thisIsDog11"`,
		// https://registry.terraform.io/providers/petoju/mysql/latest/docs
		"file.hcl": "password       = " + `"rootpasswd"`,
		// Ensure allowlist does not suppress real passwords whose value contains an allowlisted word
		"value.tf": `password = "password_name_123"`,
	}
	fps := map[string]string{
		"file.tf":           "administrator_login_password = var.db_password",
		"file.hcl":          `password = "${aws_db_instance.default.password}"`,
		"unrelated.js":      "password       = " + `"rootpasswd"`,
		"container_app.tf":  `password_secret_name = "ghcr-pat"`,
		"key_name.tf":       `password_key_name = "db-password-key"`,
		"secret_ref.tf":     `password_secret_ref = "my-secret-ref"`,
		"password_file.hcl": `password_file = "db-pass-file"`,
	}

	return utils.ValidateWithPaths(r, tps, fps)
}
