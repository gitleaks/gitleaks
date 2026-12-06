package rules

import (
	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/regexp"
)

func commandPasswordAllowlists() []*config.Allowlist {
	return []*config.Allowlist{
		{
			Description: "Ignore placeholders, environment variable references, command substitutions, and template expressions.",
			Regexes: []*regexp.Regexp{
				regexp.MustCompile(`(?i)^(?:change(?:it|me)|example(?:[_-]?\w+)?|pass(?:word)?|pwd|secret|test(?:ing)?|dummy|placeholder|your[_-]\w+|my[_-]?pass(?:word)?|postgres|mysql|root|admin|\*+|x+)$`),
				regexp.MustCompile(`\$\{|\$\(|\{\{`),
				regexp.MustCompile(`^<[^>]+>$|^\[[^]]+]$`),
			},
		},
	}
}

// PgPasswordInline detects literal passwords passed via the PostgreSQL PGPASSWORD environment variable.
func PgPasswordInline() *config.Rule {
	r := config.Rule{
		RuleID:      "pgpassword-inline",
		Description: "Detected a literal password assigned to PGPASSWORD, potentially exposing PostgreSQL database credentials.",
		Regex:       regexp.MustCompile(`\bPGPASSWORD=(?:"([^"$\x60<{\[\r\n][^"\r\n]{3,})"|'([^'$\x60<{\[\r\n][^'\r\n]{3,})'|([^\s"'$\x60<{\[#;&|)][^\s"'\x60;&|)]{3,}))(?:[\s;&|)]|\z)`),
		Entropy:     2,
		Keywords:    []string{"pgpassword"},
		Allowlists:  commandPasswordAllowlists(),
	}

	tps := []string{
		`PGPASSWORD=Sup3rS3cretP4ss psql -h db.internal -U admin -d prod`,
		`export PGPASSWORD="Sup3rS3cretP4ss"`,
		`PGPASSWORD='P@ss$w0rd!99' pg_dump -h db.internal -U backup prod > dump.sql`,
		`env PGPASSWORD=Db9kL2mN8pQ4rS1t psql -c "SELECT 1"`,
	}
	fps := []string{
		`PGPASSWORD=$DB_PASSWORD psql -h db.internal -U admin`,
		`PGPASSWORD="$DB_PASSWORD" psql -h db.internal -U admin`,
		`PGPASSWORD="${DB_PASSWORD}" psql -h db.internal -U admin`,
		`PGPASSWORD="${{ secrets.PG_PASSWORD }}" psql -h db.internal -U admin`,
		`PGPASSWORD=$(cat /run/secrets/pg_pass) psql -h db.internal -U admin`,
		`PGPASSWORD=<password> psql -h db.internal -U admin`,
		`PGPASSWORD="changeme" psql -h localhost -U postgres`,
		`PGPASSWORD=your_password psql -h localhost -U postgres`,
		`PGPASSWORD=example_pass psql -h localhost -U postgres`,
		`PGPASSWORD="" psql -h localhost -U postgres`,
	}
	return utils.Validate(r, tps, fps)
}

// MysqlPasswordEnv detects literal passwords passed via the MySQL MYSQL_PWD environment variable.
func MysqlPasswordEnv() *config.Rule {
	r := config.Rule{
		RuleID:      "mysql-password-env",
		Description: "Detected a literal password assigned to MYSQL_PWD, potentially exposing MySQL database credentials.",
		Regex:       regexp.MustCompile(`\bMYSQL_PWD=(?:"([^"$\x60<{\[\r\n][^"\r\n]{3,})"|'([^'$\x60<{\[\r\n][^'\r\n]{3,})'|([^\s"'$\x60<{\[#;&|)][^\s"'\x60;&|)]{3,}))(?:[\s;&|)]|\z)`),
		Entropy:     2,
		Keywords:    []string{"mysql_pwd"},
		Allowlists:  commandPasswordAllowlists(),
	}

	tps := []string{
		`MYSQL_PWD=MyS3cretDBpw mysql -h db -u root`,
		`export MYSQL_PWD="MyS3cretDBpw"`,
		`MYSQL_PWD='S3cr3t!MySQL9' mysqldump -u root prod`,
	}
	fps := []string{
		`MYSQL_PWD=$MYSQL_ROOT_PASSWORD mysql -h db -u root`,
		`MYSQL_PWD="${MYSQL_PASSWORD}" mysql -h db -u root`,
		`MYSQL_PWD="${{ secrets.MYSQL_PWD }}" mysql -h db -u root`,
		`MYSQL_PWD=$(vault kv get -field=pw secret/mysql) mysql -u root`,
		`MYSQL_PWD=<password> mysql -h db -u root`,
		`MYSQL_PWD=changeme mysql -h localhost -u root`,
		`MYSQL_PWD=your_mysql_password mysql -h localhost -u root`,
		`MYSQL_PWD= mysql -h localhost -u root`,
	}
	return utils.Validate(r, tps, fps)
}

// AnsiblePasswordVar detects literal passwords assigned to Ansible password variables.
func AnsiblePasswordVar() *config.Rule {
	r := config.Rule{
		RuleID:      "ansible-password-var",
		Description: "Detected a literal password assigned to an Ansible password variable, risking unauthorized host access.",
		Regex:       regexp.MustCompile(`\b(?:ansible_password|ansible_ssh_pass|ansible_become_pass)[ \t]*(?:=|:)[ \t]*(?:"([^"$\x60<{\[\r\n][^"\r\n]{3,})"|'([^'$\x60<{\[\r\n][^'\r\n]{3,})'|([^\s"'$\x60<{\[#;&|),][^\s"'\x60;&|),]{3,}))(?:[\s;&|),#]|\z)`),
		Entropy:     2,
		Keywords:    []string{"ansible_password", "ansible_ssh_pass", "ansible_become_pass"},
		Allowlists:  commandPasswordAllowlists(),
	}

	tps := []string{
		`ansible_password=Sup3rS3cretP4ss`,
		`ansible_password: "Sup3rS3cretP4ss"`,
		`ansible_password: 'Sup3rS3cretP4ss'`,
		`ansible_ssh_pass=H0stS3cr3tPass9`,
		`ansible_become_pass: "Bec0meR00t!23"`,
		`web1 ansible_host=10.0.0.5 ansible_user=deploy ansible_password=Sup3rS3cretP4ss`,
	}
	fps := []string{
		`ansible_password: "{{ vault_ansible_password }}"`,
		`ansible_password: '{{ lookup("env", "ANSIBLE_PASS") }}'`,
		`ansible_password: {{ vault_db_password }}`,
		`ansible_password=$ANSIBLE_PASSWORD`,
		`ansible_password="${{ secrets.ANSIBLE_PASS }}"`,
		`ansible_password=<password>`,
		`ansible_password: changeme`,
		`ansible_password: your_password`,
		`ansible_password: # set in vault`,
	}
	return utils.Validate(r, tps, fps)
}

// SshpassPassword detects literal passwords passed via `sshpass -p`.
func SshpassPassword() *config.Rule {
	r := config.Rule{
		RuleID:      "sshpass-password",
		Description: "Detected a literal password passed inline to sshpass, risking unauthorized SSH access.",
		Regex:       regexp.MustCompile(`\bsshpass\b(?:[ \t]+(?:-[vVh]|-P[ \t]*\S+))*[ \t]+-p[ \t]{0,3}(?:"([^"$\x60<{\[\r\n][^"\r\n]{3,})"|'([^'$\x60<{\[\r\n][^'\r\n]{3,})'|([^\s"'$\x60<{\[#;&|)][^\s"'\x60;&|)]{3,}))(?:[\s;&|)]|\z)`),
		Entropy:     2,
		Keywords:    []string{"sshpass"},
		Allowlists:  commandPasswordAllowlists(),
	}

	tps := []string{
		`sshpass -p Hunter2SSHpw ssh deploy@prod.example.com`,
		`sshpass -p "Hunter2SSHpw" scp build.tar.gz deploy@prod:/opt/`,
		`sshpass -p 'S3cr3t$SSH!9' rsync -av ./dist deploy@prod:/var/www/`,
		`sshpass -pHunter2SSHpw ssh deploy@prod.example.com`,
		`sshpass -v -p Hunter2SSHpw ssh deploy@prod.example.com`,
	}
	fps := []string{
		`sshpass -p "$SSHPASS" ssh deploy@prod.example.com`,
		`sshpass -p $SSHPASS ssh deploy@prod.example.com`,
		`sshpass -p "${SSH_PASSWORD}" ssh deploy@prod.example.com`,
		`sshpass -p "${{ secrets.SSH_PASSWORD }}" ssh deploy@prod.example.com`,
		`sshpass -p "$(cat ~/.ssh/pass)" ssh deploy@prod.example.com`,
		`sshpass -p <password> ssh deploy@prod.example.com`,
		`sshpass -p changeme ssh deploy@prod.example.com`,
		`sshpass -p your_password ssh deploy@prod.example.com`,
		`sshpass -e ssh -p 2222 deploy@prod.example.com`,
		`sshpass -f /run/secrets/ssh_pass ssh -p 2222 deploy@prod.example.com`,
	}
	return utils.Validate(r, tps, fps)
}
