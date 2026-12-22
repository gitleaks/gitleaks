package report

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/version"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteSarif(t *testing.T) {
	tests := []struct {
		findings       []Finding
		testReportName string
		expected       string
		wantEmpty      bool
		cfgName        string
	}{
		{
			cfgName:        "simple",
			testReportName: "simple",
			expected:       filepath.Join(expectPath, "report", "sarif_simple.sarif"),
			findings: []Finding{
				{

					RuleID:      "test-rule",
					Description: "A test rule",
					Match:       "line containing secret",
					Secret:      "a secret",
					StartLine:   1,
					EndLine:     2,
					StartColumn: 1,
					EndColumn:   2,
					Message:     "opps",
					File:        "auth.py",
					Commit:      "0000000000000000",
					Author:      "John Doe",
					Email:       "johndoe@gmail.com",
					Date:        "10-19-2003",
					Tags:        []string{"tag1", "tag2", "tag3"},
				},
			}},
	}

	for _, test := range tests {
		t.Run(test.cfgName, func(t *testing.T) {
			// pin the version so the expected report does not depend on how
			// the test binary was built (version.Version is injected via
			// ldflags in release builds)
			currentVersion := version.Version
			version.Version = "v8.0.0"
			defer func() {
				version.Version = currentVersion
			}()

			tmpfile, err := os.Create(filepath.Join(t.TempDir(), test.testReportName+".json"))
			require.NoError(t, err)
			defer tmpfile.Close()

			reporter := SarifReporter{
				OrderedRules: []config.Rule{
					{
						RuleID:      "aws-access-key",
						Description: "AWS Access Key",
					},
					{
						RuleID:      "pypi",
						Description: "PyPI upload token",
					},
				},
			}
			err = reporter.Write(tmpfile, test.findings)
			require.NoError(t, err)
			assert.FileExists(t, tmpfile.Name())

			got, err := os.ReadFile(tmpfile.Name())
			require.NoError(t, err)

			if test.wantEmpty {
				assert.Empty(t, got)
				return
			}

			want, err := os.ReadFile(test.expected)
			require.NoError(t, err)

			wantStr := lineEndingReplacer.Replace(string(want))
			gotStr := lineEndingReplacer.Replace(string(got))
			assert.Equal(t, wantStr, gotStr)
		})
	}
}

func TestGetSemanticVersion(t *testing.T) {
	tests := []struct {
		name     string
		version  string
		expected string
	}{
		{
			name:     "version with v prefix is trimmed",
			version:  "v8.0.0",
			expected: "8.0.0",
		},
		{
			name:     "version without v prefix is kept as is",
			version:  "8.30.1",
			expected: "8.30.1",
		},
		{
			name:     "bare v prefix yields empty string",
			version:  "v",
			expected: "",
		},
		{
			name:     "empty version yields empty string",
			version:  "",
			expected: "",
		},
		{
			name:     "placeholder is kept as is",
			version:  version.DefaultMsg,
			expected: version.DefaultMsg,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			currentVersion := version.Version
			version.Version = test.version
			defer func() {
				version.Version = currentVersion
			}()

			assert.Equal(t, test.expected, getSemanticVersion())
		})
	}
}
