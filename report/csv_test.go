package report

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWriteCSV(t *testing.T) {
	tests := []struct {
		findings       []Finding
		testReportName string
		expected       string
		wantEmpty      bool
	}{
		{
			testReportName: "simple",
			expected:       filepath.Join(expectPath, "report", "csv_simple.csv"),
			findings: []Finding{
				{
					RuleID:      "test-rule",
					Match:       "line containing secret",
					Secret:      "a secret",
					StartLine:   1,
					EndLine:     2,
					StartColumn: 1,
					EndColumn:   2,
					Message:     "opps",
					File:        "auth.py",
					SymlinkFile: "",
					Commit:      "0000000000000000",
					Author:      "John Doe",
					Email:       "johndoe@gmail.com",
					Date:        "10-19-2003",
					Fingerprint: "fingerprint",
					Tags:        []string{"tag1", "tag2", "tag3"},
				},
			}},
		{

			wantEmpty:      true,
			testReportName: "empty",
			expected:       filepath.Join(expectPath, "report", "this_should_not_exist.csv"),
			findings:       []Finding{},
		},
	}

	reporter := CsvReporter{}
	for _, test := range tests {
		t.Run(test.testReportName, func(t *testing.T) {
			tmpfile, err := os.Create(filepath.Join(t.TempDir(), test.testReportName+".csv"))
			require.NoError(t, err)
			defer tmpfile.Close()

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

func TestWriteCSVLinkColumn(t *testing.T) {
	tests := []struct {
		name       string
		findings   []Finding
		wantHeader string
		wantLinks  []string
	}{
		{
			name: "first finding without link keeps later links",
			findings: []Finding{
				{File: "config.py"},
				{File: "auth.py", Link: "https://example.com/repo/blob/commit/auth.py#L1"},
			},
			wantHeader: "Link",
			wantLinks:  []string{"", "https://example.com/repo/blob/commit/auth.py#L1"},
		},
		{
			name: "no links omits link column",
			findings: []Finding{
				{File: "config.py"},
				{File: "auth.py"},
			},
			wantHeader: "Tags",
		},
	}

	reporter := CsvReporter{}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tmpfile, err := os.Create(filepath.Join(t.TempDir(), "report.csv"))
			require.NoError(t, err)
			defer tmpfile.Close()

			require.NoError(t, reporter.Write(tmpfile, test.findings))

			got, err := os.ReadFile(tmpfile.Name())
			require.NoError(t, err)

			records, err := csv.NewReader(strings.NewReader(string(got))).ReadAll()
			require.NoError(t, err)
			require.Len(t, records, len(test.findings)+1)

			header := records[0]
			require.Equal(t, test.wantHeader, header[len(header)-1])

			if test.wantHeader == "Link" {
				for i, wantLink := range test.wantLinks {
					row := records[i+1]
					require.Len(t, row, len(header))
					assert.Equal(t, wantLink, row[len(row)-1])
				}
			}
		})
	}
}
