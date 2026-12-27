package report

import (
	"encoding/csv"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWriteCSVSpecialCharacters(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "*.csv")
	require.NoError(t, err)
	defer file.Close()

	findings := []Finding{
		{
			RuleID:  "test-rule",
			File:    "folder/sample.txt",
			Message: "Hello, world",
			Author:  "John \"Doe\"",
		},
		{
			RuleID:  "second-rule",
			File:    "example.txt",
			Message: "First line\nSecond line",
			Author:  "Jane Doe",
		},
	}

	reporter := CsvReporter{}
	require.NoError(t, reporter.Write(file, findings))

	_, err = file.Seek(0, 0)
	require.NoError(t, err)

	rows, err := csv.NewReader(file).ReadAll()
	require.NoError(t, err)

	require.Len(t, rows, 3)
	require.Len(t, rows[0], 16)
	require.Len(t, rows[1], 16)
	require.Len(t, rows[2], 16)

	require.Equal(t, "test-rule", rows[1][0])
	require.Equal(t, "Hello, world", rows[1][11])
	require.Equal(t, "John \"Doe\"", rows[1][10])

	require.Equal(t, "second-rule", rows[2][0])
	require.Equal(t, "First line\nSecond line", rows[2][11])
	require.Equal(t, "Jane Doe", rows[2][10])
}
