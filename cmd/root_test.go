package cmd

import (
	"fmt"
	"testing"

	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/report"
)

func TestBuildReporterXmlAlias(t *testing.T) {
	cfg := config.Config{}

	tests := []struct {
		name         string
		reportPath   string
		reportFormat string
		wantType     any
		wantFormat   string
		wantErr      bool
	}{
		{
			name:         "xml format is an alias of junit",
			reportPath:   "gitleaks-report.xml",
			reportFormat: "xml",
			wantType:     &report.JunitReporter{},
			wantFormat:   "xml",
		},
		{
			name:         "junit format still works",
			reportPath:   "gitleaks-report.xml",
			reportFormat: "junit",
			wantType:     &report.JunitReporter{},
			wantFormat:   "junit",
		},
		{
			name:         "xml format is case-insensitive",
			reportPath:   "gitleaks-report.xml",
			reportFormat: "XML",
			wantType:     &report.JunitReporter{},
			wantFormat:   "XML",
		},
		{
			name:         "xml extension infers the junit reporter",
			reportPath:   "gitleaks-report.xml",
			reportFormat: "",
			wantType:     &report.JunitReporter{},
			wantFormat:   "xml",
		},
		{
			name:         "json extension still infers json",
			reportPath:   "gitleaks-report.json",
			reportFormat: "",
			wantType:     &report.JsonReporter{},
			wantFormat:   "json",
		},
		{
			name:         "unknown format errors",
			reportPath:   "gitleaks-report.txt",
			reportFormat: "bogus",
			wantErr:      true,
		},
		{
			name:         "unknown extension errors",
			reportPath:   "gitleaks-report.txt",
			reportFormat: "",
			wantErr:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reporter, format, err := buildReporter(tt.reportPath, tt.reportFormat, "", cfg)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got reporter %T with format %q", reporter, format)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if format != tt.wantFormat {
				t.Fatalf("got format %q, want %q", format, tt.wantFormat)
			}
			if got, want := fmt.Sprintf("%T", reporter), fmt.Sprintf("%T", tt.wantType); got != want {
				t.Fatalf("got reporter %s, want %s", got, want)
			}
		})
	}
}
