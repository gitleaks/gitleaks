package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateReportPathPreservesExistingFile(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "existing-report.json")
	original := []byte(`{"existing":true}`)
	if err := os.WriteFile(reportPath, original, 0o600); err != nil {
		t.Fatalf("failed to create test file: %v", err)
	}

	if err := validateReportPath(reportPath); err != nil {
		t.Fatalf("validateReportPath returned unexpected error: %v", err)
	}

	got, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("existing file was removed or unreadable after validateReportPath: %v", err)
	}
	if string(got) != string(original) {
		t.Fatalf("existing file contents were modified: got %q, want %q", got, original)
	}
}

func TestValidateReportPathCreatesAndCleansUpNewFile(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "new-report.json")

	if err := validateReportPath(reportPath); err != nil {
		t.Fatalf("validateReportPath returned unexpected error: %v", err)
	}

	if _, err := os.Lstat(reportPath); !os.IsNotExist(err) {
		t.Fatalf("expected temporary validation file to be removed, got stat err=%v", err)
	}
}

func TestValidateReportPathErrorsOnMissingDirectory(t *testing.T) {
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "does-not-exist", "report.json")

	if err := validateReportPath(reportPath); err == nil {
		t.Fatalf("expected error for report path in missing directory, got nil")
	}
}

func TestValidateReportPathErrorsOnDirectoryWithoutRemovingIt(t *testing.T) {
	dir := t.TempDir()
	targetDir := filepath.Join(dir, "existing-dir")
	if err := os.Mkdir(targetDir, 0o755); err != nil {
		t.Fatalf("failed to create directory: %v", err)
	}

	if err := validateReportPath(targetDir); err == nil {
		t.Fatalf("expected error when report path is a directory, got nil")
	}

	info, err := os.Lstat(targetDir)
	if err != nil {
		t.Fatalf("directory should still exist after failed validation: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("expected target to remain a directory")
	}
}
