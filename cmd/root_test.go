package cmd

import (
	"os"
	"path/filepath"
	"testing"
)

// The report-path validation must not create, truncate, or remove the
// path it checks: the previous os.Create + os.Remove probe replaced
// whatever node was at the path, so as root --report-path /dev/null
// deleted the device node and /dev/stdout lost its symlink.

func TestValidateReportPathWritableExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, []byte("previous report"), 0o640); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := validateReportPathWritable(path); err != nil {
		t.Fatalf("validateReportPathWritable: %v", err)
	}

	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("existing report file was removed: %v", err)
	}
	if !os.SameFile(before, after) {
		t.Fatal("existing report file was replaced (inode changed)")
	}
	if after.Mode().Perm() != 0o640 {
		t.Fatalf("existing report file permissions changed: %v", after.Mode().Perm())
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "previous report" {
		t.Fatalf("existing report file was truncated or modified: %q", contents)
	}
}

func TestValidateReportPathWritableSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte("previous report"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "report.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	targetBefore, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}

	if err := validateReportPathWritable(link); err != nil {
		t.Fatalf("validateReportPathWritable: %v", err)
	}

	linkInfo, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("symlink was removed: %v", err)
	}
	if linkInfo.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink was replaced by a regular file")
	}
	targetAfter, err := os.Stat(target)
	if err != nil {
		t.Fatalf("symlink target was removed: %v", err)
	}
	if !os.SameFile(targetBefore, targetAfter) {
		t.Fatal("symlink target was replaced (inode changed)")
	}
	contents, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(contents) != "previous report" {
		t.Fatalf("symlink target was truncated or modified: %q", contents)
	}
}

func TestValidateReportPathWritableDevNull(t *testing.T) {
	before, err := os.Stat(os.DevNull)
	if err != nil {
		t.Skipf("%s not available: %v", os.DevNull, err)
	}
	if before.Mode()&os.ModeCharDevice == 0 {
		t.Skipf("%s is not a character device", os.DevNull)
	}

	if err := validateReportPathWritable(os.DevNull); err != nil {
		t.Fatalf("validateReportPathWritable(%s): %v", os.DevNull, err)
	}

	after, err := os.Stat(os.DevNull)
	if err != nil {
		t.Fatalf("%s was removed: %v", os.DevNull, err)
	}
	if after.Mode()&os.ModeCharDevice == 0 {
		t.Fatalf("%s was replaced by a regular file", os.DevNull)
	}
	if !os.SameFile(before, after) {
		t.Fatalf("%s was replaced (inode changed)", os.DevNull)
	}
}

func TestValidateReportPathWritableNonexistentPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")

	if err := validateReportPathWritable(path); err != nil {
		t.Fatalf("validateReportPathWritable: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("validation should not create the report file, stat err = %v", err)
	}
}

func TestValidateReportPathWritableMissingParentDir(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-such-dir", "report.json")

	if err := validateReportPathWritable(path); err == nil {
		t.Fatal("expected an error for a report path in a missing directory")
	}
}

func TestValidateReportPathWritableDirectory(t *testing.T) {
	if err := validateReportPathWritable(t.TempDir()); err == nil {
		t.Fatal("expected an error when the report path is a directory")
	}
}
