package cmd

import "testing"

// runDirectory used to accept any number of arguments and scan "." unless
// exactly one path was given, so `gitleaks dir one two` silently scanned the
// current directory. The command must refuse the extra arguments instead.
func TestDirectoryCmdAcceptsAtMostOnePath(t *testing.T) {
	if directoryCmd.Args == nil {
		t.Fatal("dir has no argument validator: multiple paths fall back to scanning the current directory")
	}

	if err := directoryCmd.Args(directoryCmd, nil); err != nil {
		t.Fatalf("no path refused: %v", err)
	}
	if err := directoryCmd.Args(directoryCmd, []string{"one"}); err != nil {
		t.Fatalf("one path refused: %v", err)
	}
	if err := directoryCmd.Args(directoryCmd, []string{"one", "two"}); err == nil {
		t.Fatal("two paths accepted: the scan would fall back to the current directory")
	}
}
