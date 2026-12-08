package sources

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestGitLogFullSHAWithAbbrevCommit verifies that git log output used for
// scanning always carries full-length commit SHAs, even when the repo (or
// environment) sets log.abbrevCommit=true. Finding fingerprints are keyed on
// the full SHA, so an abbreviated SHA breaks .gitleaksignore matching.
// See https://github.com/gitleaks/gitleaks/issues/2413
func TestGitLogFullSHAWithAbbrevCommit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}

	repoPath := t.TempDir()

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoPath
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s failed: %v\n%s", strings.Join(args, " "), err, out)
		}
	}

	runGit("init", "-q", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(repoPath, "secret.txt"), []byte("test content\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "secret.txt")
	runGit("commit", "-qm", "add secret")

	revParse := exec.Command("git", "rev-parse", "HEAD")
	revParse.Dir = repoPath
	fullSHABytes, err := revParse.Output()
	if err != nil {
		t.Fatal(err)
	}
	fullSHA := strings.TrimSpace(string(fullSHABytes))
	if len(fullSHA) != 40 {
		t.Fatalf("expected a 40 character full SHA, got %q", fullSHA)
	}

	// Simulate a user with log.abbrevCommit=true. Config is passed via
	// the environment so the test does not depend on git config file
	// handling in the sandbox.
	t.Setenv("GIT_CONFIG_COUNT", "1")
	t.Setenv("GIT_CONFIG_KEY_0", "log.abbrevCommit")
	t.Setenv("GIT_CONFIG_VALUE_0", "true")

	for _, logOpts := range []string{"", "--all"} {
		gitCmd, err := NewGitLogCmdContext(context.Background(), repoPath, logOpts)
		if err != nil {
			t.Fatalf("NewGitLogCmdContext(%q) failed: %v", logOpts, err)
		}

		var shas []string
		for f := range gitCmd.DiffFilesCh() {
			if f.PatchHeader != nil {
				shas = append(shas, f.PatchHeader.SHA)
			}
		}
		// Drain the error channel before waiting on the command.
		for range gitCmd.ErrCh() {
		}
		if err := gitCmd.Wait(); err != nil {
			t.Fatalf("git log command failed (logOpts %q): %v", logOpts, err)
		}

		if len(shas) == 0 {
			t.Fatalf("no commits found in git log output (logOpts %q)", logOpts)
		}
		for _, sha := range shas {
			if sha != fullSHA {
				t.Errorf("logOpts %q: got abbreviated commit SHA %q, want full SHA %q", logOpts, sha, fullSHA)
			}
		}
	}
}
