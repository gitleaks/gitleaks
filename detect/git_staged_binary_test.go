package detect

import (
	"archive/zip"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/zricethezav/gitleaks/v8/cmd/scm"
	"github.com/zricethezav/gitleaks/v8/report"
	"github.com/zricethezav/gitleaks/v8/sources"
)

// githubPAT is a synthetic token matching the default github-pat rule.
const githubPAT = "ghp_Zq8xR2mV7kLp4Wn9Tb3Yc6Hd1Fs5Ga0Ju2Ke"

func gitIn(t *testing.T, dir string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=gitleaks-test",
		"GIT_AUTHOR_EMAIL=gitleaks-test@example.com",
		"GIT_COMMITTER_NAME=gitleaks-test",
		"GIT_COMMITTER_EMAIL=gitleaks-test@example.com",
	)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, out)
	return out
}

func initStagedRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitIn(t, dir, "init")
	gitIn(t, dir, "config", "user.email", "gitleaks-test@example.com")
	gitIn(t, dir, "config", "user.name", "gitleaks-test")
	gitIn(t, dir, "config", "core.autocrlf", "false")
	gitIn(t, dir, "commit", "--allow-empty", "-m", "init")
	return dir
}

func writeFile(t *testing.T, path string, content []byte) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, content, 0o644))
}

func secretLine() []byte {
	return []byte("token = \"" + githubPAT + "\"\n")
}

func requireBinaryDiff(t *testing.T, dir string, diffArgs ...string) {
	t.Helper()
	out := gitIn(t, dir, diffArgs...)
	require.Contains(t, string(out), "Binary files", "git did not classify the path as binary:\n%s", out)
}

func scanStaged(t *testing.T, dir string) []report.Finding {
	t.Helper()
	detector, err := NewDetectorDefaultConfig()
	require.NoError(t, err)
	gitCmd, err := sources.NewGitDiffCmd(dir, true)
	require.NoError(t, err)
	findings, err := detector.DetectGit(gitCmd, NewRemoteInfo(scm.NoPlatform, dir))
	require.NoError(t, err)
	return findings
}

func requireSecret(t *testing.T, findings []report.Finding, file string) {
	t.Helper()
	for _, f := range findings {
		if f.Secret == githubPAT && f.File == file {
			return
		}
	}
	t.Fatalf("expected %s to leak %s, got %#v", file, githubPAT, findings)
}

func requireNoSecret(t *testing.T, findings []report.Finding) {
	t.Helper()
	for _, f := range findings {
		if f.Secret == githubPAT {
			t.Fatalf("did not expect %s, got %#v", githubPAT, findings)
		}
	}
}

func TestStagedScanReadsGitBinaryMarkedText(t *testing.T) {
	// Regression for #2337: core.bigFileThreshold and -diff/binary attributes
	// make `git diff --staged` emit "Binary files differ". Skipping those
	// paths made pre-commit report a clean run. The fix reads the index blob.

	t.Run("bigFileThreshold", func(t *testing.T) {
		dir := initStagedRepo(t)
		writeFile(t, filepath.Join(dir, "secret.txt"), secretLine())
		gitIn(t, dir, "add", "secret.txt")
		gitIn(t, dir, "config", "core.bigFileThreshold", "10")
		requireBinaryDiff(t, dir, "diff", "-U0", "--no-ext-diff", "--staged", ".")

		requireSecret(t, scanStaged(t, dir), "secret.txt")
	})

	t.Run("diffAttribute", func(t *testing.T) {
		dir := initStagedRepo(t)
		writeFile(t, filepath.Join(dir, "secret.txt"), secretLine())
		writeFile(t, filepath.Join(dir, ".gitattributes"), []byte("secret.txt -diff\n"))
		gitIn(t, dir, "add", "secret.txt", ".gitattributes")
		requireBinaryDiff(t, dir, "diff", "-U0", "--no-ext-diff", "--staged", ".")

		requireSecret(t, scanStaged(t, dir), "secret.txt")
	})

	// `binary` is the attribute macro the issue names (-diff -merge -text),
	// applied as a pattern to a nested path.
	t.Run("binaryAttribute", func(t *testing.T) {
		dir := initStagedRepo(t)
		writeFile(t, filepath.Join(dir, "nested", "secret.txt"), secretLine())
		writeFile(t, filepath.Join(dir, ".gitattributes"), []byte("*.txt binary\n"))
		gitIn(t, dir, "add", "nested/secret.txt", ".gitattributes")
		requireBinaryDiff(t, dir, "diff", "-U0", "--no-ext-diff", "--staged", ".")

		requireSecret(t, scanStaged(t, dir), "nested/secret.txt")
	})

	// A quoted attribute path must round-trip through git cat-file.
	t.Run("quotedPath", func(t *testing.T) {
		dir := initStagedRepo(t)
		rel := "dir/my secret.txt"
		writeFile(t, filepath.Join(dir, filepath.FromSlash(rel)), secretLine())
		writeFile(t, filepath.Join(dir, ".gitattributes"), []byte("\"dir/my secret.txt\" -diff\n"))
		gitIn(t, dir, "add", rel, ".gitattributes")
		requireBinaryDiff(t, dir, "diff", "-U0", "--no-ext-diff", "--staged", ".")

		requireSecret(t, scanStaged(t, dir), rel)
	})

	// The secret sits past git's 8000-byte binary probe. Scanning only the
	// probe window would miss it, and so would skipping the binary diff.
	t.Run("secretPastProbeWindow", func(t *testing.T) {
		dir := initStagedRepo(t)
		body := append(bytes.Repeat([]byte("a"), 9000), secretLine()...)
		writeFile(t, filepath.Join(dir, "secret.txt"), body)
		gitIn(t, dir, "add", "secret.txt")
		gitIn(t, dir, "config", "core.bigFileThreshold", "10")
		requireBinaryDiff(t, dir, "diff", "-U0", "--no-ext-diff", "--staged", ".")

		requireSecret(t, scanStaged(t, dir), "secret.txt")
	})

	// Pre-commit must scan the index, not a worktree edit made after git add.
	t.Run("indexNotWorktree", func(t *testing.T) {
		dir := initStagedRepo(t)
		secretPath := filepath.Join(dir, "secret.txt")
		writeFile(t, secretPath, secretLine())
		writeFile(t, filepath.Join(dir, ".gitattributes"), []byte("secret.txt -diff\n"))
		gitIn(t, dir, "add", "secret.txt", ".gitattributes")
		writeFile(t, secretPath, []byte("token = \"redacted\"\n"))
		worktree, err := os.ReadFile(secretPath)
		require.NoError(t, err)
		require.NotContains(t, string(worktree), githubPAT)
		requireBinaryDiff(t, dir, "diff", "-U0", "--no-ext-diff", "--staged", ".")

		requireSecret(t, scanStaged(t, dir), "secret.txt")
	})

	// A NUL in the first 8000 bytes is real binary content (#1541). The token
	// comes first so a scan of the blob would report it: the default path
	// allowlist does not cover .dat, and MIME detection does not skip it.
	// .bin/.png/etc are already allowlisted and would hide this regression.
	t.Run("realBinarySkipped", func(t *testing.T) {
		dir := initStagedRepo(t)
		body := append(secretLine(), 0x00, 0x01, 0x02, 0x03)
		writeFile(t, filepath.Join(dir, "payload.dat"), body)
		gitIn(t, dir, "add", "payload.dat")
		requireBinaryDiff(t, dir, "diff", "-U0", "--no-ext-diff", "--staged", ".")

		requireNoSecret(t, scanStaged(t, dir))
	})

	// Staged archives stay on the blob path. A NUL probe must not drop them.
	t.Run("stagedArchive", func(t *testing.T) {
		dir := initStagedRepo(t)
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		entry, err := zw.Create("secret.txt")
		require.NoError(t, err)
		_, err = entry.Write(secretLine())
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		writeFile(t, filepath.Join(dir, "secrets.zip"), buf.Bytes())
		gitIn(t, dir, "add", "secrets.zip")
		requireBinaryDiff(t, dir, "diff", "-U0", "--no-ext-diff", "--staged", ".")

		detector, err := NewDetectorDefaultConfig()
		require.NoError(t, err)
		detector.MaxArchiveDepth = 1
		gitCmd, err := sources.NewGitDiffCmd(dir, true)
		require.NoError(t, err)
		findings, err := detector.DetectGit(gitCmd, NewRemoteInfo(scm.NoPlatform, dir))
		require.NoError(t, err)
		requireSecret(t, findings, "secrets.zip!secret.txt")
	})
}

func TestGitLogStillSkipsTextMarkedBinary(t *testing.T) {
	// #2337 is limited to staged diffs. git log must keep skipping
	// non-archive binaries, including text that config marks binary.
	dir := initStagedRepo(t)
	writeFile(t, filepath.Join(dir, "secret.txt"), secretLine())
	gitIn(t, dir, "add", "secret.txt")
	gitIn(t, dir, "commit", "-m", "add secret")
	gitIn(t, dir, "config", "core.bigFileThreshold", "10")
	requireBinaryDiff(t, dir, "log", "-p", "-U0", "--full-history", "--all")

	detector, err := NewDetectorDefaultConfig()
	require.NoError(t, err)
	gitCmd, err := sources.NewGitLogCmd(dir, "")
	require.NoError(t, err)
	findings, err := detector.DetectGit(gitCmd, NewRemoteInfo(scm.NoPlatform, dir))
	require.NoError(t, err)
	requireNoSecret(t, findings)
}
