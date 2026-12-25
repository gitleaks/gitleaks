package sources

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fatih/semgroup"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/zricethezav/gitleaks/v8/config"
)

func runGit(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v failed: %s", args, string(out))
	return strings.TrimSpace(string(out))
}

func TestNewGitLogCmdContext_IgnoresPrettyAndDateConfig(t *testing.T) {
	const (
		authorName  = "Test Author"
		authorEmail = "test@example.com"
		commitDate  = "2024-06-15T10:20:30Z"
		commitMsg   = "add config"
	)

	cases := []struct {
		name         string
		gitConfig    map[string]string
		globalConfig string
		logOpts      string
	}{
		{
			name: "log.date relative",
			gitConfig: map[string]string{
				"log.date": "relative",
			},
			globalConfig: "",
			logOpts:      "",
		},
		{
			name: "log.date human",
			gitConfig: map[string]string{
				"log.date": "human",
			},
			globalConfig: "",
			logOpts:      "",
		},
		{
			name: "log.date custom format",
			gitConfig: map[string]string{
				"log.date": "format:%Y/%m/%d",
			},
			globalConfig: "",
			logOpts:      "",
		},
		{
			name: "format.pretty custom format",
			gitConfig: map[string]string{
				"format.pretty": "format:%C(yellow)%h %Cblue%>(12)%ad %Cgreen%<(7)%aN%Cred%d %Creset%s",
			},
			globalConfig: "",
			logOpts:      "",
		},
		{
			name: "format.pretty oneline",
			gitConfig: map[string]string{
				"format.pretty": "oneline",
			},
			globalConfig: "",
			logOpts:      "",
		},
		{
			name: "format.pretty short",
			gitConfig: map[string]string{
				"format.pretty": "short",
			},
			globalConfig: "",
			logOpts:      "",
		},
		{
			name: "format.pretty and log.date combined",
			gitConfig: map[string]string{
				"format.pretty": "format:%C(yellow)%h %Cblue%>(12)%ad %Cgreen%<(7)%aN%Cred%d %Creset%s",
				"log.date":      "relative",
			},
			globalConfig: "",
			logOpts:      "",
		},
		{
			name: "format.pretty and log.date with log-opts",
			gitConfig: map[string]string{
				"format.pretty": "format:%C(yellow)%h %Cblue%>(12)%ad %Cgreen%<(7)%aN%Cred%d %Creset%s",
				"log.date":      "relative",
			},
			globalConfig: "",
			logOpts:      "--all",
		},
		{
			name:         "global gitconfig format.pretty and log.date",
			gitConfig:    nil,
			globalConfig: "[log]\n\tdate = relative\n[format]\n\tpretty = format:%C(yellow)%h %Cblue%>(12)%ad %Cgreen%<(7)%aN%Cred%d %Creset%s\n",
			logOpts:      "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			globalCfgPath := filepath.Join(t.TempDir(), "gitconfig")
			err := os.WriteFile(globalCfgPath, []byte(tc.globalConfig), 0o600)
			require.NoError(t, err)
			t.Setenv("GIT_CONFIG_GLOBAL", globalCfgPath)
			t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

			repoDir := t.TempDir()
			runGit(t, repoDir, nil, "init")
			runGit(t, repoDir, nil, "config", "user.name", authorName)
			runGit(t, repoDir, nil, "config", "user.email", authorEmail)
			runGit(t, repoDir, nil, "config", "commit.gpgsign", "false")

			err = os.WriteFile(filepath.Join(repoDir, "secret.txt"), []byte("key=value\n"), 0o600)
			require.NoError(t, err)
			runGit(t, repoDir, nil, "add", "secret.txt")
			runGit(
				t,
				repoDir,
				[]string{
					"GIT_AUTHOR_DATE=" + commitDate,
					"GIT_COMMITTER_DATE=" + commitDate,
				},
				"commit", "-m", commitMsg,
			)
			expectedSHA := runGit(t, repoDir, nil, "rev-parse", "HEAD")

			for k, v := range tc.gitConfig {
				runGit(t, repoDir, nil, "config", k, v)
			}

			ctx := context.Background()
			gitCmd, err := NewGitLogCmdContext(ctx, repoDir, tc.logOpts)
			require.NoError(t, err)

			gitSource := &Git{
				Cmd:             gitCmd,
				Config:          new(config.Config),
				Remote:          nil,
				Sema:            semgroup.NewGroup(ctx, 1),
				MaxArchiveDepth: 0,
			}

			var (
				mu        sync.Mutex
				fragments []Fragment
			)
			err = gitSource.Fragments(ctx, func(f Fragment, err error) error {
				if err != nil {
					return err
				}
				mu.Lock()
				fragments = append(fragments, f)
				mu.Unlock()
				return nil
			})
			require.NoError(t, err)
			require.Len(t, fragments, 1)

			f := fragments[0]
			assert.Equal(t, "secret.txt", f.FilePath)
			assert.Equal(t, expectedSHA, f.CommitSHA)
			require.NotNil(t, f.CommitInfo)
			assert.Equal(t, expectedSHA, f.CommitInfo.SHA)
			assert.Equal(t, authorName, f.CommitInfo.AuthorName)
			assert.Equal(t, authorEmail, f.CommitInfo.AuthorEmail)
			assert.Equal(t, commitDate, f.CommitInfo.Date)
			assert.Equal(t, commitMsg, f.CommitInfo.Message)
		})
	}
}

// TODO: commenting out this test for now because it's flaky. Alternatives to consider to get this working:
// -- use `git stash` instead of `restore()`

// const repoBasePath = "../../testdata/repos/"

// const expectPath = "../../testdata/expected/"

// func TestGitLog(t *testing.T) {
// 	tests := []struct {
// 		source   string
// 		logOpts  string
// 		expected string
// 	}{
// 		{
// 			source:   filepath.Join(repoBasePath, "small"),
// 			expected: filepath.Join(expectPath, "git", "small.txt"),
// 		},
// 		{
// 			source:   filepath.Join(repoBasePath, "small"),
// 			expected: filepath.Join(expectPath, "git", "small-branch-foo.txt"),
// 			logOpts:  "--all foo...",
// 		},
// 	}

// 	err := moveDotGit("dotGit", ".git")
// 	if err != nil {
// 		t.Fatal(err)
// 	}
// 	defer func() {
// 		if err = moveDotGit(".git", "dotGit"); err != nil {
// 			t.Fatal(err)
// 		}
// 	}()

// 	for _, tt := range tests {
// 		files, err := git.GitLog(tt.source, tt.logOpts)
// 		if err != nil {
// 			t.Error(err)
// 		}

// 		var diffSb strings.Builder
// 		for f := range files {
// 			for _, tf := range f.TextFragments {
// 				diffSb.WriteString(tf.Raw(gitdiff.OpAdd))
// 			}
// 		}

// 		expectedBytes, err := os.ReadFile(tt.expected)
// 		if err != nil {
// 			t.Error(err)
// 		}
// 		expected := string(expectedBytes)
// 		if expected != diffSb.String() {
// 			// write string builder to .got file using os.Create
// 			err = os.WriteFile(strings.Replace(tt.expected, ".txt", ".got.txt", 1), []byte(diffSb.String()), 0644)
// 			if err != nil {
// 				t.Error(err)
// 			}
// 			t.Error("expected: ", expected, "got: ", diffSb.String())
// 		}
// 	}
// }

// func TestGitDiff(t *testing.T) {
// 	tests := []struct {
// 		source    string
// 		expected  string
// 		additions string
// 		target    string
// 	}{
// 		{
// 			source:    filepath.Join(repoBasePath, "small"),
// 			expected:  "this line is added\nand another one",
// 			additions: "this line is added\nand another one",
// 			target:    filepath.Join(repoBasePath, "small", "main.go"),
// 		},
// 	}

// 	err := moveDotGit("dotGit", ".git")
// 	if err != nil {
// 		t.Fatal(err)
// 	}
// 	defer func() {
// 		if err = moveDotGit(".git", "dotGit"); err != nil {
// 			t.Fatal(err)
// 		}
// 	}()

// 	for _, tt := range tests {
// 		noChanges, err := os.ReadFile(tt.target)
// 		if err != nil {
// 			t.Error(err)
// 		}
// 		err = os.WriteFile(tt.target, []byte(tt.additions), 0644)
// 		if err != nil {
// 			restore(tt.target, noChanges, t)
// 			t.Error(err)
// 		}

// 		files, err := git.GitDiff(tt.source, false)
// 		if err != nil {
// 			restore(tt.target, noChanges, t)
// 			t.Error(err)
// 		}

// 		for f := range files {
// 			sb := strings.Builder{}
// 			for _, tf := range f.TextFragments {
// 				sb.WriteString(tf.Raw(gitdiff.OpAdd))
// 			}
// 			if sb.String() != tt.expected {
// 				restore(tt.target, noChanges, t)
// 				t.Error("expected: ", tt.expected, "got: ", sb.String())
// 			}
// 		}
// 		restore(tt.target, noChanges, t)
// 	}
// }

// func restore(path string, data []byte, t *testing.T) {
// 	err := os.WriteFile(path, data, 0644)
// 	if err != nil {
// 		t.Fatal(err)
// 	}
// }

// func moveDotGit(from, to string) error {
// 	repoDirs, err := os.ReadDir("../../testdata/repos")
// 	if err != nil {
// 		return err
// 	}
// 	for _, dir := range repoDirs {
// 		if to == ".git" {
// 			_, err := os.Stat(fmt.Sprintf("%s/%s/%s", repoBasePath, dir.Name(), "dotGit"))
// 			if os.IsNotExist(err) {
// 				// dont want to delete the only copy of .git accidentally
// 				continue
// 			}
// 			os.RemoveAll(fmt.Sprintf("%s/%s/%s", repoBasePath, dir.Name(), ".git"))
// 		}
// 		if !dir.IsDir() {
// 			continue
// 		}
// 		_, err := os.Stat(fmt.Sprintf("%s/%s/%s", repoBasePath, dir.Name(), from))
// 		if os.IsNotExist(err) {
// 			continue
// 		}

// 		err = os.Rename(fmt.Sprintf("%s/%s/%s", repoBasePath, dir.Name(), from),
// 			fmt.Sprintf("%s/%s/%s", repoBasePath, dir.Name(), to))
// 		if err != nil {
// 			return err
// 		}
// 	}
// 	return nil
// }
