package sources

import (
	"archive/zip"
	"bytes"
	"context"
	"regexp"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/zricethezav/gitleaks/v8/config"
)

func buildZipBytes(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range entries {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestFileNestedArchiveConfigAndOuterPaths(t *testing.T) {
	innerA := buildZipBytes(t, map[string][]byte{
		"keep.txt":           []byte("token=keep-a\n"),
		"ignored/secret.txt": []byte("token=skip-a\n"),
	})
	innerB := buildZipBytes(t, map[string][]byte{
		"keep.txt": []byte("token=keep-b\n"),
	})
	mid := buildZipBytes(t, map[string][]byte{
		"a.zip": innerA,
		"b.zip": innerB,
	})
	outer := buildZipBytes(t, map[string][]byte{
		"mid.zip": mid,
	})

	cfg := &config.Config{
		Allowlists: []*config.Allowlist{
			{
				Paths: []*regexp.Regexp{regexp.MustCompile(`^ignored/`)},
			},
		},
	}

	src := &File{
		Content:         bytes.NewReader(outer),
		Path:            "outer.zip",
		Config:          cfg,
		MaxArchiveDepth: 5,
	}

	got := make(map[string]string)
	err := src.Fragments(context.Background(), func(f Fragment, err error) error {
		require.NoError(t, err)
		got[f.FilePath] = f.Raw
		return nil
	})
	require.NoError(t, err)

	require.Equal(t, map[string]string{
		"outer.zip!mid.zip!a.zip!keep.txt": "token=keep-a\n",
		"outer.zip!mid.zip!b.zip!keep.txt": "token=keep-b\n",
	}, got)
}

func TestFileFullPathDoesNotMutateOuterPaths(t *testing.T) {
	outer := make([]string, 1, 4)
	outer[0] = "outer.zip"

	f1 := &File{Path: "a.txt", outerPaths: outer}
	f2 := &File{Path: "b.txt", outerPaths: outer}

	require.Equal(t, "outer.zip!a.txt", f1.FullPath())
	require.Equal(t, "outer.zip!b.txt", f2.FullPath())
	require.Equal(t, "outer.zip!a.txt", f1.FullPath())
}
