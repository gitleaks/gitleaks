package config

import (
	"strings"

	"github.com/zricethezav/gitleaks/v8/regexp"
)

func anyRegexMatch(f string, res []*regexp.Regexp) bool {
	for _, re := range res {
		if regexMatched(f, re) {
			return true
		}
	}
	return false
}

func regexMatched(f string, re *regexp.Regexp) bool {
	if re == nil {
		return false
	}
	if re.FindString(f) != "" {
		return true
	}
	return false
}

// joinRegexOr combines multiple |patterns| into a single *regexp.Regexp.
// Each pattern gets its own group so inline flags like (?i) stay within it.
func joinRegexOr(patterns []*regexp.Regexp) *regexp.Regexp {
	var sb strings.Builder
	sb.WriteString("(?:")
	for i, pat := range patterns {
		sb.WriteString("(?:")
		sb.WriteString(pat.String())
		sb.WriteString(")")
		if i != len(patterns)-1 {
			sb.WriteString("|")
		}
	}
	sb.WriteString(")")
	return regexp.MustCompile(sb.String())
}
