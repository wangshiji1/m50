package history

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"github.com/gitaudit/cli/pkg/types"
)

type HistoryScanner struct {
	MaxCommits int
	Rules      []HistoryRule
}

type HistoryRule struct {
	ID       string
	Pattern  *regexp.Regexp
	Severity types.Severity
	Title    string
}

type CommitInfo struct {
	Hash    string
	Author  string
	Date    string
	Message string
}

type HistoryIssue struct {
	types.Issue
	Commit CommitInfo
}

var defaultHistoryRules = []HistoryRule{
	{
		ID:       "aws-access-key",
		Pattern:  regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		Severity: types.SeverityCritical,
		Title:    "AWS Access Key in history",
	},
	{
		ID:       "github-token",
		Pattern:  regexp.MustCompile(`ghp_[A-Za-z0-9]{36}`),
		Severity: types.SeverityCritical,
		Title:    "GitHub Token in history",
	},
	{
		ID:       "private-key",
		Pattern:  regexp.MustCompile(`-----BEGIN (RSA|OPENSSH|DSA|EC) PRIVATE KEY-----`),
		Severity: types.SeverityCritical,
		Title:    "Private Key in history",
	},
	{
		ID:       "password-generic",
		Pattern:  regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*["'][^"']{6,}["']`),
		Severity: types.SeverityHigh,
		Title:    "Password in history",
	},
	{
		ID:       "api-key-generic",
		Pattern:  regexp.MustCompile(`(?i)(api[_-]?key|apikey)\s*[:=]\s*["']?[A-Za-z0-9]{20,}["']?`),
		Severity: types.SeverityHigh,
		Title:    "API Key in history",
	},
}

func NewHistoryScanner() *HistoryScanner {
	return &HistoryScanner{
		MaxCommits: 100,
		Rules:      defaultHistoryRules,
	}
}

func (h *HistoryScanner) ScanHistory(repoPath string) ([]HistoryIssue, error) {
	commits, err := h.getCommits(repoPath)
	if err != nil {
		return nil, fmt.Errorf("get commits: %w", err)
	}

	var issues []HistoryIssue
	for _, commit := range commits {
		diff, err := h.getCommitDiff(repoPath, commit.Hash)
		if err != nil {
			continue
		}

		for _, rule := range h.Rules {
			matches := rule.Pattern.FindAllStringIndex(diff, -1)
			for _, match := range matches {
				matchText := diff[match[0]:match[1]]
				if !isHistoryFalsePositive(matchText) {
					lineNum := h.getLineNumber(diff, match[0])
					issues = append(issues, HistoryIssue{
						Issue: types.Issue{
							ID:       fmt.Sprintf("%s-%s-%d", rule.ID, commit.Hash[:8], lineNum),
							Type:     types.IssueTypeSecret,
							Severity: rule.Severity,
							Title:    rule.Title,
							Location: types.Location{
								File: "commit:" + commit.Hash[:8],
								Line: lineNum,
							},
							Match:  matchText,
							RuleID: rule.ID,
						},
						Commit: commit,
					})
				}
			}
		}
	}

	return issues, nil
}

func (h *HistoryScanner) getCommits(repoPath string) ([]CommitInfo, error) {
	cmd := exec.Command("git", "log", fmt.Sprintf("--max-count=%d", h.MaxCommits),
		"--format=%H|%an|%ai|%s")
	cmd.Dir = repoPath
	cmd.Stderr = os.Stderr

	output, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	var commits []CommitInfo
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		parts := strings.SplitN(line, "|", 4)
		if len(parts) >= 4 {
			commits = append(commits, CommitInfo{
				Hash:    parts[0],
				Author:  parts[1],
				Date:    parts[2],
				Message: parts[3],
			})
		}
	}

	return commits, nil
}

func (h *HistoryScanner) getCommitDiff(repoPath, commitHash string) (string, error) {
	cmd := exec.Command("git", "show", "--format=", "--stat=0", commitHash)
	cmd.Dir = repoPath
	cmd.Stderr = os.Stderr

	output, err := cmd.Output()
	if err != nil {
		return "", err
	}

	return string(output), nil
}

func (h *HistoryScanner) getLineNumber(diff string, position int) int {
	lineNum := 1
	for i := 0; i < position && i < len(diff); i++ {
		if diff[i] == '\n' {
			lineNum++
		}
	}
	return lineNum
}

func isHistoryFalsePositive(match string) bool {
	lower := strings.ToLower(match)

	if strings.Contains(lower, "xxxx") {
		return true
	}
	if strings.Contains(lower, "example") {
		return true
	}
	if strings.HasPrefix(lower, "ghp_xxxx") {
		return true
	}

	return false
}
