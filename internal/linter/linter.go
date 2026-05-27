package linter

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"github.com/gitaudit/cli/pkg/types"
)

type LintRule struct {
	ID          string
	Pattern     *regexp.Regexp
	Severity    types.Severity
	Title       string
	Description string
	FileExts    []string
	Enabled     bool
}

var lintRules = []LintRule{
	{
		ID:          "todo-comment",
		Pattern:     regexp.MustCompile(`(?i)\b(TODO|FIXME|BUG|HACK|XXX|OPTIMIZE|REVIEW)\b\s*[:(]?`),
		Severity:    types.SeverityInfo,
		Title:       "TODO/FIXME Comment",
		Description: "Found a TODO or FIXME comment that needs attention",
		Enabled:     true,
	},
	{
		ID:          "debug-print",
		Pattern:     regexp.MustCompile(`\b(fmt\.Print|console\.log|System\.out\.print|debug\.log|log\.Debug)\s*\(`),
		Severity:    types.SeverityLow,
		Title:       "Debug Print Statement",
		Description: "Potential debug print statement found in production code",
		FileExts:    []string{".go", ".js", ".ts", ".jsx", ".tsx", ".java", ".py"},
		Enabled:     true,
	},
	{
		ID:          "hardcoded-ip",
		Pattern:     regexp.MustCompile(`\b(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.0\.0\.1|0\.0\.0\.0)\b`),
		Severity:    types.SeverityLow,
		Title:       "Hardcoded Private IP Address",
		Description: "Hardcoded private IP address detected, consider using configuration",
		Enabled:     true,
	},
	{
		ID:          "long-line",
		Severity:    types.SeverityInfo,
		Title:       "Long Line",
		Description: "Line exceeds 150 characters",
		Enabled:     false,
	},
	{
		ID:          "trailing-whitespace",
		Pattern:     regexp.MustCompile(`\s+$`),
		Severity:    types.SeverityInfo,
		Title:       "Trailing Whitespace",
		Description: "Line has trailing whitespace",
		Enabled:     false,
	},
	{
		ID:          "no-newline-eof",
		Severity:    types.SeverityInfo,
		Title:       "No Newline at End of File",
		Description: "File does not end with a newline",
		Enabled:     false,
	},
}

var codeFileExts = map[string]bool{
	".go": true, ".py": true, ".js": true, ".ts": true, ".jsx": true, ".tsx": true,
	".java": true, ".c": true, ".cpp": true, ".h": true, ".hpp": true,
	".cs": true, ".rb": true, ".php": true, ".swift": true, ".kt": true,
	".rs": true, ".scala": true, ".sh": true, ".bash": true, ".zsh": true,
}

type Linter struct {
	Rules       []LintRule
	MaxLineLen  int
	MaxFileSize int64
	Concurrency int
}

func New() *Linter {
	enabledRules := make([]LintRule, 0)
	for _, r := range lintRules {
		if r.Enabled {
			enabledRules = append(enabledRules, r)
		}
	}
	return &Linter{
		Rules:       enabledRules,
		MaxLineLen:  150,
		MaxFileSize: 10 * 1024 * 1024,
		Concurrency: runtime.NumCPU(),
	}
}

func (l *Linter) Lint(root string) ([]types.Issue, error) {
	files, err := l.collectFiles(root)
	if err != nil {
		return nil, fmt.Errorf("collect files: %w", err)
	}

	var wg sync.WaitGroup
	fileCh := make(chan string, l.Concurrency)
	issueCh := make(chan []types.Issue, l.Concurrency)
	var mu sync.Mutex
	var allIssues []types.Issue

	for i := 0; i < l.Concurrency; i++ {
		wg.Add(1)
		go l.worker(root, fileCh, issueCh, &wg)
	}

	go func() {
		for _, file := range files {
			fileCh <- file
		}
		close(fileCh)
	}()

	go func() {
		wg.Wait()
		close(issueCh)
	}()

	for issues := range issueCh {
		mu.Lock()
		allIssues = append(allIssues, issues...)
		mu.Unlock()
	}

	return allIssues, nil
}

func (l *Linter) worker(root string, fileCh <-chan string, issueCh chan<- []types.Issue, wg *sync.WaitGroup) {
	defer wg.Done()
	for path := range fileCh {
		issues, err := l.lintFile(path, root)
		if err == nil && len(issues) > 0 {
			issueCh <- issues
		}
	}
}

func (l *Linter) collectFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" ||
				name == "dist" || name == "build" || name == ".next" ||
				name == "__pycache__" {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if !codeFileExts[ext] {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > l.MaxFileSize {
			return nil
		}
		files = append(files, path)
		return nil
	})
	return files, err
}

func (l *Linter) lintFile(path, root string) ([]types.Issue, error) {
	relPath, err := filepath.Rel(root, path)
	if err != nil {
		relPath = path
	}

	if isLintFalsePositive(relPath) {
		return nil, nil
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var issues []types.Issue
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1024*1024), 10*1024*1024)

	lineNum := 0
	var lastLine string
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		lastLine = line

		if len(line) > l.MaxLineLen {
			issues = append(issues, types.Issue{
				ID:          fmt.Sprintf("long-line-%s-%d", relPath, lineNum),
				Type:        types.IssueTypeLint,
				Severity:    types.SeverityInfo,
				Title:       "Long Line",
				Description: fmt.Sprintf("Line length %d exceeds maximum %d", len(line), l.MaxLineLen),
				Location: types.Location{
					File: relPath,
					Line: lineNum,
				},
				RuleID: "long-line",
			})
		}

		for _, rule := range l.Rules {
			if rule.Pattern == nil {
				continue
			}
			if len(rule.FileExts) > 0 {
				ext := strings.ToLower(filepath.Ext(path))
				matched := false
				for _, e := range rule.FileExts {
					if e == ext {
						matched = true
						break
					}
				}
				if !matched {
					continue
				}
			}
			if matches := rule.Pattern.FindAllStringIndex(line, -1); len(matches) > 0 {
				for _, match := range matches {
					matchText := line[match[0]:match[1]]
					if !isLintMatchFalsePositive(rule.ID, matchText, line) {
						issues = append(issues, types.Issue{
							ID:          fmt.Sprintf("%s-%s-%d", rule.ID, relPath, lineNum),
							Type:        types.IssueTypeLint,
							Severity:    rule.Severity,
							Title:       rule.Title,
							Description: rule.Description,
							Location: types.Location{
								File:   relPath,
								Line:   lineNum,
								Column: match[0] + 1,
							},
							Match:  matchText,
							RuleID: rule.ID,
						})
					}
				}
			}
		}
	}

	if lastLine != "" && scanner.Err() == nil {
		content, err := os.ReadFile(path)
		if err == nil && len(content) > 0 && content[len(content)-1] != '\n' {
			issues = append(issues, types.Issue{
				ID:          fmt.Sprintf("no-newline-eof-%s", relPath),
				Type:        types.IssueTypeLint,
				Severity:    types.SeverityInfo,
				Title:       "No Newline at End of File",
				Description: "File does not end with a newline character",
				Location: types.Location{
					File: relPath,
					Line: lineNum,
				},
				RuleID: "no-newline-eof",
			})
		}
	}

	return issues, scanner.Err()
}

func isLintFalsePositive(relPath string) bool {
	base := filepath.Base(relPath)
	lowerBase := strings.ToLower(base)
	if strings.Contains(lowerBase, "test") || strings.Contains(lowerBase, "spec") {
		return true
	}
	if strings.Contains(relPath, "testdata") || strings.Contains(relPath, "fixture") {
		return true
	}
	if strings.Contains(relPath, "vendor") || strings.Contains(relPath, "third_party") {
		return true
	}
	return false
}

func isLintMatchFalsePositive(ruleID, match, line string) bool {
	lowerLine := strings.ToLower(line)
	lowerMatch := strings.ToLower(match)

	if ruleID == "debug-print" {
		if strings.Contains(lowerLine, "test") || strings.Contains(lowerLine, "_test") {
			return true
		}
		if strings.Contains(lowerLine, "//") && strings.Index(lowerLine, "//") < strings.Index(lowerLine, "print") {
			return true
		}
		if strings.Contains(lowerMatch, "printf") || strings.Contains(lowerMatch, "println") {
			return false
		}
	}

	if ruleID == "todo-comment" {
		if strings.Contains(lowerLine, "autofix") || strings.Contains(lowerLine, "resolved") {
			return true
		}
	}

	if ruleID == "hardcoded-ip" {
		if strings.Contains(lowerLine, "example") || strings.Contains(lowerLine, "test") {
			return true
		}
		if strings.Contains(line, "//") || strings.Contains(line, "#") || strings.Contains(line, "/*") {
			return true
		}
	}

	return false
}
