package scanner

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

type SecretRule struct {
	ID       string
	Pattern  *regexp.Regexp
	Severity types.Severity
	Title    string
}

var defaultRules = []SecretRule{
	{
		ID:       "aws-access-key",
		Pattern:  regexp.MustCompile(`(?i)aws[_-]?access[_-]?key[_-]?id\s*[:=]\s*["']?[A-Z0-9]{20}["']?`),
		Severity: types.SeverityCritical,
		Title:    "AWS Access Key ID detected",
	},
	{
		ID:       "aws-secret-key",
		Pattern:  regexp.MustCompile(`(?i)aws[_-]?secret[_-]?access[_-]?key\s*[:=]\s*["']?[A-Za-z0-9/+=]{40}["']?`),
		Severity: types.SeverityCritical,
		Title:    "AWS Secret Access Key detected",
	},
	{
		ID:       "github-token",
		Pattern:  regexp.MustCompile(`ghp_[A-Za-z0-9]{36}`),
		Severity: types.SeverityCritical,
		Title:    "GitHub Personal Access Token detected",
	},
	{
		ID:       "github-oauth",
		Pattern:  regexp.MustCompile(`gho_[A-Za-z0-9]{36}`),
		Severity: types.SeverityCritical,
		Title:    "GitHub OAuth Token detected",
	},
	{
		ID:       "slack-token",
		Pattern:  regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,48}`),
		Severity: types.SeverityCritical,
		Title:    "Slack Token detected",
	},
	{
		ID:       "private-key",
		Pattern:  regexp.MustCompile(`-----BEGIN (RSA|OPENSSH|DSA|EC|PGP|ENCRYPTED) PRIVATE KEY-----`),
		Severity: types.SeverityCritical,
		Title:    "Private Key detected",
	},
	{
		ID:       "api-key-generic",
		Pattern:  regexp.MustCompile(`(?i)(api[_-]?key|apikey)\s*[:=]\s*["']?[A-Za-z0-9]{20,}["']?`),
		Severity: types.SeverityHigh,
		Title:    "Generic API Key detected",
	},
	{
		ID:       "password-generic",
		Pattern:  regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*["'][^"']{6,}["']`),
		Severity: types.SeverityHigh,
		Title:    "Hardcoded Password detected",
	},
	{
		ID:       "secret-generic",
		Pattern:  regexp.MustCompile(`(?i)(secret|token)\s*[:=]\s*["'][^"']{10,}["']`),
		Severity: types.SeverityHigh,
		Title:    "Hardcoded Secret/Token detected",
	},
	{
		ID:       "jwt-token",
		Pattern:  regexp.MustCompile(`eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+`),
		Severity: types.SeverityMedium,
		Title:    "JWT Token detected",
	},
	{
		ID:       "connection-string",
		Pattern:  regexp.MustCompile(`(?i)(postgres|mysql|mongodb|redis)://[a-zA-Z0-9]+:[^@]+@`),
		Severity: types.SeverityHigh,
		Title:    "Database Connection String with credentials detected",
	},
	{
		ID:       "google-api-key",
		Pattern:  regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`),
		Severity: types.SeverityHigh,
		Title:    "Google API Key detected",
	},
}

var defaultExcludeExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
	".bmp": true, ".ico": true, ".svg": true, ".webp": true,
	".pdf": true, ".doc": true, ".docx": true, ".xls": true,
	".xlsx": true, ".ppt": true, ".pptx": true, ".zip": true,
	".tar": true, ".gz": true, ".rar": true, ".7z": true,
	".exe": true, ".dll": true, ".so": true, ".dylib": true,
	".bin": true, ".dat": true, ".woff": true, ".woff2": true,
	".ttf": true, ".eot": true, ".otf": true,
}

var defaultExcludeDirs = map[string]bool{
	".git":          true,
	"node_modules":  true,
	"vendor":        true,
	"dist":          true,
	"build":         true,
	".idea":         true,
	".vscode":       true,
	"__pycache__":   true,
	".pytest_cache": true,
	".next":         true,
	".nuxt":         true,
	".cache":        true,
	".parcel-cache": true,
	".turbo":        true,
	".terraform":    true,
	".serverless":   true,
	"coverage":      true,
	"logs":          true,
	"tmp":           true,
	"temp":          true,
}

type Scanner struct {
	Rules        []SecretRule
	ExcludePaths []string
	MaxFileSize  int64
	Concurrency  int
	UseGitignore bool
}

func New() *Scanner {
	return &Scanner{
		Rules:        defaultRules,
		MaxFileSize:  10 * 1024 * 1024,
		Concurrency:  runtime.NumCPU(),
		UseGitignore: true,
	}
}

func (s *Scanner) Scan(root string) ([]types.Issue, error) {
	var gitignore *Gitignore
	if s.UseGitignore {
		gitignore = NewGitignore(root)
	}

	files, err := s.collectFiles(root, gitignore)
	if err != nil {
		return nil, fmt.Errorf("collect files: %w", err)
	}

	var wg sync.WaitGroup
	fileCh := make(chan string, s.Concurrency)
	issueCh := make(chan []types.Issue, s.Concurrency)
	var mu sync.Mutex
	var allIssues []types.Issue

	for i := 0; i < s.Concurrency; i++ {
		wg.Add(1)
		go s.worker(root, fileCh, issueCh, &wg)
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

func (s *Scanner) worker(root string, fileCh <-chan string, issueCh chan<- []types.Issue, wg *sync.WaitGroup) {
	defer wg.Done()

	for path := range fileCh {
		issues, err := s.scanFile(path, root)
		if err == nil && len(issues) > 0 {
			issueCh <- issues
		}
	}
}

func (s *Scanner) collectFiles(root string, gitignore *Gitignore) ([]string, error) {
	var files []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}

		if d.IsDir() {
			name := d.Name()
			if defaultExcludeDirs[name] {
				return filepath.SkipDir
			}
			if gitignore != nil && gitignore.Ignore(path, true) {
				return filepath.SkipDir
			}
			return nil
		}

		ext := strings.ToLower(filepath.Ext(path))
		if defaultExcludeExts[ext] {
			return nil
		}

		info, err := d.Info()
		if err != nil || info.Size() > s.MaxFileSize {
			return nil
		}

		if gitignore != nil && gitignore.Ignore(path, false) {
			return nil
		}

		files = append(files, path)
		return nil
	})

	return files, err
}

func (s *Scanner) scanFile(path, root string) ([]types.Issue, error) {
	relPath, err := filepath.Rel(root, path)
	if err != nil {
		relPath = path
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
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		for _, rule := range s.Rules {
			if matches := rule.Pattern.FindAllStringIndex(line, -1); len(matches) > 0 {
				for _, match := range matches {
					matchText := line[match[0]:match[1]]
					if !isFalsePositive(matchText) {
						issues = append(issues, types.Issue{
							ID:       fmt.Sprintf("%s-%s-%d", rule.ID, relPath, lineNum),
							Type:     types.IssueTypeSecret,
							Severity: rule.Severity,
							Title:    rule.Title,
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

	return issues, scanner.Err()
}

func isFalsePositive(match string) bool {
	lower := strings.ToLower(match)

	if strings.Contains(lower, "xxxx") {
		return true
	}
	if strings.Contains(lower, "example") {
		return true
	}
	if strings.Contains(lower, "your_") || strings.Contains(lower, "your-") {
		return true
	}
	if strings.Contains(lower, "changeme") || strings.Contains(lower, "change_me") {
		return true
	}
	if strings.Contains(lower, "placeholder") {
		return true
	}
	if strings.Contains(lower, "replace_") || strings.Contains(lower, "replace-") {
		return true
	}
	if strings.HasPrefix(lower, "ghp_xxxx") || strings.HasPrefix(lower, "gho_xxxx") {
		return true
	}
	if strings.Contains(lower, "redacted") {
		return true
	}
	if match == "AKIAIOSFODNN7EXAMPLE" || match == "AKIA1234567890EXAMPLE" {
		return true
	}

	return false
}
