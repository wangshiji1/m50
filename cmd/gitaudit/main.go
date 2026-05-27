package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/gitaudit/cli/internal/batch"
	"github.com/gitaudit/cli/internal/cloner"
	"github.com/gitaudit/cli/internal/history"
	"github.com/gitaudit/cli/internal/linter"
	"github.com/gitaudit/cli/internal/reporter"
	"github.com/gitaudit/cli/internal/rules"
	"github.com/gitaudit/cli/internal/scanner"
	"github.com/gitaudit/cli/internal/vulner"
	"github.com/gitaudit/cli/pkg/types"
)

var (
	version = "1.2.0"
)

func main() {
	var (
		target          string
		noClone         bool
		skipLint        bool
		skipSecrets     bool
		skipVulns       bool
		skipHistory     bool
		outputFormat    string
		outputFile      string
		failOnSeverity  string
		showVersion     bool
		verbose         bool
		authUsername    string
		authPassword    string
		authToken       string
		sshKeyPath      string
		concurrency     int
		noGitignore     bool
		batchFile       string
		rulesConfigFile string
		historyDepth    int
	)

	flag.StringVar(&target, "target", "", "Target repository (URL or local path)")
	flag.BoolVar(&noClone, "no-clone", false, "Treat target as local path, skip cloning")
	flag.BoolVar(&skipLint, "skip-lint", false, "Skip code linting")
	flag.BoolVar(&skipSecrets, "skip-secrets", false, "Skip secret scanning")
	flag.BoolVar(&skipVulns, "skip-vulns", false, "Skip vulnerability checking")
	flag.BoolVar(&skipHistory, "skip-history", false, "Skip history scanning")
	flag.StringVar(&outputFormat, "format", "text", "Output format: text, json, sarif")
	flag.StringVar(&outputFile, "output", "", "Output file path (default: stdout)")
	flag.StringVar(&failOnSeverity, "fail-on", "high", "Fail CI on severity: critical, high, medium, low, info, none")
	flag.BoolVar(&showVersion, "version", false, "Show version")
	flag.BoolVar(&verbose, "verbose", false, "Verbose output")
	flag.StringVar(&authUsername, "username", "", "Username for private repository authentication")
	flag.StringVar(&authPassword, "password", "", "Password for private repository authentication")
	flag.StringVar(&authToken, "token", "", "Token for private repository authentication (GitHub/GitLab)")
	flag.StringVar(&sshKeyPath, "ssh-key", "", "Path to SSH private key for authentication")
	flag.IntVar(&concurrency, "concurrency", 0, "Number of concurrent workers (default: CPU count)")
	flag.BoolVar(&noGitignore, "no-gitignore", false, "Disable .gitignore parsing")
	flag.StringVar(&batchFile, "batch", "", "File containing list of repositories to scan")
	flag.StringVar(&rulesConfigFile, "rules", "", "Custom rules configuration file (JSON)")
	flag.IntVar(&historyDepth, "history-depth", 100, "Number of commits to scan in history")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "GitAudit - Git Repository Security Audit Tool v%s\n\n", version)
		fmt.Fprintf(os.Stderr, "Usage: %s [options] <repository>\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Examples:\n")
		fmt.Fprintf(os.Stderr, "  %s https://github.com/user/repo.git\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -no-clone /path/to/local/repo\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -format sarif -output report.sarif https://github.com/user/repo.git\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  %s -batch repos.txt -fail-on critical\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
	}

	boolFlags := map[string]bool{
		"no-clone":     true,
		"skip-lint":    true,
		"skip-secrets": true,
		"skip-vulns":   true,
		"skip-history": true,
		"version":      true,
		"verbose":      true,
		"no-gitignore": true,
	}

	args := os.Args[1:]
	var newArgs []string
	var posArgs []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			flagName := strings.TrimLeft(arg, "-")
			newArgs = append(newArgs, arg)
			if !boolFlags[flagName] && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				newArgs = append(newArgs, args[i+1])
				i++
			}
		} else {
			posArgs = append(posArgs, arg)
		}
	}

	os.Args = append([]string{os.Args[0]}, newArgs...)
	flag.Parse()

	if showVersion {
		fmt.Printf("gitaudit v%s\n", version)
		os.Exit(0)
	}

	if target == "" && len(posArgs) > 0 {
		target = posArgs[0]
	}

	auth := &batch.AuthConfig{
		Token:      authToken,
		Username:   authUsername,
		Password:   authPassword,
		SSHKeyPath: sshKeyPath,
	}

	var batchConfig *batch.BatchConfig
	var err error

	if batchFile != "" {
		batchConfig, err = batch.ParseTargets(posArgs, batchFile, auth)
	} else if target != "" {
		batchConfig, err = batch.ParseTargets([]string{target}, "", auth)
	} else {
		flag.Usage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing targets: %v\n", err)
		os.Exit(1)
	}

	config := types.AuditConfig{
		Target:         target,
		NoClone:        noClone,
		SkipLint:       skipLint,
		SkipSecrets:    skipSecrets,
		SkipVulns:      skipVulns,
		OutputFormat:   outputFormat,
		OutputFile:     outputFile,
		FailOnSeverity: types.Severity(strings.ToLower(failOnSeverity)),
		AuthUsername:   authUsername,
		AuthPassword:   authPassword,
		AuthToken:      authToken,
		SSHKeyPath:     sshKeyPath,
		Concurrency:    concurrency,
		UseGitignore:   !noGitignore,
	}

	if len(batchConfig.Targets) == 1 {
		result, err := runAudit(config, batchConfig.Targets[0], rulesConfigFile, historyDepth, verbose)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}

		r := reporter.New(config.OutputFormat, config.OutputFile)
		if err := r.Report(result); err != nil {
			fmt.Fprintf(os.Stderr, "Error generating report: %v\n", err)
			os.Exit(1)
		}

		exitCode := getExitCode(result, config.FailOnSeverity)
		os.Exit(exitCode)
	} else {
		results := runBatchAudit(config, batchConfig, rulesConfigFile, historyDepth, verbose)

		r := reporter.New(config.OutputFormat, config.OutputFile)
		for i, result := range results {
			if i > 0 {
				fmt.Println()
			}
			if err := r.Report(result); err != nil {
				fmt.Fprintf(os.Stderr, "Error generating report: %v\n", err)
			}
		}

		hasHighSeverity := false
		for _, result := range results {
			if getExitCode(result, config.FailOnSeverity) == 1 {
				hasHighSeverity = true
				break
			}
		}

		if hasHighSeverity {
			os.Exit(1)
		}
	}
}

func runBatchAudit(config types.AuditConfig, batchConfig *batch.BatchConfig, rulesFile string, historyDepth int, verbose bool) []*types.AuditResult {
	var results []*types.AuditResult
	var mu sync.Mutex
	var wg sync.WaitGroup

	sem := make(chan struct{}, batchConfig.MaxConcurrent)

	for _, target := range batchConfig.Targets {
		wg.Add(1)
		sem <- struct{}{}

		go func(t batch.RepoTarget) {
			defer wg.Done()
			defer func() { <-sem }()

			if verbose {
				fmt.Printf("Scanning: %s\n", t.URL)
			}

			config := config
			if t.Local {
				config.NoClone = true
			}
			if t.Auth != nil {
				config.AuthToken = t.Auth.Token
				config.AuthUsername = t.Auth.Username
				config.AuthPassword = t.Auth.Password
				config.SSHKeyPath = t.Auth.SSHKeyPath
			}

			target := t
			result, err := runAudit(config, target, rulesFile, historyDepth, verbose)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Error scanning %s: %v\n", t.URL, err)
				return
			}

			mu.Lock()
			results = append(results, result)
			mu.Unlock()
		}(target)
	}

	wg.Wait()
	return results
}

func runAudit(config types.AuditConfig, target batch.RepoTarget, rulesFile string, historyDepth int, verbose bool) (*types.AuditResult, error) {
	var repoInfo *cloner.RepoInfo
	var err error
	var cleanupPath string

	auth := &cloner.AuthConfig{
		Username:   config.AuthUsername,
		Password:   config.AuthPassword,
		Token:      config.AuthToken,
		SSHKeyPath: config.SSHKeyPath,
	}

	if target.Local || config.NoClone {
		if verbose {
			fmt.Printf("Using local repository: %s\n", target.URL)
		}
		repoInfo, err = cloner.FromLocal(target.URL)
	} else {
		if verbose {
			fmt.Printf("Cloning repository: %s\n", target.URL)
		}
		if auth.Token != "" || auth.Username != "" || auth.SSHKeyPath != "" {
			if verbose {
				fmt.Println("Using authentication for private repository")
			}
		}
		repoInfo, err = cloner.Clone(target.URL, auth)
		if repoInfo != nil {
			cleanupPath = repoInfo.Path
		}
	}

	if err != nil {
		return nil, fmt.Errorf("prepare repository: %w", err)
	}

	if cleanupPath != "" {
		defer cloner.Cleanup(cleanupPath)
	}

	result := &types.AuditResult{
		Repository: target.URL,
		Commit:     repoInfo.Commit,
		Branch:     repoInfo.Branch,
	}

	var allIssues []types.Issue

	if !config.SkipSecrets {
		if verbose {
			fmt.Println("Scanning for secrets...")
		}
		s := scanner.New()
		if config.Concurrency > 0 {
			s.Concurrency = config.Concurrency
		}
		s.UseGitignore = config.UseGitignore

		if rulesFile != "" {
			if customSecretRules, _, err := rules.LoadAndMergeRules(rulesFile, s.Rules, nil); err == nil {
				s.Rules = customSecretRules
			}
		}

		issues, err := s.Scan(repoInfo.Path)
		if err != nil {
			return nil, fmt.Errorf("secret scan: %w", err)
		}
		allIssues = append(allIssues, issues...)
		if verbose {
			fmt.Printf("  Found %d secrets\n", len(issues))
		}
	}

	if !config.SkipLint {
		if verbose {
			fmt.Println("Linting code...")
		}
		l := linter.New()
		if config.Concurrency > 0 {
			l.Concurrency = config.Concurrency
		}

		if rulesFile != "" {
			if _, customLintRules, err := rules.LoadAndMergeRules(rulesFile, nil, l.Rules); err == nil {
				l.Rules = customLintRules
			}
		}

		issues, err := l.Lint(repoInfo.Path)
		if err != nil {
			return nil, fmt.Errorf("lint: %w", err)
		}
		allIssues = append(allIssues, issues...)
		if verbose {
			fmt.Printf("  Found %d lint issues\n", len(issues))
		}
	}

	if !config.SkipVulns {
		if verbose {
			fmt.Println("Checking for vulnerabilities...")
		}
		v := vulner.New()
		if config.Concurrency > 0 {
			v.Concurrency = config.Concurrency
		}
		issues, err := v.Check(repoInfo.Path)
		if err != nil {
			return nil, fmt.Errorf("vulnerability check: %w", err)
		}
		allIssues = append(allIssues, issues...)
		if verbose {
			fmt.Printf("  Found %d vulnerabilities\n", len(issues))
		}
	}

	if !config.SkipSecrets && !config.SkipHistory && historyDepth > 0 {
		if verbose {
			fmt.Println("Scanning commit history...")
		}
		h := history.NewHistoryScanner()
		h.MaxCommits = historyDepth
		historyIssues, err := h.ScanHistory(repoInfo.Path)
		if err == nil {
			for _, hi := range historyIssues {
				allIssues = append(allIssues, hi.Issue)
			}
			if verbose {
				fmt.Printf("  Found %d issues in history\n", len(historyIssues))
			}
		}
	}

	result.Issues = allIssues
	result.Summary = calculateSummary(allIssues)

	return result, nil
}

func calculateSummary(issues []types.Issue) types.Summary {
	var summary types.Summary
	summary.Total = len(issues)

	for _, issue := range issues {
		switch issue.Severity {
		case types.SeverityCritical:
			summary.Critical++
		case types.SeverityHigh:
			summary.High++
		case types.SeverityMedium:
			summary.Medium++
		case types.SeverityLow:
			summary.Low++
		case types.SeverityInfo:
			summary.Info++
		}

		switch issue.Type {
		case types.IssueTypeSecret:
			summary.Secrets++
		case types.IssueTypeLint:
			summary.LintIssues++
		case types.IssueTypeVulnerability:
			summary.Vulns++
		}
	}

	return summary
}

func getExitCode(result *types.AuditResult, failOn types.Severity) int {
	if failOn == "none" {
		return 0
	}

	severityWeight := map[types.Severity]int{
		types.SeverityCritical: 5,
		types.SeverityHigh:     4,
		types.SeverityMedium:   3,
		types.SeverityLow:      2,
		types.SeverityInfo:     1,
	}

	threshold := severityWeight[failOn]
	if threshold == 0 {
		threshold = severityWeight[types.SeverityHigh]
	}

	for _, issue := range result.Issues {
		if severityWeight[issue.Severity] >= threshold {
			return 1
		}
	}

	return 0
}
