package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"

	"github.com/gitaudit/cli/internal/linter"
	"github.com/gitaudit/cli/internal/scanner"
	"github.com/gitaudit/cli/pkg/types"
)

type CustomRulesConfig struct {
	SecretRules []CustomSecretRule `json:"secret_rules"`
	LintRules   []CustomLintRule   `json:"lint_rules"`
}

type CustomSecretRule struct {
	ID       string `json:"id"`
	Pattern  string `json:"pattern"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
}

type CustomLintRule struct {
	ID          string   `json:"id"`
	Pattern     string   `json:"pattern"`
	Severity    string   `json:"severity"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	FileExts    []string `json:"file_exts"`
	Enabled     bool     `json:"enabled"`
}

func LoadRules(configPath string) (*CustomRulesConfig, error) {
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("read rules config: %w", err)
	}

	var config CustomRulesConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("parse rules config: %w", err)
	}

	return &config, nil
}

func (c *CustomRulesConfig) ToSecretRules() ([]scanner.SecretRule, error) {
	var rules []scanner.SecretRule

	for _, rule := range c.SecretRules {
		pattern, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return nil, fmt.Errorf("compile pattern %s: %w", rule.ID, err)
		}

		severity := types.Severity(rule.Severity)
		if severity == "" {
			severity = types.SeverityHigh
		}

		rules = append(rules, scanner.SecretRule{
			ID:       rule.ID,
			Pattern:  pattern,
			Severity: severity,
			Title:    rule.Title,
		})
	}

	return rules, nil
}

func (c *CustomRulesConfig) ToLintRules() ([]linter.LintRule, error) {
	var rules []linter.LintRule

	for _, rule := range c.LintRules {
		pattern, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return nil, fmt.Errorf("compile pattern %s: %w", rule.ID, err)
		}

		severity := types.Severity(rule.Severity)
		if severity == "" {
			severity = types.SeverityMedium
		}

		rules = append(rules, linter.LintRule{
			ID:          rule.ID,
			Pattern:     pattern,
			Severity:    severity,
			Title:       rule.Title,
			Description: rule.Description,
			FileExts:    rule.FileExts,
			Enabled:     rule.Enabled,
		})
	}

	return rules, nil
}

func LoadAndMergeRules(configPath string, defaultSecretRules []scanner.SecretRule, defaultLintRules []linter.LintRule) ([]scanner.SecretRule, []linter.LintRule, error) {
	if configPath == "" {
		return defaultSecretRules, defaultLintRules, nil
	}

	customConfig, err := LoadRules(configPath)
	if err != nil {
		return nil, nil, err
	}

	secretRules := defaultSecretRules
	if customSecretRules, err := customConfig.ToSecretRules(); err == nil {
		secretRules = append(secretRules, customSecretRules...)
	}

	lintRules := defaultLintRules
	if customLintRules, err := customConfig.ToLintRules(); err == nil {
		lintRules = append(lintRules, customLintRules...)
	}

	return secretRules, lintRules, nil
}
