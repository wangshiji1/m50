package types

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

type IssueType string

const (
	IssueTypeSecret     IssueType = "secret"
	IssueTypeLint       IssueType = "lint"
	IssueTypeVulnerability IssueType = "vulnerability"
)

type Location struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column,omitempty"`
}

type Issue struct {
	ID          string   `json:"id"`
	Type        IssueType `json:"type"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Location    Location `json:"location"`
	Match       string   `json:"match,omitempty"`
	RuleID      string   `json:"rule_id,omitempty"`
	References  []string `json:"references,omitempty"`
}

type AuditResult struct {
	Repository string  `json:"repository"`
	Commit     string  `json:"commit,omitempty"`
	Branch     string  `json:"branch,omitempty"`
	Issues     []Issue `json:"issues"`
	Summary    Summary `json:"summary"`
}

type Summary struct {
	Total      int `json:"total"`
	Critical   int `json:"critical"`
	High       int `json:"high"`
	Medium     int `json:"medium"`
	Low        int `json:"low"`
	Info       int `json:"info"`
	Secrets    int `json:"secrets"`
	LintIssues int `json:"lint_issues"`
	Vulns      int `json:"vulnerabilities"`
}

type AuditConfig struct {
	Target         string
	LocalPath      string
	NoClone        bool
	SkipLint       bool
	SkipSecrets    bool
	SkipVulns      bool
	SkipHistory    bool
	OutputFormat   string
	OutputFile     string
	ExcludePaths   []string
	MaxFileSize    int64
	FailOnSeverity Severity
	AuthUsername   string
	AuthPassword   string
	AuthToken      string
	SSHKeyPath     string
	Concurrency    int
	UseGitignore   bool
}
