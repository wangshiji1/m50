package reporter

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/gitaudit/cli/pkg/types"
)

type Reporter struct {
	Format string
	Output string
}

func New(format, output string) *Reporter {
	return &Reporter{
		Format: strings.ToLower(format),
		Output: output,
	}
}

func (r *Reporter) Report(result *types.AuditResult) error {
	var output io.Writer
	if r.Output != "" && r.Output != "-" {
		f, err := os.Create(r.Output)
		if err != nil {
			return fmt.Errorf("create output file: %w", err)
		}
		defer f.Close()
		output = f
	} else {
		output = os.Stdout
	}

	switch r.Format {
	case "sarif":
		return r.reportSARIF(result, output)
	case "json":
		return r.reportJSON(result, output)
	default:
		return r.reportText(result, output)
	}
}

func (r *Reporter) reportText(result *types.AuditResult, w io.Writer) error {
	severityColors := map[types.Severity]string{
		types.SeverityCritical: "\033[31m",
		types.SeverityHigh:     "\033[35m",
		types.SeverityMedium:   "\033[33m",
		types.SeverityLow:      "\033[36m",
		types.SeverityInfo:     "\033[32m",
	}
	resetColor := "\033[0m"

	fmt.Fprintln(w, "========================================")
	fmt.Fprintln(w, "       Git Repository Audit Report")
	fmt.Fprintln(w, "========================================")
	fmt.Fprintf(w, "Repository: %s\n", result.Repository)
	if result.Branch != "" {
		fmt.Fprintf(w, "Branch:     %s\n", result.Branch)
	}
	if result.Commit != "" {
		fmt.Fprintf(w, "Commit:     %s\n", result.Commit[:12])
	}
	fmt.Fprintf(w, "Generated:  %s\n", time.Now().Format(time.RFC3339))
	fmt.Fprintln(w, "========================================")
	fmt.Fprintln(w)

	fmt.Fprintln(w, "Summary:")
	fmt.Fprintf(w, "  Total Issues: %d\n", result.Summary.Total)
	fmt.Fprintf(w, "  Critical:     %d\n", result.Summary.Critical)
	fmt.Fprintf(w, "  High:         %d\n", result.Summary.High)
	fmt.Fprintf(w, "  Medium:       %d\n", result.Summary.Medium)
	fmt.Fprintf(w, "  Low:          %d\n", result.Summary.Low)
	fmt.Fprintf(w, "  Info:         %d\n", result.Summary.Info)
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  Secrets:      %d\n", result.Summary.Secrets)
	fmt.Fprintf(w, "  Lint Issues:  %d\n", result.Summary.LintIssues)
	fmt.Fprintf(w, "  Vulns:        %d\n", result.Summary.Vulns)
	fmt.Fprintln(w)

	if len(result.Issues) == 0 {
		fmt.Fprintln(w, "No issues found!")
		return nil
	}

	severityOrder := map[types.Severity]int{
		types.SeverityCritical: 0,
		types.SeverityHigh:     1,
		types.SeverityMedium:   2,
		types.SeverityLow:      3,
		types.SeverityInfo:     4,
	}

	sort.Slice(result.Issues, func(i, j int) bool {
		return severityOrder[result.Issues[i].Severity] < severityOrder[result.Issues[j].Severity]
	})

	fmt.Fprintln(w, "Issues:")
	fmt.Fprintln(w, "-------")

	for i, issue := range result.Issues {
		color := severityColors[issue.Severity]
		fmt.Fprintf(w, "\n%d. [%s%s%s] %s\n", i+1, color, strings.ToUpper(string(issue.Severity)), resetColor, issue.Title)
		fmt.Fprintf(w, "   Type:     %s\n", issue.Type)
		fmt.Fprintf(w, "   File:     %s\n", issue.Location.File)
		if issue.Location.Line > 0 {
			fmt.Fprintf(w, "   Line:     %d\n", issue.Location.Line)
			if issue.Location.Column > 0 {
				fmt.Fprintf(w, "   Column:   %d\n", issue.Location.Column)
			}
		}
		if issue.Description != "" {
			fmt.Fprintf(w, "   Details:  %s\n", issue.Description)
		}
		if issue.Match != "" {
			match := issue.Match
			if len(match) > 80 {
				match = match[:77] + "..."
			}
			fmt.Fprintf(w, "   Match:    %s\n", match)
		}
		if issue.RuleID != "" {
			fmt.Fprintf(w, "   Rule ID:  %s\n", issue.RuleID)
		}
		if len(issue.References) > 0 {
			fmt.Fprintf(w, "   Refs:     %s\n", strings.Join(issue.References, ", "))
		}
	}

	fmt.Fprintln(w)
	fmt.Fprintln(w, "========================================")
	if result.Summary.Critical > 0 || result.Summary.High > 0 {
		fmt.Fprintf(w, "⚠️  Found %d critical/high issues!\n", result.Summary.Critical+result.Summary.High)
	} else {
		fmt.Fprintln(w, "✅ Audit completed with no critical/high issues")
	}
	fmt.Fprintln(w, "========================================")

	return nil
}

type SARIFReport struct {
	Schema  string  `json:"$schema"`
	Version string  `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

type SARIFRun struct {
	Tool    SARIFTool   `json:"tool"`
	Results []SARIFResult `json:"results"`
	Invocations []SARIFInvocation `json:"invocations,omitempty"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri"`
	Rules          []SARIFRule `json:"rules"`
}

type SARIFRule struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	ShortDescription SARIFMultiformatMessage `json:"shortDescription"`
	FullDescription  SARIFMultiformatMessage `json:"fullDescription"`
	DefaultConfiguration SARIFRuleConfiguration `json:"defaultConfiguration"`
}

type SARIFMultiformatMessage struct {
	Text string `json:"text"`
}

type SARIFRuleConfiguration struct {
	Enabled bool   `json:"enabled"`
	Level   string `json:"level"`
}

type SARIFResult struct {
	RuleID  string `json:"ruleId"`
	Level   string `json:"level"`
	Message SARIFMultiformatMessage `json:"message"`
	Locations []SARIFLocation `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           SARIFRegion `json:"region"`
}

type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

type SARIFRegion struct {
	StartLine   int `json:"startLine,omitempty"`
	StartColumn int `json:"startColumn,omitempty"`
}

type SARIFInvocation struct {
	StartTimeUTC string `json:"startTimeUtc"`
	EndTimeUTC   string `json:"endTimeUtc"`
	ExitCode     int    `json:"exitCode"`
	ExecutionSuccessful bool `json:"executionSuccessful"`
}

func (r *Reporter) reportSARIF(result *types.AuditResult, w io.Writer) error {
	rulesMap := make(map[string]SARIFRule)
	var sarifResults []SARIFResult

	severityToLevel := map[types.Severity]string{
		types.SeverityCritical: "error",
		types.SeverityHigh:     "error",
		types.SeverityMedium:   "warning",
		types.SeverityLow:      "note",
		types.SeverityInfo:     "note",
	}

	for _, issue := range result.Issues {
		ruleID := issue.RuleID
		if ruleID == "" {
			ruleID = string(issue.Type)
		}

		if _, exists := rulesMap[ruleID]; !exists {
			rulesMap[ruleID] = SARIFRule{
				ID:   ruleID,
				Name: issue.Title,
				ShortDescription: SARIFMultiformatMessage{Text: issue.Title},
				FullDescription:  SARIFMultiformatMessage{Text: issue.Description},
				DefaultConfiguration: SARIFRuleConfiguration{
					Enabled: true,
					Level:   severityToLevel[issue.Severity],
				},
			}
		}

		sarifResult := SARIFResult{
			RuleID: ruleID,
			Level:  severityToLevel[issue.Severity],
			Message: SARIFMultiformatMessage{
				Text: fmt.Sprintf("%s: %s", issue.Title, issue.Description),
			},
			Locations: []SARIFLocation{
				{
					PhysicalLocation: SARIFPhysicalLocation{
						ArtifactLocation: SARIFArtifactLocation{
							URI: issue.Location.File,
						},
						Region: SARIFRegion{
							StartLine:   issue.Location.Line,
							StartColumn: issue.Location.Column,
						},
					},
				},
			},
		}

		if issue.Match != "" {
			sarifResult.PartialFingerprints = map[string]string{
				"match": issue.Match,
			}
		}

		sarifResults = append(sarifResults, sarifResult)
	}

	var rules []SARIFRule
	for _, rule := range rulesMap {
		rules = append(rules, rule)
	}

	report := SARIFReport{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "GitAudit",
						Version:        "1.0.0",
						InformationURI: "https://github.com/gitaudit/cli",
						Rules:          rules,
					},
				},
				Results: sarifResults,
				Invocations: []SARIFInvocation{
					{
						StartTimeUTC:       time.Now().UTC().Format(time.RFC3339),
						EndTimeUTC:         time.Now().UTC().Format(time.RFC3339),
						ExitCode:           0,
						ExecutionSuccessful: true,
					},
				},
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func (r *Reporter) reportJSON(result *types.AuditResult, w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
