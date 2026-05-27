package vulner

import (
	"encoding/json"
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

type KnownVuln struct {
	Package  string
	Version  string
	Severity types.Severity
	Title    string
	CVE      string
}

var knownVulns = []KnownVuln{
	{
		Package:  "lodash",
		Version:  "<4.17.21",
		Severity: types.SeverityHigh,
		Title:    "Prototype Pollution in lodash",
		CVE:      "CVE-2021-23337",
	},
	{
		Package:  "express",
		Version:  "<4.17.3",
		Severity: types.SeverityMedium,
		Title:    "ReDoS in Express",
		CVE:      "CVE-2022-24999",
	},
	{
		Package:  "jsonwebtoken",
		Version:  "<9.0.0",
		Severity: types.SeverityHigh,
		Title:    "Authentication Bypass in jsonwebtoken",
		CVE:      "CVE-2022-23529",
	},
	{
		Package:  "moment",
		Version:  "<2.29.4",
		Severity: types.SeverityMedium,
		Title:    "Path Traversal in moment",
		CVE:      "CVE-2022-31129",
	},
	{
		Package:  "axios",
		Version:  "<0.28.0",
		Severity: types.SeverityMedium,
		Title:    "Regular Expression Denial of Service in axios",
		CVE:      "CVE-2023-26136",
	},
}

type DepFile struct {
	Path    string
	Type    string
	Content []byte
}

type VulnerChecker struct {
	KnownVulns  []KnownVuln
	Concurrency int
}

func New() *VulnerChecker {
	return &VulnerChecker{
		KnownVulns:  knownVulns,
		Concurrency: runtime.NumCPU(),
	}
}

func (v *VulnerChecker) Check(root string) ([]types.Issue, error) {
	depFiles, err := v.findDepFiles(root)
	if err != nil {
		return nil, fmt.Errorf("find dependency files: %w", err)
	}

	var wg sync.WaitGroup
	fileCh := make(chan DepFile, v.Concurrency)
	issueCh := make(chan []types.Issue, v.Concurrency)
	var mu sync.Mutex
	var allIssues []types.Issue

	for i := 0; i < v.Concurrency; i++ {
		wg.Add(1)
		go v.worker(root, fileCh, issueCh, &wg)
	}

	go func() {
		for _, f := range depFiles {
			fileCh <- f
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

func (v *VulnerChecker) worker(root string, fileCh <-chan DepFile, issueCh chan<- []types.Issue, wg *sync.WaitGroup) {
	defer wg.Done()
	for df := range fileCh {
		issues, err := v.checkFile(df, root)
		if err == nil && len(issues) > 0 {
			issueCh <- issues
		}
	}
}

func (v *VulnerChecker) findDepFiles(root string) ([]DepFile, error) {
	var files []DepFile

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}

		name := d.Name()
		switch name {
		case "package.json", "go.mod", "requirements.txt", "pom.xml", "build.gradle", "Gemfile.lock", "Cargo.lock":
			content, err := os.ReadFile(path)
			if err == nil {
				files = append(files, DepFile{
					Path:    path,
					Type:    name,
					Content: content,
				})
			}
		}

		return nil
	})

	return files, err
}

func (v *VulnerChecker) checkFile(df DepFile, root string) ([]types.Issue, error) {
	relPath, err := filepath.Rel(root, df.Path)
	if err != nil {
		relPath = df.Path
	}

	switch df.Type {
	case "package.json":
		return v.checkPackageJSON(df.Content, relPath)
	case "go.mod":
		return v.checkGoMod(df.Content, relPath)
	case "requirements.txt":
		return v.checkRequirements(df.Content, relPath)
	default:
		return v.checkGeneric(df.Content, relPath, df.Type)
	}
}

func (v *VulnerChecker) checkPackageJSON(content []byte, relPath string) ([]types.Issue, error) {
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}

	if err := json.Unmarshal(content, &pkg); err != nil {
		return nil, err
	}

	var issues []types.Issue

	checkDeps := func(deps map[string]string) {
		for name, version := range deps {
			for _, vuln := range v.KnownVulns {
				if strings.EqualFold(name, vuln.Package) {
					ver := strings.TrimLeft(version, "^~>=<")
					if v.isVersionAffected(ver, vuln.Version) {
						issues = append(issues, types.Issue{
							ID:          fmt.Sprintf("vuln-%s-%s", name, ver),
							Type:        types.IssueTypeVulnerability,
							Severity:    vuln.Severity,
							Title:       vuln.Title,
							Description: fmt.Sprintf("Package %s version %s has known vulnerability: %s", name, version, vuln.CVE),
							Location: types.Location{
								File: relPath,
							},
							RuleID:     vuln.CVE,
							References: []string{fmt.Sprintf("https://cve.mitre.org/cgi-bin/cvename.cgi?name=%s", vuln.CVE)},
						})
					}
				}
			}
		}
	}

	checkDeps(pkg.Dependencies)
	checkDeps(pkg.DevDependencies)

	return issues, nil
}

func (v *VulnerChecker) checkGoMod(content []byte, relPath string) ([]types.Issue, error) {
	var issues []types.Issue
	lines := strings.Split(string(content), "\n")

	for lineNum, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "require ") || (strings.HasPrefix(line, "\t") && strings.Contains(line, " ")) {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				pkg := strings.Trim(parts[0], "\t")
				ver := parts[1]

				vulnPackages := map[string]string{
					"golang.org/x/crypto":       "<0.17.0",
					"golang.org/x/net":          "<0.17.0",
					"golang.org/x/text":         "<0.13.0",
					"github.com/gin-gonic/gin":  "<1.9.0",
					"github.com/ethereum/go-ethereum": "<1.13.5",
				}

				for vulnPkg, affectedVer := range vulnPackages {
					if strings.HasPrefix(pkg, vulnPkg) {
						if v.isVersionAffected(ver, affectedVer) {
							issues = append(issues, types.Issue{
								ID:          fmt.Sprintf("go-vuln-%s-%s", pkg, ver),
								Type:        types.IssueTypeVulnerability,
								Severity:    types.SeverityHigh,
								Title:       fmt.Sprintf("Potential vulnerability in %s", pkg),
								Description: fmt.Sprintf("Go module %s version %s may have known vulnerabilities", pkg, ver),
								Location: types.Location{
									File: relPath,
									Line: lineNum + 1,
								},
								RuleID: "go-vuln-check",
								References: []string{"https://pkg.go.dev/vuln/"},
							})
						}
					}
				}
			}
		}
	}

	return issues, nil
}

func (v *VulnerChecker) checkRequirements(content []byte, relPath string) ([]types.Issue, error) {
	var issues []types.Issue
	lines := strings.Split(string(content), "\n")

	vulnPatterns := map[string]*regexp.Regexp{
		"django":   regexp.MustCompile(`(?i)django[<>=]*([0-9.]+)`),
		"flask":    regexp.MustCompile(`(?i)flask[<>=]*([0-9.]+)`),
		"requests": regexp.MustCompile(`(?i)requests[<>=]*([0-9.]+)`),
		"numpy":    regexp.MustCompile(`(?i)numpy[<>=]*([0-9.]+)`),
		"pyyaml":   regexp.MustCompile(`(?i)pyyaml[<>=]*([0-9.]+)`),
	}

	for lineNum, line := range lines {
		for pkg, pattern := range vulnPatterns {
			if match := pattern.FindStringSubmatch(line); len(match) > 1 {
				ver := match[1]
				issues = append(issues, types.Issue{
					ID:          fmt.Sprintf("py-vuln-%s-%s", pkg, ver),
					Type:        types.IssueTypeVulnerability,
					Severity:    types.SeverityMedium,
					Title:       fmt.Sprintf("Check %s for known vulnerabilities", pkg),
					Description: fmt.Sprintf("Python package %s version %s should be checked for known vulnerabilities", pkg, ver),
					Location: types.Location{
						File: relPath,
						Line: lineNum + 1,
					},
					RuleID:     "py-vuln-check",
					References: []string{"https://pypi.org/project/" + pkg + "/#history"},
				})
			}
		}
	}

	return issues, nil
}

func (v *VulnerChecker) checkGeneric(content []byte, relPath, fileType string) ([]types.Issue, error) {
	var issues []types.Issue

	patterns := []string{
		"eval(", "exec(", "new Function(", "setTimeout(", "setInterval(",
		"innerHTML", "outerHTML", "document.write(",
		"SELECT.*FROM", "INSERT.*INTO", "UPDATE.*SET", "DELETE.*FROM",
	}

	lines := strings.Split(string(content), "\n")
	for lineNum, line := range lines {
		for _, pattern := range patterns {
			if strings.Contains(strings.ToLower(line), strings.ToLower(pattern)) {
				issues = append(issues, types.Issue{
					ID:          fmt.Sprintf("sec-pattern-%s-%d", relPath, lineNum+1),
					Type:        types.IssueTypeVulnerability,
					Severity:    types.SeverityMedium,
					Title:       fmt.Sprintf("Potential security pattern: %s", pattern),
					Description: fmt.Sprintf("Found pattern '%s' which may indicate security concerns", pattern),
					Location: types.Location{
						File: relPath,
						Line: lineNum + 1,
					},
					RuleID: "security-pattern",
				})
				break
			}
		}
	}

	return issues, nil
}

func (v *VulnerChecker) isVersionAffected(ver, affectedRange string) bool {
	if affectedRange == "" {
		return true
	}

	if strings.HasPrefix(affectedRange, "<") {
		affectedVer := strings.TrimPrefix(affectedRange, "<")
		return v.compareVersions(ver, affectedVer) < 0
	}
	if strings.HasPrefix(affectedRange, "<=") {
		affectedVer := strings.TrimPrefix(affectedRange, "<=")
		return v.compareVersions(ver, affectedVer) <= 0
	}

	return strings.Contains(ver, affectedRange)
}

func (v *VulnerChecker) compareVersions(a, b string) int {
	aParts := strings.Split(strings.Split(a, "-")[0], ".")
	bParts := strings.Split(strings.Split(b, "-")[0], ".")

	for i := 0; i < len(aParts) && i < len(bParts); i++ {
		aNum := parseInt(aParts[i])
		bNum := parseInt(bParts[i])
		if aNum < bNum {
			return -1
		}
		if aNum > bNum {
			return 1
		}
	}

	if len(aParts) < len(bParts) {
		return -1
	}
	if len(aParts) > len(bParts) {
		return 1
	}
	return 0
}

func parseInt(s string) int {
	n := 0
	for _, c := range s {
		if c >= '0' && c <= '9' {
			n = n*10 + int(c-'0')
		} else {
			break
		}
	}
	return n
}
