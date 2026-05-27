package scanner

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type Gitignore struct {
	patterns []gitignorePattern
	rootDir  string
}

type gitignorePattern struct {
	pattern *regexp.Regexp
	negate  bool
	dirOnly bool
}

func NewGitignore(rootDir string) *Gitignore {
	g := &Gitignore{rootDir: rootDir}
	g.loadDefaultPatterns()
	return g
}

func (g *Gitignore) loadDefaultPatterns() {
	ignoreFile := filepath.Join(g.rootDir, ".gitignore")
	if content, err := os.ReadFile(ignoreFile); err == nil {
		g.parsePatterns(string(content))
	}
}

func (g *Gitignore) parsePatterns(content string) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		negate := false
		if strings.HasPrefix(line, "!") {
			negate = true
			line = line[1:]
		}

		dirOnly := false
		if strings.HasSuffix(line, "/") {
			dirOnly = true
			line = line[:len(line)-1]
		}

		regex := g.patternToRegex(line)
		g.patterns = append(g.patterns, gitignorePattern{
			pattern: regex,
			negate:  negate,
			dirOnly: dirOnly,
		})
	}
}

func (g *Gitignore) patternToRegex(pattern string) *regexp.Regexp {
	pattern = strings.TrimPrefix(pattern, "/")
	pattern = strings.ReplaceAll(pattern, "//", "/")

	var regexPattern strings.Builder
	regexPattern.WriteString("^")
	regexPattern.WriteString("(.*[/])?")

	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				regexPattern.WriteString(".*")
				i++
			} else {
				regexPattern.WriteString("[^/]*")
			}
		case '?':
			regexPattern.WriteString("[^/]")
		case '.':
			regexPattern.WriteString("\\.")
		default:
			regexPattern.WriteString(regexp.QuoteMeta(string(c)))
		}
	}

	regexPattern.WriteString("$")
	return regexp.MustCompile(regexPattern.String())
}

func (g *Gitignore) Ignore(path string, isDir bool) bool {
	relPath, err := filepath.Rel(g.rootDir, path)
	if err != nil {
		return false
	}
	relPath = filepath.ToSlash(relPath)

	baseName := filepath.Base(relPath)

	ignored := false
	for _, p := range g.patterns {
		if p.dirOnly && !isDir {
			continue
		}

		matches := p.pattern.MatchString(relPath) || p.pattern.MatchString(baseName)
		if matches {
			ignored = !p.negate
		}
	}
	return ignored
}
