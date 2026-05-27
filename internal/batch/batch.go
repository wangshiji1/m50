package batch

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

type RepoTarget struct {
	URL     string
	Local   bool
	Auth    *AuthConfig
}

type AuthConfig struct {
	Token      string
	Username   string
	Password   string
	SSHKeyPath string
}

type BatchConfig struct {
	Targets      []RepoTarget
	StopOnError  bool
	MaxConcurrent int
}

func ParseTargets(args []string, file string, auth *AuthConfig) (*BatchConfig, error) {
	var targets []RepoTarget

	if file != "" {
		fileTargets, err := parseTargetsFile(file, auth)
		if err != nil {
			return nil, fmt.Errorf("parse targets file: %w", err)
		}
		targets = append(targets, fileTargets...)
	}

	for _, arg := range args {
		arg = strings.TrimSpace(arg)
		if arg == "" {
			continue
		}

		target := RepoTarget{
			URL:   arg,
			Local: false,
			Auth:  auth,
		}

		if info, err := os.Stat(arg); err == nil && info.IsDir() {
			if _, err := os.Stat(fmt.Sprintf("%s/.git", arg)); err == nil {
				target.Local = true
			}
		}

		targets = append(targets, target)
	}

	if len(targets) == 0 {
		return nil, fmt.Errorf("no targets specified")
	}

	return &BatchConfig{
		Targets:       targets,
		StopOnError:   false,
		MaxConcurrent: 3,
	}, nil
}

func parseTargetsFile(filePath string, auth *AuthConfig) ([]RepoTarget, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var targets []RepoTarget
	scanner := bufio.NewScanner(file)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.Split(line, ",")
		target := RepoTarget{
			URL:  strings.TrimSpace(parts[0]),
			Auth: auth,
		}

		if len(parts) > 1 {
			flag := strings.TrimSpace(parts[1])
			if flag == "local" || flag == "true" {
				target.Local = true
			}
		}

		if len(parts) > 2 {
			token := strings.TrimSpace(parts[2])
			if token != "" {
				target.Auth = &AuthConfig{Token: token}
			}
		}

		if len(parts) > 3 && target.Auth != nil {
			target.Auth.Username = strings.TrimSpace(parts[3])
		}

		if len(parts) > 4 && target.Auth != nil {
			target.Auth.Password = strings.TrimSpace(parts[4])
		}

		if target.URL != "" {
			targets = append(targets, target)
		}
	}

	return targets, scanner.Err()
}
