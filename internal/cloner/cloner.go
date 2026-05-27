package cloner

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type RepoInfo struct {
	Path   string
	Commit string
	Branch string
	URL    string
}

type AuthConfig struct {
	Username   string
	Password   string
	Token      string
	SSHKeyPath string
}

func Clone(repoURL string, auth *AuthConfig) (*RepoInfo, error) {
	tmpDir, err := os.MkdirTemp("", "gitaudit-*")
	if err != nil {
		return nil, fmt.Errorf("create temp dir: %w", err)
	}

	cloneURL := repoURL
	if auth != nil {
		cloneURL = buildAuthenticatedURL(repoURL, auth)
	}

	cmd := exec.Command("git", "clone", "--depth", "1", "--quiet", cloneURL, tmpDir)
	cmd.Stderr = os.Stderr

	if auth != nil && auth.SSHKeyPath != "" {
		cmd.Env = append(os.Environ(),
			"GIT_SSH_COMMAND=ssh -i "+auth.SSHKeyPath+" -o StrictHostKeyChecking=no",
		)
	}

	if err := cmd.Run(); err != nil {
		os.RemoveAll(tmpDir)
		return nil, fmt.Errorf("clone repository: %w", err)
	}

	return getRepoInfo(tmpDir, repoURL)
}

func buildAuthenticatedURL(repoURL string, auth *AuthConfig) string {
	if strings.HasPrefix(repoURL, "git@") || strings.HasPrefix(repoURL, "ssh://") {
		return repoURL
	}

	if auth.Token != "" {
		if strings.Contains(repoURL, "github.com") {
			repoURL = strings.Replace(repoURL, "https://", "https://x-access-token:"+auth.Token+"@", 1)
		} else if strings.Contains(repoURL, "gitlab.com") {
			repoURL = strings.Replace(repoURL, "https://", "https://gitlab-ci-token:"+auth.Token+"@", 1)
		} else {
			repoURL = strings.Replace(repoURL, "https://", "https://"+auth.Token+"@", 1)
		}
	} else if auth.Username != "" && auth.Password != "" {
		repoURL = strings.Replace(repoURL, "https://", "https://"+auth.Username+":"+auth.Password+"@", 1)
	}

	return repoURL
}

func FromLocal(path string) (*RepoInfo, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("absolute path: %w", err)
	}

	if _, err := os.Stat(absPath); os.IsNotExist(err) {
		return nil, fmt.Errorf("path does not exist: %s", absPath)
	}

	return getRepoInfo(absPath, "")
}

func getRepoInfo(path, url string) (*RepoInfo, error) {
	info := &RepoInfo{
		Path: path,
		URL:  url,
	}

	commitCmd := exec.Command("git", "rev-parse", "HEAD")
	commitCmd.Dir = path
	if commit, err := commitCmd.Output(); err == nil {
		info.Commit = strings.TrimSpace(string(commit))
	}

	branchCmd := exec.Command("git", "rev-parse", "--abbrev-ref", "HEAD")
	branchCmd.Dir = path
	if branch, err := branchCmd.Output(); err == nil {
		info.Branch = strings.TrimSpace(string(branch))
	}

	if url == "" {
		urlCmd := exec.Command("git", "remote", "get-url", "origin")
		urlCmd.Dir = path
		if remoteURL, err := urlCmd.Output(); err == nil {
			info.URL = strings.TrimSpace(string(remoteURL))
		}
	}

	return info, nil
}

func Cleanup(path string) error {
	return os.RemoveAll(path)
}
