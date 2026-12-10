package uv

import (
	"bytes"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	clierrors "github.com/snyk/error-catalog-golang-public/cli"
	snykerrors "github.com/snyk/error-catalog-golang-public/snyk"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"

	"github.com/snyk/cli-extension-dep-graph/v2/internal/childenv"
)

var minVersion = Version{0, 9, 29}

var versionPattern = regexp.MustCompile(`(\d+)\.(\d+)\.(\d+)`)

// cmdExecutor interface for executing commands mockable.
type cmdExecutor interface {
	Execute(binary, dir string, args ...string) ([]byte, error)
	// VersionOutput runs `binary --version` alone, without the version check
	// Execute makes first, so reading the version starts the binary once.
	VersionOutput(binary string) ([]byte, error)
}

// uvCmdExecutor is the cmdExecutor implementation for the uv command, handling its execution and output capture.
type uvCmdExecutor struct{}

func (e *uvCmdExecutor) Execute(binary, dir string, args ...string) ([]byte, error) {
	// Check if uv binary exists in PATH and resolve the full path
	resolvedBinary, err := exec.LookPath(binary)
	if err != nil {
		return nil, clierrors.NewGeneralSCAFailureError(
			fmt.Sprintf("%s binary not found in PATH", binary),
			snyk_errors.WithCause(err),
		)
	}

	//nolint:govet // Reassigning to err is fine
	if err := checkVersion(resolvedBinary); err != nil {
		return nil, err
	}

	cmd := exec.Command(resolvedBinary, args...) //nolint:noctx // No context available in this function
	cmd.Dir = dir
	env, err := childenv.Environ(cmd.Dir)
	if err != nil {
		return nil, fmt.Errorf("prepare uv command: %w", err)
	}
	cmd.Env = env

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err = cmd.Run()
	if err != nil {
		return nil, clierrors.NewGeneralSCAFailureError(
			fmt.Sprintf("failed to execute uv export command: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String()),
			snyk_errors.WithCause(err),
		)
	}
	return stdout.Bytes(), nil
}

func (e *uvCmdExecutor) VersionOutput(binary string) ([]byte, error) {
	resolvedBinary, err := exec.LookPath(binary)
	if err != nil {
		return nil, fmt.Errorf("%s binary not found in PATH: %w", binary, err)
	}
	output, err := exec.Command(resolvedBinary, "--version").Output() //nolint:noctx // No context available in this function
	if err != nil {
		return output, fmt.Errorf("running %s --version: %w", binary, err)
	}
	return output, nil
}

func checkVersion(binary string) error {
	cmd := exec.Command(binary, "--version") //nolint:noctx // No context available in this function
	env, err := childenv.Environ(cmd.Dir)
	if err != nil {
		return fmt.Errorf("prepare %s version check: %w", binary, err)
	}
	cmd.Env = env
	output, err := cmd.Output()
	if err != nil {
		return clierrors.NewGeneralSCAFailureError(
			fmt.Sprintf("failed to get %s version\noutput: %s", binary, string(output)),
			snyk_errors.WithCause(err),
		)
	}
	return parseAndValidateVersion(binary, string(output))
}

func parseAndValidateVersion(binary, versionOutput string) error {
	matches := versionPattern.FindStringSubmatch(versionOutput)
	// First element in matches is the full match, remainder are capture groups
	if len(matches) < 4 {
		return clierrors.NewGeneralSCAFailureError(
			fmt.Sprintf("unable to parse %s version from output: %s", binary, versionOutput),
		)
	}

	curVersion := Version{
		mustAtoi(matches[1]),
		mustAtoi(matches[2]),
		mustAtoi(matches[3]),
	}
	// Min version containing SBOM export functionality
	if compareVersions(curVersion, minVersion) >= 0 {
		return nil
	}

	return snykerrors.NewRequirementsNotMetError(
		fmt.Sprintf(
			"%s version %s is not supported. Minimum required version is %s",
			binary,
			formatVersion(curVersion),
			formatVersion(minVersion),
		),
	)
}

type Version = [3]int

// Compares two semantic versions.
// Returns -1 if v1 < v2, 0 if v1 == v2, and 1 if v1 > v2.
func compareVersions(v1, v2 Version) int {
	for i := range len(v1) {
		if v1[i] < v2[i] {
			return -1
		}
		if v1[i] > v2[i] {
			return 1
		}
	}
	return 0
}

func mustAtoi(s string) int {
	i, err := strconv.Atoi(s)
	if err != nil {
		panic(fmt.Sprintf("failed to convert %q to int: %v", s, err))
	}
	return i
}

func formatVersion(version Version) string {
	versionStrs := make([]string, 0, len(version))
	for _, v := range version {
		versionStrs = append(versionStrs, strconv.Itoa(v))
	}
	return strings.Join(versionStrs, ".")
}
