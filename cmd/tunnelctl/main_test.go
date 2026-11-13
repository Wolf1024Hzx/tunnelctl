package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validConfig = `tunnels:
  - name: db
    ssh_host: deploy@127.0.0.1
    local_bind: 127.0.0.1:13306
    remote_target: 127.0.0.1:3306
    identity_file: ./id_ed25519
`

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code = run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func TestVersionFlag(t *testing.T) {
	code, stdout, stderr := runCLI(t, "-version")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "tunnelctl "+version) {
		t.Errorf("version output = %q", stdout)
	}
}

func TestValidateSucceeds(t *testing.T) {
	path := writeConfig(t, validConfig)
	code, stdout, stderr := runCLI(t, "-config", path, "-validate")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "configuration OK") || !strings.Contains(stdout, "db") {
		t.Errorf("validate output = %q", stdout)
	}
}

func TestValidateFailsWithFieldPath(t *testing.T) {
	path := writeConfig(t, `tunnels:
  - name: db
    ssh_host: deploy@127.0.0.1
    local_bind: 127.0.0.1:13306
`)
	code, stdout, stderr := runCLI(t, "-config", path, "-validate")
	if code != exitConfigError {
		t.Fatalf("exit code = %d, want %d", code, exitConfigError)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want empty in the failing validate case", stdout)
	}
	if !strings.Contains(stderr, "remote_target") {
		t.Errorf("stderr does not mention the offending field: %q", stderr)
	}
}

func TestValidateMissingFile(t *testing.T) {
	code, _, stderr := runCLI(t, "-config", filepath.Join(t.TempDir(), "nope.yaml"), "-validate")
	if code != exitConfigError {
		t.Fatalf("exit code = %d, want %d", code, exitConfigError)
	}
	if !strings.Contains(stderr, "read configuration file") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestUsageErrors(t *testing.T) {
	tests := [][]string{
		{"-nonsense"},
		{"extra-argument"},
	}
	for _, args := range tests {
		code, _, stderr := runCLI(t, args...)
		if code != exitUsageError {
			t.Errorf("run(%v) exit code = %d, want %d", args, code, exitUsageError)
		}
		if stderr == "" {
			t.Errorf("run(%v) produced no usage output", args)
		}
	}
}

func TestHelpFlag(t *testing.T) {
	code, _, stderr := runCLI(t, "-h")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if !strings.Contains(stderr, "Usage: tunnelctl") {
		t.Errorf("usage output = %q", stderr)
	}
}

func TestInvalidLogLevel(t *testing.T) {
	path := writeConfig(t, validConfig)
	code, _, stderr := runCLI(t, "-config", path, "-log-level", "loud", "-validate")
	if code != exitUsageError {
		t.Fatalf("exit code = %d, want %d", code, exitUsageError)
	}
	if !strings.Contains(stderr, "unknown log level") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestExampleConfigValidates(t *testing.T) {
	path := filepath.Join("..", "..", "config.example.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("example configuration not found: %v", err)
	}
	code, stdout, stderr := runCLI(t, "-config", path, "-validate")
	if code != 0 {
		t.Fatalf("example configuration is invalid: %s%s", stdout, stderr)
	}
	for _, name := range []string{"intranet-db", "bastion-web", "thirdparty-api"} {
		if !strings.Contains(stdout, name) {
			t.Errorf("validate output does not list tunnel %q: %s", name, stdout)
		}
	}
}
