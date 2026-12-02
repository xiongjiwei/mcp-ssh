package session_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xiongjiwei/mcp-ssh/session"
	mcpssh "github.com/xiongjiwei/mcp-ssh/ssh"
)

func newTestSession(t *testing.T) *session.Session {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	conn, err := mcpssh.New("bash", "", "", 5*time.Second)
	if err != nil {
		t.Fatalf("connector: %v", err)
	}
	return session.NewSession("testuser", "testhost", "test-id", conn, 1048576)
}

func TestSession_SimpleExec(t *testing.T) {
	s := newTestSession(t)
	defer s.Close()

	out, code, err := s.Exec("echo hello", 10*time.Second)
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if code != 0 {
		t.Errorf("want exit 0, got %d", code)
	}
	if !strings.Contains(out, "hello") {
		t.Errorf("want 'hello' in output, got %q", out)
	}
}

func TestSession_ExitCodeCaptured(t *testing.T) {
	s := newTestSession(t)
	defer s.Close()

	out, code, err := s.Exec("printf 'EXIT_CODE:99'; exit 3 # comment", 10*time.Second)
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if code != 3 {
		t.Errorf("want exit 3, got %d", code)
	}
	if out != "EXIT_CODE:99" {
		t.Errorf("want unchanged output, got %q", out)
	}
}

func TestSession_StateIsolatedAcrossCalls(t *testing.T) {
	s := newTestSession(t)
	defer s.Close()
	t.Setenv("MCP_SSH_TEST_STATE", "original")
	t.Chdir(t.TempDir())
	if err := os.Mkdir("child", 0700); err != nil {
		t.Fatal(err)
	}

	command := `printf '%s:%s' "${PWD##*/}" "$MCP_SSH_TEST_STATE"`
	out, code, err := s.Exec("cd child && export MCP_SSH_TEST_STATE=changed && "+command, 5*time.Second)
	if err != nil || code != 0 || out != "child:changed" {
		t.Fatalf("state within call: output=%q, code=%d, err=%v", out, code, err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	out, code, err = s.Exec(command, 5*time.Second)
	if err != nil || code != 0 || out != filepath.Base(cwd)+":original" {
		t.Errorf("state across calls: output=%q, code=%d, err=%v", out, code, err)
	}
}

func TestSession_TimeoutDoesNotCloseSession(t *testing.T) {
	s := newTestSession(t)
	defer s.Close()

	if _, _, err := s.Exec("exec sleep 5", 100*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want timeout, got %v", err)
	}
	out, code, err := s.Exec("echo ready", 5*time.Second)
	if err != nil || code != 0 || out != "ready\n" {
		t.Errorf("next command: output=%q, code=%d, err=%v", out, code, err)
	}
}

func TestSession_OutputTruncated(t *testing.T) {
	s := newTestSession(t)
	defer s.Close()
	s.SetMaxOutputBytes(50)

	out, _, err := s.Exec("printf '%0.s-' $(seq 1 200)", 10*time.Second)
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	if !strings.HasSuffix(strings.TrimRight(out, "\n"), "[truncated]") {
		t.Errorf("want [truncated] suffix, got %q", out)
	}
}

func TestSession_InvalidAfterClose(t *testing.T) {
	s := newTestSession(t)
	s.Close()

	_, _, err := s.Exec("echo hi", 5*time.Second)
	if err == nil {
		t.Error("want error after close")
	}
}
