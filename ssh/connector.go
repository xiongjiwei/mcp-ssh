package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Connector runs each command over its own SSH connection. Every Run is a
// fresh `ssh -T host bash --norc --noprofile -c '<script>'`, so commands never
// share shell state and no control master / socket needs to be maintained.
type Connector struct {
	sshBin string
	target string // "user@host", or "" for local execution
	mu     sync.Mutex
	closed bool
}

func New(sshBin, host, user string, connectTimeout time.Duration) (*Connector, error) {
	conn := &Connector{sshBin: sshBin}
	if host != "" {
		conn.target = host
		if user != "" {
			conn.target = user + "@" + host
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	if output, code, err := conn.Run(ctx, ":", 4096); err != nil {
		return nil, fmt.Errorf("connect to %s: %w", conn.targetOrLocal(), err)
	} else if code != 0 {
		return nil, fmt.Errorf("connect to %s: exit %d: %s", conn.targetOrLocal(), code, strings.TrimSpace(output))
	}
	return conn, nil
}

func (c *Connector) targetOrLocal() string {
	if c.target == "" {
		return "local shell"
	}
	return c.target
}

func (c *Connector) Alive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed
}

func (c *Connector) command(ctx context.Context, script string) *exec.Cmd {
	if c.target == "" {
		return exec.CommandContext(ctx, "bash", "--norc", "--noprofile", "-c", script)
	}
	quoted := "'" + strings.ReplaceAll(script, "'", "'\\''") + "'"
	return exec.CommandContext(ctx, c.sshBin, "-T",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "LogLevel=QUIET",
		"--", c.target, "bash --norc --noprofile -c "+quoted)
}

func (c *Connector) Run(ctx context.Context, script string, maxOutput int) (string, int, error) {
	if !c.Alive() {
		return "", 1, errors.New("SSH connection is closed")
	}
	output := limitedOutput{remaining: max(0, maxOutput)}
	cmd := c.command(ctx, script)
	cmd.Stdout, cmd.Stderr = &output, &output
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	text := output.buffer.String()
	if output.truncated {
		text += "[truncated]"
	}
	if ctx.Err() != nil {
		return text, 1, ctx.Err()
	}
	if err == nil {
		return text, 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() >= 0 {
		if c.target != "" && exitErr.ExitCode() == 255 {
			return text, 255, fmt.Errorf("SSH command failed: %w: %s", err, strings.TrimSpace(text))
		}
		return text, exitErr.ExitCode(), nil
	}
	return text, 1, err
}

func (c *Connector) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

type limitedOutput struct {
	buffer    bytes.Buffer
	remaining int
	truncated bool
}

func (out *limitedOutput) Write(data []byte) (int, error) {
	keep := min(len(data), out.remaining)
	out.buffer.Write(data[:keep])
	out.remaining -= keep
	out.truncated = out.truncated || keep < len(data)
	return len(data), nil
}
