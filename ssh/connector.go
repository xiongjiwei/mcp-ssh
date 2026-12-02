package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Connector struct {
	sshBin     string
	target     string
	socket     string
	master     *exec.Cmd
	masterDone chan struct{}
	masterErr  error
	closeOnce  sync.Once
	closeErr   error
}

func New(sshBin, host, user string, connectTimeout time.Duration) (*Connector, error) {
	conn := &Connector{sshBin: sshBin}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	if host == "" {
		if err := conn.command(ctx, ":").Run(); err != nil {
			return nil, fmt.Errorf("start local bash: %w", err)
		}
		return conn, nil
	}
	conn.target = host
	if user != "" {
		conn.target = user + "@" + host
	}
	dir, err := os.MkdirTemp("/tmp", "mcp-ssh-")
	if err != nil {
		return nil, fmt.Errorf("create SSH control directory: %w", err)
	}
	conn.socket = filepath.Join(dir, "control")
	conn.master = exec.Command(sshBin, "-N", "-T", "-S", conn.socket,
		"-o", "IgnoreUnknown=ForkAfterAuthentication",
		"-o", "ControlMaster=yes", "-o", "ControlPersist=no", "-o", "RemoteCommand=none",
		"-o", "ForkAfterAuthentication=no",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "--", conn.target)
	diagnostics := limitedOutput{remaining: 4096}
	conn.master.Stderr = &diagnostics
	conn.master.WaitDelay = time.Second
	if err := conn.master.Start(); err != nil {
		os.RemoveAll(dir)
		return nil, fmt.Errorf("start SSH connection: %w", err)
	}
	conn.masterDone = make(chan struct{})
	go func() {
		conn.masterErr = conn.master.Wait()
		close(conn.masterDone)
	}()
	if err := conn.waitForMaster(ctx); err != nil {
		conn.Close()
		if detail := strings.TrimSpace(diagnostics.buffer.String()); detail != "" {
			return nil, fmt.Errorf("%w: %s", err, detail)
		}
		return nil, err
	}
	if output, code, err := conn.Run(ctx, ":", 4096); err != nil || code != 0 {
		conn.Close()
		if err != nil {
			return nil, fmt.Errorf("start remote bash: %w", err)
		}
		return nil, fmt.Errorf("start remote bash: exit %d: %s", code, strings.TrimSpace(output))
	}
	return conn, nil
}

func (c *Connector) waitForMaster(ctx context.Context) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(c.socket); err == nil {
			check := exec.CommandContext(ctx, c.sshBin, "-S", c.socket, "-O", "check", "--", c.target)
			if check.Run() == nil && c.Alive() {
				return nil
			}
		}
		select {
		case <-c.masterDone:
			if c.masterErr != nil {
				return fmt.Errorf("SSH connection exited before it was ready: %w", c.masterErr)
			}
			return errors.New("SSH connection exited before it was ready")
		case <-ctx.Done():
			return fmt.Errorf("wait for SSH connection: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func (c *Connector) Alive() bool {
	select {
	case <-c.masterDone:
		return false
	default:
		return true
	}
}

func (c *Connector) command(ctx context.Context, script string) *exec.Cmd {
	if c.target == "" {
		return exec.CommandContext(ctx, c.sshBin, "--norc", "--noprofile", "-c", script)
	}
	quoted := "'" + strings.ReplaceAll(script, "'", "'\\''") + "'"
	return exec.CommandContext(ctx, c.sshBin, "-T", "-S", c.socket,
		"-o", "IgnoreUnknown=SessionType,ForkAfterAuthentication", "-o", "ClearAllForwardings=yes",
		"-o", "ControlMaster=no", "-o", "ControlPersist=no", "-o", "RemoteCommand=none",
		"-o", "SessionType=default", "-o", "ForkAfterAuthentication=no", "-o", "ProxyCommand=false",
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
	if c.master == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		c.master.Process.Kill()
		<-c.masterDone
		c.closeErr = os.RemoveAll(filepath.Dir(c.socket))
	})
	return c.closeErr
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
