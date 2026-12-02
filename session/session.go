package session

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	mcpssh "github.com/xiongjiwei/mcp-ssh/ssh"
)

// Session wraps an SSH connection shared by independent commands.
type Session struct {
	id           string
	user         string
	host         string
	conn         *mcpssh.Connector
	maxOutput    int
	execMu       sync.Mutex
	mu           sync.Mutex
	lastActivity time.Time
	invalid      bool
	cancelExec   context.CancelFunc
}

func NewSession(user, host, id string, conn *mcpssh.Connector, maxOutputBytes int) *Session {
	return &Session{
		id:           id,
		user:         user,
		host:         host,
		conn:         conn,
		maxOutput:    maxOutputBytes,
		lastActivity: time.Now(),
	}
}

func (s *Session) ID() string   { return s.id }
func (s *Session) User() string { return s.user }
func (s *Session) Host() string { return s.host }

func (s *Session) LastActivity() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastActivity
}

func (s *Session) IsInvalid() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.invalid || !s.conn.Alive()
}

func (s *Session) IsExecuting() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancelExec != nil
}

func (s *Session) SetMaxOutputBytes(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maxOutput = n
}

// SetLastActivity is used in tests to force expiry.
func (s *Session) SetLastActivity(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastActivity = t
}

// Exec runs cmd and returns (stdout, exitCode, error).
func (s *Session) Exec(cmd string, timeout time.Duration) (string, int, error) {
	s.execMu.Lock()
	defer s.execMu.Unlock()

	s.mu.Lock()
	if s.invalid || !s.conn.Alive() {
		s.mu.Unlock()
		return "", 1, errors.New("SSH connection is closed; reconnect with the open tool")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	s.cancelExec = cancel
	s.lastActivity = time.Now()
	maxOutput := s.maxOutput
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		s.cancelExec = nil
		s.lastActivity = time.Now()
		s.mu.Unlock()
	}()

	output, code, err := s.conn.Run(ctx, cmd, maxOutput)
	if errors.Is(err, context.DeadlineExceeded) {
		return output, code, fmt.Errorf("command timeout after %s: %w", timeout, err)
	}
	return output, code, err
}

func (s *Session) Close() error {
	s.mu.Lock()
	s.invalid = true
	if s.cancelExec != nil {
		s.cancelExec()
	}
	s.mu.Unlock()
	return s.conn.Close()
}
