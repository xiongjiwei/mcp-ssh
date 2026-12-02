package approval_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"github.com/xiongjiwei/mcp-ssh/approval"
	"github.com/xiongjiwei/mcp-ssh/audit"
	"github.com/xiongjiwei/mcp-ssh/session"
)

type approverFunc func(context.Context, session.Request) (approval.Decision, error)

func (f approverFunc) RequestApproval(ctx context.Context, req session.Request) (approval.Decision, error) {
	return f(ctx, req)
}

func TestGate_DelegatesEveryCommandUnchanged(t *testing.T) {
	commands := []string{
		"ls -la /tmp",
		"pwd",
		"echo hello",
		"custom --option",
		"/opt/bin/tool",
		"cd /tmp && ls | grep foo",
		"echo $(pwd) > output.txt",
		"FOO=bar ls *.log &",
		"ls 'unterminated",
		"",
	}
	for _, allow := range []bool{false, true} {
		name := "deny"
		if allow {
			name = "allow"
		}
		t.Run(name, func(t *testing.T) {
			for _, command := range commands {
				t.Run(command, func(t *testing.T) {
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					req := session.Request{
						User: "alice", Host: "srv1", RemoteIP: "127.0.0.1",
						Command: command, Description: "inspect server", Cwd: "/home/alice", Digest: "abc123",
					}
					want := approval.Decision{Allow: allow, Reason: "provider decision"}
					calls := 0
					approver := approverFunc(func(gotCtx context.Context, gotReq session.Request) (approval.Decision, error) {
						calls++
						if gotCtx != ctx || gotReq != req {
							t.Errorf("approver received a modified context or request: %+v", gotReq)
						}
						return want, nil
					})
					gate := approval.NewGate(approver, audit.New(io.Discard, io.Discard))
					got, err := gate.Check(ctx, "s1", req)
					if err != nil || got != want || calls != 1 {
						t.Errorf("want decision=%+v and one approver call; got decision=%+v err=%v calls=%d", want, got, err, calls)
					}
				})
			}
		})
	}
}

func TestGate_AuditsDecisionsAndErrors(t *testing.T) {
	providerErr := errors.New("approval service unavailable")
	tests := []struct {
		name     string
		decision approval.Decision
		err      error
		event    string
		reason   string
	}{
		{"allowed", approval.Decision{Allow: true, Reason: "reviewed"}, nil, "approval_approved", "reviewed"},
		{"denied", approval.Decision{Reason: "rejected"}, nil, "approval_denied", "rejected"},
		{"provider error", approval.Decision{}, providerErr, "approval_denied", providerErr.Error()},
		{"provider error with reason", approval.Decision{Reason: "offline"}, providerErr, "approval_denied", "offline"},
		{"allow with error", approval.Decision{Allow: true}, providerErr, "approval_denied", providerErr.Error()},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var events bytes.Buffer
			approver := approverFunc(func(context.Context, session.Request) (approval.Decision, error) {
				if events.Len() == 0 {
					t.Error("approval request must be logged before calling the approver")
				}
				return tt.decision, tt.err
			})
			gate := approval.NewGate(approver, audit.New(io.Discard, &events))
			req := session.Request{Command: "ls", Digest: "abc123"}
			got, err := gate.Check(context.Background(), "s1", req)
			if got != tt.decision || !errors.Is(err, tt.err) {
				t.Fatalf("want decision=%+v err=%v; got decision=%+v err=%v", tt.decision, tt.err, got, err)
			}

			decoder := json.NewDecoder(&events)
			for _, event := range []string{"approval_requested", tt.event} {
				var entry map[string]any
				if err := decoder.Decode(&entry); err != nil {
					t.Fatal(err)
				}
				if entry["event"] != event || entry["session"] != "s1" || entry["command"] != req.Command || entry["digest"] != req.Digest {
					t.Errorf("unexpected audit entry: %+v", entry)
				}
				if event != "approval_requested" && entry["reason"] != tt.reason {
					t.Errorf("want audit reason %q, got %v", tt.reason, entry["reason"])
				}
			}
			var extra map[string]any
			if err := decoder.Decode(&extra); err != io.EOF {
				t.Errorf("want exactly two approval events, got extra=%v err=%v", extra, err)
			}
		})
	}
}
