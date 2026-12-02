package approval

import (
	"context"

	"github.com/xiongjiwei/mcp-ssh/audit"
	"github.com/xiongjiwei/mcp-ssh/session"
)

// Gate sends every command to the configured Approver and records its decision.
type Gate struct {
	approver Approver
	logger   *audit.Logger
}

func NewGate(approver Approver, logger *audit.Logger) *Gate {
	return &Gate{approver: approver, logger: logger}
}

// Check delegates the request unchanged to the Approver. Approval requests and
// decisions are always logged; an approver error is logged as a denied decision.
func (g *Gate) Check(ctx context.Context, sessionID string, req session.Request) (Decision, error) {
	g.logger.LogApprovalRequested(sessionID, req)

	dec, err := g.approver.RequestApproval(ctx, req)
	reason := dec.Reason
	if err != nil && reason == "" {
		reason = err.Error()
	}
	g.logger.LogApprovalDecision(sessionID, req, reason, dec.Allow && err == nil)
	return dec, err
}
