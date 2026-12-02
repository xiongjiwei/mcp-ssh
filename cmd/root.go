package cmd

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/mark3labs/mcp-go/server"
	"github.com/spf13/cobra"
	"github.com/xiongjiwei/mcp-ssh/approval"
	"github.com/xiongjiwei/mcp-ssh/audit"
	"github.com/xiongjiwei/mcp-ssh/config"
	mcpsrv "github.com/xiongjiwei/mcp-ssh/mcp"
	"github.com/xiongjiwei/mcp-ssh/session"
	"gopkg.in/natefinch/lumberjack.v2"
)

var (
	cfgPath  string
	mcpSrv   *server.MCPServer
	cfg      *config.Config
	approver approval.Approver
	sm       *session.Manager
)

var rootCmd = &cobra.Command{
	Use:   "mcp-ssh",
	Short: "MCP server for remote shell execution via SSH",
	// Default (no subcommand): run stdio mode.
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := initDeps("stdio"); err != nil {
			return err
		}
		return runStdio(cmd.Context())
	},
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgPath, "config", config.DefaultPath(), "path to config file")
	rootCmd.AddCommand(stdioCmd)
	rootCmd.AddCommand(serveCmd)
}

// Execute is the entry point called from main.
func Execute() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := rootCmd.ExecuteContext(ctx)
	stop()
	if sm != nil {
		sm.CloseAll()
	}
	if err != nil {
		os.Exit(1)
	}
}

// initDeps builds the shared object graph from config.
// transport is "stdio" or "serve" and is forwarded to the approval provider.
func initDeps(transport string) error {
	var err error
	cfg, err = config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("home dir: %w", err)
	}
	dir := filepath.Join(home, ".mcp-ssh")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}

	sm = session.NewManager(cfg, "ssh")
	logWriter := &lumberjack.Logger{
		Filename: filepath.Join(dir, "audit.log"),
		MaxSize:  cfg.Audit.MaxSizeMB,
		MaxAge:   cfg.Audit.MaxAgeDays,
		Compress: cfg.Audit.Compress,
	}
	var jsonOut io.Writer = io.Discard
	if cfg.Audit.VictoriaLogsURL != "" {
		jsonOut = audit.NewVictoriaLogsWriter(cfg.Audit.VictoriaLogsURL)
	}
	logger := audit.New(logWriter, jsonOut)
	approver = approval.NewApprover(approval.Config{
		Provider:  cfg.Approval.Provider,
		Transport: transport,
		Webhook: approval.WebhookConfig{
			TimeoutSeconds: cfg.Approval.Webhook.TimeoutSeconds,
			TimeoutAction:  cfg.Approval.Webhook.TimeoutAction,
		},
	})
	gate := approval.NewGate(cfg.Approval.Whitelist, approver, logger)
	tools := mcpsrv.NewTools(sm, gate, logger, cfg, transport)
	mcpSrv = mcpsrv.NewServer(tools)
	return nil
}
