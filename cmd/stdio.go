package cmd

import (
	"context"
	"os"

	"github.com/mark3labs/mcp-go/server"
	"github.com/spf13/cobra"
)

var stdioCmd = &cobra.Command{
	Use:   "stdio",
	Short: "Run MCP server over stdio (default mode)",
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return initDeps("stdio")
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		return runStdio(cmd.Context())
	},
}

func runStdio(ctx context.Context) error {
	return server.NewStdioServer(mcpSrv).Listen(ctx, os.Stdin, os.Stdout)
}
