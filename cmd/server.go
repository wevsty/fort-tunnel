package cmd

import (
	"github.com/spf13/cobra"

	"fort-tunnel/internal/config"
)

// serverCmd 启动服务端模式。
var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Run as a server",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return run(cmd.Context(), config.ModeServer)
	},
}

func init() {
	rootCmd.AddCommand(serverCmd)
}
