package cmd

import (
	"github.com/spf13/cobra"

	"fort-tunnel/internal/config"
)

// clientCmd 启动客户端模式。
var clientCmd = &cobra.Command{
	Use:   "client",
	Short: "Run as a client",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return run(cmd.Context(), config.ModeClient)
	},
}

func init() {
	rootCmd.AddCommand(clientCmd)
}
