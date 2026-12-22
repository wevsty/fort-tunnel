package cmd

import (
	"github.com/spf13/cobra"
)

var (
	configPath string
	debug      bool
)

// runCmd 使用 YAML 配置启动隧道，每个监听条目的运行模式由条目 mode 决定。
var runCmd = &cobra.Command{
	Use:   "run",
	Short: "Run the tunnel using a YAML configuration file",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return run(cmd.Context())
	},
}

func init() {
	runCmd.Flags().StringVarP(&configPath, "config", "c", "", "path to YAML configuration file")
	runCmd.Flags().BoolVarP(&debug, "debug", "d", false, "force debug log level")
	rootCmd.AddCommand(runCmd)
}
