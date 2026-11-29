package cmd

import (
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"

	"github.com/spf13/cobra"
)

const (
	// defaultRandomBytes 是 rand 子命令的默认随机字节数。
	defaultRandomBytes = 32
	// minRecommendedBytes 是项目建议的 PSK 最小字节数。
	minRecommendedBytes = 32
	// maxRandomBytes 限制单次生成的字节数，避免误用导致过大分配。
	maxRandomBytes = 1 << 20
)

var (
	randBase64 = true
	randHex    bool
)

// randCmd 使用 crypto/rand 生成随机密钥。
var randCmd = &cobra.Command{
	Use:   "rand [bytes]",
	Short: "Generate a cryptographically secure random secret",
	Long: `Generate random bytes from crypto/rand and encode them as text.

The length argument is optional and defaults to 32 bytes.
The default encoding is base64; use --hex for hexadecimal output.
`,
	Example: `  fort-tunnel rand
  fort-tunnel rand --base64 32
  fort-tunnel rand 32 --hex`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		size := defaultRandomBytes
		if len(args) == 1 {
			parsed, err := strconv.Atoi(args[0])
			if err != nil {
				return fmt.Errorf("invalid byte length %q", args[0])
			}
			size = parsed
		}
		if size < 1 || size > maxRandomBytes {
			return fmt.Errorf("byte length must be between 1 and %d", maxRandomBytes)
		}

		useHex := randHex
		if useHex && randBase64 && cmd.Flags().Changed("base64") {
			return fmt.Errorf("--base64 and --hex cannot be used together")
		}
		if !useHex && !randBase64 {
			return fmt.Errorf("--base64=false requires --hex")
		}

		value, err := randomSecret(size, useHex)
		if err != nil {
			return err
		}
		fmt.Fprintln(cmd.OutOrStdout(), value)
		if size < minRecommendedBytes {
			fmt.Fprintf(cmd.ErrOrStderr(),
				"warning: %d bytes is shorter than the recommended %d bytes\n",
				size, minRecommendedBytes)
		}
		return nil
	},
}

func init() {
	randCmd.Flags().BoolVar(&randBase64, "base64", true, "encode output as standard base64")
	randCmd.Flags().BoolVar(&randHex, "hex", false, "encode output as hexadecimal")
	rootCmd.AddCommand(randCmd)
}

// randomSecret 生成指定字节数的随机密钥并按需编码。
func randomSecret(size int, useHex bool) (string, error) {
	buf := make([]byte, size)
	if _, err := cryptorand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	if useHex {
		return hex.EncodeToString(buf), nil
	}
	return base64.StdEncoding.EncodeToString(buf), nil
}
