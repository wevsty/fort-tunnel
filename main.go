package main

import (
	"os"

	"fort-tunnel/cmd"
)

func main() {
	os.Exit(cmd.Execute())
}
