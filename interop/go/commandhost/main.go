// Command commandhost runs the SDK management commands for the identity and
// cross tests (spec 07 section 9). A leading `--host-program LABEL` sets the
// program label.
package main

import (
	"context"
	"encoding/json"
	"os"

	"github.com/PHPCraftdream/mcp-jack/commands"
)

func main() {
	args := os.Args[1:]
	if len(args) == 1 && args[0] == "--host-names" {
		if err := json.NewEncoder(os.Stdout).Encode(commands.Names()); err != nil {
			os.Exit(1)
		}
		return
	}
	program := "jack"
	if len(args) >= 2 && args[0] == "--host-program" {
		program, args = args[1], args[2:]
	}
	os.Exit(commands.Run(context.Background(), args, commands.Options{
		Program: program, Stdout: os.Stdout, Stderr: os.Stderr,
	}))
}
