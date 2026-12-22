// Command commandhost runs the SDK management commands for the identity and
// cross tests (spec 07 section 9). A leading `--host-program LABEL` sets the
// program label, a leading `--host-groups a,b` the command groups.
package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"

	"github.com/PHPCraftdream/mcp-jack/commands"
)

func main() {
	args := os.Args[1:]
	options := commands.Options{Program: "jack", Stdout: os.Stdout, Stderr: os.Stderr}
	for len(args) >= 2 && (args[0] == "--host-program" || args[0] == "--host-groups") {
		if args[0] == "--host-program" {
			options.Program = args[1]
		} else {
			options.Groups = nil
			for _, group := range strings.Split(args[1], ",") {
				options.Groups = append(options.Groups, commands.Group(group))
			}
		}
		args = args[2:]
	}
	if len(args) == 1 && args[0] == "--host-names" {
		if err := json.NewEncoder(os.Stdout).Encode(commands.Names(options.Groups...)); err != nil {
			os.Exit(1)
		}
		return
	}
	os.Exit(commands.Run(context.Background(), args, options))
}
