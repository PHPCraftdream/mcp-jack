// Package cli provides the command-line interface.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/PHPCraftdream/mcp-jack/commands"
	"github.com/PHPCraftdream/mcp-jack/internal/cli/internal/bridge"
	"github.com/PHPCraftdream/mcp-jack/internal/cli/internal/eventsreceiver"
	"github.com/PHPCraftdream/mcp-jack/internal/cli/internal/gateway"
	"github.com/PHPCraftdream/mcp-jack/internal/cli/internal/stdio"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/transport"
)

const services = `jack gateway --config FILE [--profile legacy|modern|both]
jack bridge --config FILE
jack events receive --config FILE
`

// IO transfers ownership of In and Out to Run for bridge operation. Close must
// unblock concurrent Read/Write; use pipes or files, not arbitrary blocking wrappers.
type IO struct {
	In  io.ReadCloser
	Out io.WriteCloser
	Err io.Writer
}

// Run returns an exit status. Diagnostics never include supplied values or SDK errors.
// Management commands run through commands.Run; the three services run here.
func Run(ctx context.Context, args []string, streams IO) int {
	if streams.Err == nil {
		streams.Err = io.Discard
	}
	if len(args) != 0 {
		switch args[0] {
		case "gateway", "bridge", "events":
			return report(streams.Err, runService(ctx, args, streams))
		}
	}
	options := commands.Options{Stderr: streams.Err}
	if streams.Out != nil {
		options.Stdout = streams.Out
	}
	status := commands.Run(ctx, args, options)
	if status == 0 && len(args) == 1 && (args[0] == "help" || args[0] == "--help") {
		_, err := io.WriteString(streams.Out, services)
		return report(streams.Err, err)
	}
	return status
}

func report(diagnostics io.Writer, err error) int {
	if err == nil {
		return 0
	}
	message := command.ErrConfig.Error()
	var verified *transport.VerifiedStatusError
	switch {
	case errors.As(err, &verified):
		message = verified.Error()
	case errors.Is(err, eventsreceiver.ErrOutput):
		message = eventsreceiver.ErrOutput.Error()
	case errors.Is(err, command.ErrConfig):
	case errors.Is(err, command.ErrProtocol):
		message = command.ErrProtocol.Error()
	case errors.Is(err, command.ErrRemote):
		message = command.ErrRemote.Error()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		message = command.ErrCancelled.Error()
	}
	_, _ = fmt.Fprintln(diagnostics, "jack: "+message)
	return 1
}

// runService runs gateway, bridge or events receive.
func runService(ctx context.Context, args []string, streams IO) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(args) < 2 || !storage.ServicesSupported {
		return command.ErrConfig
	}
	switch args[0] {
	case "events":
		if args[1] != "receive" {
			return command.ErrConfig
		}
		return eventsreceiver.Run(ctx, args[2:], streams.Out, streams.Err)
	case "gateway":
		return runGateway(ctx, args[1:], streams.Err)
	}
	config, err := bridgeConfig(args[1:])
	if err != nil {
		return err
	}
	return bridge.Run(ctx, config, stdio.IO{In: streams.In, Out: streams.Out, Err: streams.Err})
}

func bridgeConfig(args []string) (string, error) {
	f := flag.NewFlagSet("bridge", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	config := f.String("config", "", "")
	if f.Parse(args) != nil || f.NArg() != 0 || *config == "" {
		return "", command.ErrConfig
	}
	return *config, nil
}

func runGateway(ctx context.Context, args []string, audit io.Writer) error {
	f := flag.NewFlagSet("gateway", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	config := f.String("config", "", "")
	profile := f.String("profile", "", "")
	if f.Parse(args) != nil || f.NArg() != 0 || *config == "" {
		return command.ErrConfig
	}
	profileSet := false
	f.Visit(func(value *flag.Flag) {
		if value.Name == "profile" {
			profileSet = true
		}
	})
	if profileSet && *profile == "" {
		return command.ErrConfig
	}
	return gateway.RunWithProfile(ctx, *config, *profile, audit)
}
