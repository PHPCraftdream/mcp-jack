// Package cmdrun runs commands and native tools for the CLI tests.
package cmdrun

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/PHPCraftdream/mcp-jack/commands"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/transport"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/wire"
)

// Run runs a command that has no output and returns its diagnostic as an error.
func Run(ctx context.Context, args ...string) error {
	var diagnostics strings.Builder
	if commands.Run(ctx, args, commands.Options{Stderr: &diagnostics}) != 0 {
		return errors.New(diagnostics.String())
	}
	return nil
}

func Bootstrap(state, invite string) error {
	return Run(context.Background(), "bootstrap", "--state", state, "--invite-file", invite)
}

func Enroll(ctx context.Context, config, invite, name string) error {
	return Run(ctx, "enroll", "--config", config, "--invite-file", invite, "--name", name)
}

// NativeResult calls a native tool directly and returns its structuredContent.
func NativeResult(ctx context.Context, c *transport.Connection, tool string, arguments map[string]any) (json.RawMessage, error) {
	body, err := c.NativeBody(tool, arguments)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	reply, status, err := c.Post(ctx, body)
	if err != nil {
		return nil, err
	}
	message, err := wire.ResponseObject(reply, json.RawMessage("1"))
	var result struct {
		IsError    bool            `json:"isError"`
		Structured json.RawMessage `json:"structuredContent"`
	}
	if status != 200 || err != nil || json.Unmarshal(message["result"], &result) != nil || result.IsError || len(result.Structured) == 0 {
		return nil, errors.New("native call failed")
	}
	return result.Structured, nil
}
