// Package commands is the management command set of spec 07: keys, users,
// invites and the offline stores, run by one embeddable call.
package commands

import (
	"context"
	"errors"
	"io"

	"github.com/PHPCraftdream/mcp-jack/commands/internal/local"
	"github.com/PHPCraftdream/mcp-jack/commands/internal/remote"
	failure "github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/transport"
)

const defaultProgram = "jack"

// Options configure one Run.
type Options struct {
	// Program is the label of help and diagnostics: 1-64 printable ASCII
	// characters without leading or trailing space. Empty means "jack".
	Program string
	// Groups are the offered command groups; empty means all. With an unknown
	// group every call fails with the usage diagnostic.
	Groups []Group
	// Stdout receives the result line or the help text, Stderr the diagnostic.
	Stdout, Stderr io.Writer
}

// Names returns the ordered command names of the groups, so a host can detect
// collisions. No argument means all; an unknown group gives an empty result.
func Names(groups ...Group) []string {
	chosen, _ := choose(groups)
	names := make([]string, len(chosen.commands))
	for i, c := range chosen.commands {
		names[i] = c.name
	}
	return names
}

// Run runs one command and returns the exit status, 0 or 1. It does not exit
// the process, read standard input or the environment, change process state or
// leave anything running. Diagnostics never include supplied values.
func Run(ctx context.Context, args []string, options Options) int {
	program := options.Program
	if program == "" {
		program = defaultProgram
	}
	var err error
	chosen, known := choose(options.Groups)
	switch {
	case !validProgram(program):
		program, err = defaultProgram, failure.ErrUsage
	case !known:
		err = failure.ErrUsage
	default:
		err = run(ctx, chosen, args, program, options.Stdout)
	}
	if err == nil {
		return 0
	}
	if options.Stderr != nil {
		_, _ = io.WriteString(options.Stderr, program+": "+diagnostic(err)+"\n")
	}
	return 1
}

func validProgram(program string) bool {
	if len(program) > 64 || program[0] == ' ' || program[len(program)-1] == ' ' {
		return false
	}
	for i := 0; i < len(program); i++ {
		if program[i] < 0x20 || program[i] > 0x7e {
			return false
		}
	}
	return true
}

func diagnostic(err error) string {
	var status *transport.VerifiedStatusError
	switch {
	case errors.As(err, &status):
		return status.Error()
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return failure.ErrCancelled.Error()
	}
	for _, known := range []error{failure.ErrUsage, failure.ErrEnrollRejected, failure.ErrProtocol, failure.ErrRemote} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	// Every other failure is local.
	return failure.ErrConfig.Error()
}

func run(ctx context.Context, chosen choice, args []string, program string, stdout io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(args) == 1 && (args[0] == "help" || args[0] == "--help") {
		return write(stdout, []byte(chosen.help(program)))
	}
	in, ok := chosen.parse(args)
	if !ok {
		return failure.ErrUsage
	}
	// A missing output is refused before anything is changed.
	if in.command.output && stdout == nil {
		return failure.ErrConfig
	}
	line, err := dispatch(ctx, in)
	if err != nil || !in.command.output {
		return err
	}
	return write(stdout, line)
}

func write(out io.Writer, data []byte) error {
	if out == nil {
		return failure.ErrConfig
	}
	if n, err := out.Write(data); err != nil || n != len(data) {
		return failure.ErrConfig
	}
	return nil
}

func dispatch(ctx context.Context, in invocation) ([]byte, error) {
	v := in.values
	switch in.command.name {
	case "keygen":
		return nil, local.Keygen(in.role, v["secret"], v["public"])
	case "bootstrap":
		return nil, local.Bootstrap(v["state"], v["invite-file"])
	case "enroll":
		return nil, remote.Enroll(ctx, v["config"], v["invite-file"], v["name"])
	case "whoami":
		return remote.WhoAmI(ctx, v["config"])
	case "key-rotate":
		return remote.RotateKey(ctx, v["config"], v["new-key-file"])
	case "user-list":
		return remote.UserList(ctx, v["config"])
	case "user-get":
		return remote.UserGet(ctx, v["config"], v["kid"])
	case "user-create":
		user := remote.NewUser{PublicFile: v["public"], Name: v["name"], Admin: v["admin"] == "true"}
		if in.has("not-before") {
			value := in.integer("not-before")
			user.NotBefore = &value
		}
		if in.has("not-after") {
			value := in.integer("not-after")
			user.NotAfter = &value
		}
		return remote.UserCreate(ctx, v["config"], user)
	case "user-set-admin":
		return remote.UserSetAdmin(ctx, v["config"], v["kid"], v["admin"] == "true")
	case "user-revoke":
		return remote.UserRevoke(ctx, v["config"], v["kid"])
	case "invite-create":
		ttl, keyTTL := int64(3600), int64(0)
		if in.has("ttl-seconds") {
			ttl = in.integer("ttl-seconds")
		}
		if in.has("key-ttl-seconds") {
			keyTTL = in.integer("key-ttl-seconds")
		}
		return remote.InviteCreate(ctx, v["config"], v["invite-file"], v["admin"] == "true", ttl, keyTTL)
	case "invite-list":
		return remote.InviteList(ctx, v["config"], false)
	case "invite-list-used":
		return remote.InviteList(ctx, v["config"], true)
	case "invite-revoke":
		return remote.InviteRevoke(ctx, v["config"], v["invite-id"])
	case "nonce-init-unused":
		return nil, local.NonceInitUnused(v["config"], v["confirm-unused-deployment"])
	case "nonce-inspect":
		return local.NonceInspect(v["config"])
	case "nonce-reconcile-terminal":
		return nil, local.NonceReconcileTerminal(v["config"], v["expected-hash"], v["receipt-file"], v["confirm-no-redelivery"])
	case "server-key-init-unused":
		return nil, local.ServerKeyInitUnused(v["config"], v["confirm-unused-endpoint"], v["confirm-unused-aud"])
	case "server-key-status":
		return local.ServerKeyStatus(v["config"])
	case "server-key-announce":
		return local.ServerKeyAnnounce(v["config"], v["reference"], v["kid"])
	}
	return nil, failure.ErrUsage
}
