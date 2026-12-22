package commands

import (
	"strconv"
	"strings"
	"unicode/utf8"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
)

type kind int

const (
	kindPath kind = iota
	kindText
	kindName
	kindBoolean
	kindInteger
	kindID
)

type option struct {
	name     string
	kind     kind
	required bool
	min, max int64
}

type command struct {
	name    string
	options []option
	output  bool
	help    string
}

func required(name string, k kind) option { return option{name: name, kind: k, required: true} }

func integer(name string, min, max int64) option {
	return option{name: name, kind: kindInteger, min: min, max: max}
}

var config = required("config", kindPath)

const maxTime = 999999999999

// table is the ordered command set of spec 07 section 3.
var table = []command{
	{"keygen", []option{required("secret", kindPath), required("public", kindPath)}, false, "keygen server|user --secret FILE --public FILE"},
	{"bootstrap", []option{required("state", kindPath), required("invite-file", kindPath)}, false, "bootstrap --state FILE --invite-file FILE"},
	{"enroll", []option{config, required("invite-file", kindPath), required("name", kindName)}, false, "enroll --config FILE --invite-file FILE --name NAME"},
	{"whoami", []option{config}, true, "whoami --config FILE"},
	{"key-rotate", []option{config, required("new-key-file", kindPath)}, true, "key-rotate --config FILE --new-key-file FILE"},
	{"user-list", []option{config}, true, "user-list --config FILE"},
	{"user-get", []option{config, required("kid", kindID)}, true, "user-get --config FILE --kid KID"},
	{"user-create", []option{config, required("public", kindPath), required("name", kindName), required("admin", kindBoolean), integer("not-before", 0, maxTime), integer("not-after", 0, maxTime)}, true,
		"user-create --config FILE --public FILE --name NAME --admin true|false [--not-before TIME] [--not-after TIME]"},
	{"user-set-admin", []option{config, required("kid", kindID), required("admin", kindBoolean)}, true, "user-set-admin --config FILE --kid KID --admin true|false"},
	{"user-revoke", []option{config, required("kid", kindID)}, true, "user-revoke --config FILE --kid KID"},
	{"invite-create", []option{config, required("invite-file", kindPath), required("admin", kindBoolean), integer("ttl-seconds", 1, 604800), integer("key-ttl-seconds", 1, 31536000)}, true,
		"invite-create --config FILE --invite-file FILE --admin true|false [--ttl-seconds N] [--key-ttl-seconds N]"},
	{"invite-list", []option{config}, true, "invite-list --config FILE"},
	{"invite-list-used", []option{config}, true, "invite-list-used --config FILE"},
	{"invite-revoke", []option{config, required("invite-id", kindID)}, true, "invite-revoke --config FILE --invite-id INVITE_ID"},
	{"nonce-init-unused", []option{config, required("confirm-unused-deployment", kindText)}, false, "nonce-init-unused --config FILE --confirm-unused-deployment DEPLOYMENT_ID"},
	{"nonce-inspect", []option{config}, true, "nonce-inspect --config FILE"},
	{"nonce-reconcile-terminal", []option{config, required("expected-hash", kindID), required("receipt-file", kindPath), required("confirm-no-redelivery", kindText)}, false,
		"nonce-reconcile-terminal --config FILE --expected-hash HASH --receipt-file FILE --confirm-no-redelivery INTENT_ID"},
	{"server-key-init-unused", []option{config, required("confirm-unused-endpoint", kindText), required("confirm-unused-aud", kindText)}, false,
		"server-key-init-unused --config FILE --confirm-unused-endpoint URL --confirm-unused-aud AUD"},
	{"server-key-status", []option{config}, true, "server-key-status --config FILE"},
	{"server-key-announce", []option{config, required("reference", kindText), required("kid", kindID)}, true, "server-key-announce --config FILE --reference REFERENCE --kid KID"},
}

var footnotes = []string{
	"",
	"Every FILE is an absolute path. TIME is in Unix seconds.",
	"Commands with --config that reach a server send one signed request and never repeat it.",
	"After a failed remote command the result is unknown: look at the server's state before you try again.",
	"invite-create writes the code only to the new private file; after an error the file is kept.",
	"key-rotate writes the new key before the request and does not change the config.",
	"nonce-init-unused and server-key-init-unused are only for a store that has never been used.",
	"nonce-inspect, nonce-reconcile-terminal and server-key-status do not permit a server to start.",
	"The server that uses a store must be stopped before a nonce or server-key command.",
}

func helpText(program string) string {
	var out strings.Builder
	line := func(text string) { out.WriteString(text); out.WriteByte('\n') }
	for _, c := range table {
		line(program + " " + c.help)
	}
	line(program + " help")
	for _, text := range footnotes {
		line(text)
	}
	return out.String()
}

type invocation struct {
	command command
	role    string
	values  map[string]string
}

func (i invocation) has(name string) bool { _, ok := i.values[name]; return ok }

// integer returns an already validated value.
func (i invocation) integer(name string) int64 {
	value, _ := strconv.ParseInt(i.values[name], 10, 64)
	return value
}

// parse applies the grammar of spec 07 section 2 without any I/O.
func parse(args []string) (invocation, bool) {
	var in invocation
	if len(args) == 0 {
		return in, false
	}
	found := false
	for _, c := range table {
		if c.name == args[0] {
			in.command, found = c, true
		}
	}
	if !found {
		return in, false
	}
	rest := args[1:]
	if in.command.name == "keygen" {
		if len(rest) == 0 || (rest[0] != "server" && rest[0] != "user") {
			return in, false
		}
		in.role, rest = rest[0], rest[1:]
	}
	in.values = make(map[string]string)
	for len(rest) != 0 {
		var current option
		for _, o := range in.command.options {
			if rest[0] == "--"+o.name {
				current = o
			}
		}
		if current.name == "" || len(rest) < 2 || in.has(current.name) || !current.accepts(rest[1]) {
			return in, false
		}
		in.values[current.name], rest = rest[1], rest[2:]
	}
	for _, o := range in.command.options {
		if o.required && !in.has(o.name) {
			return in, false
		}
	}
	if in.has("not-before") && in.has("not-after") && in.integer("not-before") >= in.integer("not-after") {
		return in, false
	}
	return in, true
}

func (o option) accepts(value string) bool {
	if value == "" {
		return false
	}
	switch o.kind {
	case kindPath:
		return storage.ValidPath(value)
	case kindText:
		return utf8.ValidString(value)
	case kindName:
		return jack.ValidName(value)
	case kindBoolean:
		return value == "true" || value == "false"
	case kindInteger:
		if value[0] == '+' || value[0] == '-' || (value[0] == '0' && len(value) > 1) {
			return false
		}
		n, err := strconv.ParseInt(value, 10, 64)
		return err == nil && n >= o.min && n <= o.max
	case kindID:
		_, err := jack.DecodeBase64URLFixed(value, 32)
		return err == nil
	}
	return false
}
