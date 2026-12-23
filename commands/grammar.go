package commands

import (
	"slices"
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

// Group is a side of a program that offers commands.
type Group string

// The command groups of spec 07 section 3.1.
const (
	Client Group = "client"
	Admin  Group = "admin"
	Server Group = "server"
)

// side puts a command, or one of its roles, into a group.
type side struct {
	role  string
	group Group
}

func in(group Group) []side { return []side{{group: group}} }

type command struct {
	name    string
	sides   []side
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
	{"keygen", []side{{"server", Server}, {"user", Client}}, []option{required("secret", kindPath), required("public", kindPath)}, false, "--secret FILE --public FILE"},
	{"bootstrap", in(Server), []option{required("state", kindPath), required("invite-file", kindPath)}, false, "--state FILE --invite-file FILE"},
	{"enroll", in(Client), []option{config, required("invite-file", kindPath), required("name", kindName)}, false, "--config FILE --invite-file FILE --name NAME"},
	{"whoami", in(Client), []option{config}, true, "--config FILE"},
	{"key-rotate", in(Client), []option{config, required("new-key-file", kindPath)}, true, "--config FILE --new-key-file FILE"},
	{"user-list", in(Admin), []option{config}, true, "--config FILE"},
	{"user-get", in(Admin), []option{config, required("kid", kindID)}, true, "--config FILE --kid KID"},
	{"user-create", in(Admin), []option{config, required("public", kindPath), required("name", kindName), required("admin", kindBoolean), integer("not-before", 0, maxTime), integer("not-after", 0, maxTime)}, true,
		"--config FILE --public FILE --name NAME --admin true|false [--not-before TIME] [--not-after TIME]"},
	{"user-set-admin", in(Admin), []option{config, required("kid", kindID), required("admin", kindBoolean)}, true, "--config FILE --kid KID --admin true|false"},
	{"user-revoke", in(Admin), []option{config, required("kid", kindID)}, true, "--config FILE --kid KID"},
	{"invite-create", in(Admin), []option{config, required("invite-file", kindPath), required("admin", kindBoolean), integer("ttl-seconds", 1, 604800), integer("key-ttl-seconds", 1, 31536000)}, true,
		"--config FILE --invite-file FILE --admin true|false [--ttl-seconds N] [--key-ttl-seconds N]"},
	{"invite-list", in(Admin), []option{config}, true, "--config FILE"},
	{"invite-list-used", in(Admin), []option{config}, true, "--config FILE"},
	{"invite-revoke", in(Admin), []option{config, required("invite-id", kindID)}, true, "--config FILE --invite-id INVITE_ID"},
	{"nonce-init-unused", in(Server), []option{config, required("confirm-unused-deployment", kindText)}, false, "--config FILE --confirm-unused-deployment DEPLOYMENT_ID"},
	{"nonce-inspect", in(Server), []option{config}, true, "--config FILE"},
	{"nonce-reconcile-terminal", in(Server), []option{config, required("expected-hash", kindID), required("receipt-file", kindPath), required("confirm-no-redelivery", kindText)}, false,
		"--config FILE --expected-hash HASH --receipt-file FILE --confirm-no-redelivery INTENT_ID"},
	{"server-key-init-unused", in(Server), []option{config, required("confirm-unused-endpoint", kindText), required("confirm-unused-aud", kindText)}, false,
		"--config FILE --confirm-unused-endpoint URL --confirm-unused-aud AUD"},
	{"server-key-status", in(Server), []option{config}, true, "--config FILE"},
	{"server-key-announce", in(Server), []option{config, required("reference", kindText), required("kid", kindID)}, true, "--config FILE --reference REFERENCE --kid KID"},
}

// footnotes close the help text; one without groups is always shown.
var footnotes = []struct {
	groups []Group
	text   string
}{
	{nil, ""},
	{nil, "Every FILE is an absolute path. TIME is in Unix seconds."},
	{[]Group{Client, Admin}, "Commands with --config that reach a server send one signed request and never repeat it. With encryption on, one more request opens the session."},
	{[]Group{Client, Admin}, "After a failed remote command the result is unknown: look at the server's state before you try again."},
	{[]Group{Admin}, "invite-create writes the code only to the new private file; after an error the file is kept."},
	{[]Group{Client}, "key-rotate writes the new key before the request and does not change the config."},
	{[]Group{Server}, "nonce-init-unused and server-key-init-unused are only for a store that has never been used."},
	{[]Group{Server}, "nonce-inspect, nonce-reconcile-terminal and server-key-status do not permit a server to start."},
	{[]Group{Server}, "The server that uses a store must be stopped before a nonce or server-key command."},
}

// choice is what the chosen groups offer.
type choice struct {
	groups   []Group
	commands []command
}

// choose narrows the table to the groups, none meaning all; false for an
// unknown group.
func choose(groups []Group) (choice, bool) {
	for _, g := range groups {
		if g != Client && g != Admin && g != Server {
			return choice{}, false
		}
	}
	chosen := choice{groups: groups}
	for _, c := range table {
		var sides []side
		for _, s := range c.sides {
			if chosen.has(s.group) {
				sides = append(sides, s)
			}
		}
		if len(sides) != 0 {
			c.sides = sides
			chosen.commands = append(chosen.commands, c)
		}
	}
	return chosen, true
}

func (c choice) has(group Group) bool {
	return len(c.groups) == 0 || slices.Contains(c.groups, group)
}

// roles lists the roles of a command, none for a command without them.
func (c command) roles() []string {
	var roles []string
	for _, s := range c.sides {
		if s.role != "" {
			roles = append(roles, s.role)
		}
	}
	return roles
}

func (c choice) help(program string) string {
	var out strings.Builder
	line := func(text string) { out.WriteString(text); out.WriteByte('\n') }
	for _, command := range c.commands {
		name := command.name
		if roles := command.roles(); len(roles) != 0 {
			name += " " + strings.Join(roles, "|")
		}
		line(program + " " + name + " " + command.help)
	}
	line(program + " help")
	for _, note := range footnotes {
		if len(note.groups) == 0 || slices.ContainsFunc(note.groups, c.has) {
			line(note.text)
		}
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
func (c choice) parse(args []string) (invocation, bool) {
	var in invocation
	if len(args) == 0 {
		return in, false
	}
	found := false
	for _, command := range c.commands {
		if command.name == args[0] {
			in.command, found = command, true
		}
	}
	if !found {
		return in, false
	}
	rest := args[1:]
	if roles := in.command.roles(); len(roles) != 0 {
		if len(rest) == 0 || !slices.Contains(roles, rest[0]) {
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
