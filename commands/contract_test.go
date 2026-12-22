package commands

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/PHPCraftdream/mcp-jack/commands/internal/local"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/cmdtest"
	failure "github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/serverkey"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/transport"
	"github.com/PHPCraftdream/mcp-jack/spec"
)

type fixtureOption struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Required bool   `json:"required"`
	Min      int64  `json:"min"`
	Max      int64  `json:"max"`
}

type contract struct {
	DefaultProgram string `json:"default_program"`
	Commands       []struct {
		Name       string           `json:"name"`
		Group      Group            `json:"group"`
		Role       []string         `json:"role"`
		RoleGroups map[string]Group `json:"role_groups"`
		Options    []fixtureOption  `json:"options"`
		Output     *struct {
			Members []string `json:"members"`
		} `json:"output"`
	} `json:"commands"`
	Help          []string          `json:"help"`
	Messages      map[string]string `json:"messages"`
	ArgumentCases []struct {
		ID       string   `json:"id"`
		Args     []string `json:"args"`
		Accepted bool     `json:"accepted"`
	} `json:"argument_cases"`
	ConfigCases []struct {
		ID       string `json:"id"`
		Type     string `json:"type"`
		Accepted bool   `json:"accepted"`
		Document string `json:"document"`
	} `json:"config_cases"`
	Selections []struct {
		Groups []Group  `json:"groups"`
		Names  []string `json:"names"`
		Help   []string `json:"help"`
	} `json:"selections"`
	GroupCases []struct {
		ID       string   `json:"id"`
		Groups   []Group  `json:"groups"`
		Args     []string `json:"args"`
		Accepted bool     `json:"accepted"`
	} `json:"group_cases"`
}

func loadContract(t *testing.T) contract {
	t.Helper()
	data, err := spec.Fixture("commands.json")
	if err != nil {
		t.Fatal(err)
	}
	var c contract
	if err := json.Unmarshal(data, &c); err != nil || len(c.Commands) == 0 || len(c.ArgumentCases) == 0 || len(c.ConfigCases) == 0 || len(c.Selections) == 0 || len(c.GroupCases) == 0 {
		t.Fatal("commands fixture unreadable", err)
	}
	return c
}

func TestCommandSetMatchesContract(t *testing.T) {
	c := loadContract(t)
	kinds := map[kind]string{kindPath: "path", kindText: "text", kindName: "name", kindBoolean: "boolean", kindInteger: "integer", kindID: "id"}
	var names []string
	for i, want := range c.Commands {
		names = append(names, want.Name)
		if i >= len(table) || table[i].name != want.Name || table[i].output != (want.Output != nil) || !slices.Equal(table[i].roles(), want.Role) {
			t.Fatalf("command %d differs from %q", i, want.Name)
		}
		for _, s := range table[i].sides {
			group := want.Group
			if s.role != "" {
				group = want.RoleGroups[s.role]
			}
			if s.group != group {
				t.Errorf("%s %s is in group %q, want %q", want.Name, s.role, s.group, group)
			}
		}
		var options []fixtureOption
		for _, o := range table[i].options {
			options = append(options, fixtureOption{o.name, kinds[o.kind], o.required, o.min, o.max})
		}
		if !reflect.DeepEqual(options, want.Options) {
			t.Errorf("%s options = %+v, want %+v", want.Name, options, want.Options)
		}
	}
	if got := Names(); !reflect.DeepEqual(got, names) {
		t.Fatalf("names = %v", got)
	}
	Names()[0] = "changed"
	if Names()[0] != "keygen" || c.DefaultProgram != defaultProgram {
		t.Fatal("Names is not a copy or the default program differs")
	}
}

func TestHelpAndProgramLabel(t *testing.T) {
	c := loadContract(t)
	// An empty label means the default one.
	for _, program := range []string{"", "jack", "host tool keys", strings.Repeat("a", 64)} {
		for _, argument := range []string{"help", "--help"} {
			var out, diagnostics bytes.Buffer
			label := program
			if label == "" {
				label = "jack"
			}
			want := strings.ReplaceAll(strings.Join(c.Help, "\n")+"\n", "{program}", label)
			if Run(context.Background(), []string{argument}, Options{Program: program, Stdout: &out, Stderr: &diagnostics}) != 0 || out.String() != want || diagnostics.Len() != 0 {
				t.Fatalf("help for %q: %q %q", program, out.String(), diagnostics.String())
			}
		}
		var diagnostics bytes.Buffer
		label := program
		if label == "" {
			label = "jack"
		}
		if Run(context.Background(), nil, Options{Program: program, Stderr: &diagnostics}) != 1 || diagnostics.String() != label+": "+c.Messages["usage"]+"\n" {
			t.Fatalf("diagnostic for %q: %q", program, diagnostics.String())
		}
	}
	for _, program := range []string{" lead", "trail ", "line\nbreak", "tab\t", "é", "\x7f", strings.Repeat("a", 65)} {
		var out, diagnostics bytes.Buffer
		if Run(context.Background(), []string{"help"}, Options{Program: program, Stdout: &out, Stderr: &diagnostics}) != 1 || out.Len() != 0 || diagnostics.String() != "jack: "+c.Messages["usage"]+"\n" {
			t.Fatalf("label %q accepted: %q", program, diagnostics.String())
		}
	}
	var diagnostics bytes.Buffer
	if Run(context.Background(), []string{"help"}, Options{Stderr: &diagnostics}) != 1 || diagnostics.String() != "jack: "+c.Messages["config"]+"\n" {
		t.Fatal("help without an output stream succeeded")
	}
}

func TestDiagnosticsMatchContract(t *testing.T) {
	messages := loadContract(t).Messages
	for id, err := range map[string]error{
		"usage": failure.ErrUsage, "config": errors.New("any local failure"), "protocol": failure.ErrProtocol,
		"remote": failure.ErrRemote, "enroll-401": failure.ErrEnrollRejected, "cancelled": context.Canceled,
	} {
		if got := diagnostic(err); got != messages[id] {
			t.Errorf("%s = %q, want %q", id, got, messages[id])
		}
	}
	if diagnostic(context.DeadlineExceeded) != messages["cancelled"] {
		t.Error("a host deadline is not a cancellation")
	}
	if got := diagnostic(&transport.VerifiedStatusError{Status: 409}); got != strings.ReplaceAll(messages["status"], "{status}", "409") {
		t.Errorf("status = %q", got)
	}
}

func TestCancelledContextIsReportedBeforeAnything(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var diagnostics bytes.Buffer
	if Run(ctx, []string{"help"}, Options{Stderr: &diagnostics}) != 1 || diagnostics.String() != "jack: "+failure.ErrCancelled.Error()+"\n" {
		t.Fatal(diagnostics.String())
	}
}

func TestArgumentCases(t *testing.T) {
	all, _ := choose(nil)
	path := filepath.Join(t.TempDir(), "absent")
	replacer := strings.NewReplacer("{P}", path, "{S}", string(filepath.Separator))
	for _, c := range loadContract(t).ArgumentCases {
		args := make([]string, len(c.Args))
		for i, arg := range c.Args {
			args[i] = replacer.Replace(arg)
		}
		if _, ok := all.parse(args); ok != c.Accepted {
			t.Errorf("%s: accepted = %v, want %v", c.ID, ok, c.Accepted)
			continue
		}
		if c.Accepted {
			continue
		}
		var out, diagnostics bytes.Buffer
		if Run(context.Background(), args, Options{Stdout: &out, Stderr: &diagnostics}) != 1 || out.Len() != 0 || diagnostics.String() != "jack: "+failure.ErrUsage.Error()+"\n" {
			t.Errorf("%s: %q", c.ID, diagnostics.String())
		}
	}
}

func TestSelections(t *testing.T) {
	for _, s := range loadContract(t).Selections {
		if got := Names(s.Groups...); !slices.Equal(got, s.Names) {
			t.Errorf("%v: names = %v", s.Groups, got)
		}
		var out, diagnostics bytes.Buffer
		want := strings.ReplaceAll(strings.Join(s.Help, "\n")+"\n", "{program}", "host keys")
		if Run(context.Background(), []string{"help"}, Options{Program: "host keys", Groups: s.Groups, Stdout: &out, Stderr: &diagnostics}) != 0 || out.String() != want || diagnostics.Len() != 0 {
			t.Errorf("%v: help %q %q", s.Groups, out.String(), diagnostics.String())
		}
	}
	if got := Names(Client, "operator"); got == nil || len(got) != 0 {
		t.Errorf("names of an unknown group = %#v", got)
	}
}

func TestGroupCases(t *testing.T) {
	// The parent is missing: an accepted command fails on files and creates nothing.
	path := filepath.Join(t.TempDir(), "absent", "file")
	usage := "jack: " + failure.ErrUsage.Error() + "\n"
	for _, c := range loadContract(t).GroupCases {
		args := make([]string, len(c.Args))
		for i, arg := range c.Args {
			args[i] = strings.ReplaceAll(arg, "{P}", path)
		}
		var out, diagnostics bytes.Buffer
		status := Run(context.Background(), args, Options{Groups: c.Groups, Stdout: &out, Stderr: &diagnostics})
		if c.Accepted {
			if diagnostics.String() == usage {
				t.Errorf("%s: refused", c.ID)
			}
		} else if status != 1 || out.Len() != 0 || diagnostics.String() != usage {
			t.Errorf("%s: status %d, %q", c.ID, status, diagnostics.String())
		}
	}
}

func TestConfigCases(t *testing.T) {
	directory := cmdtest.PrivateDir(t)
	target := filepath.Join(directory, "target")
	// Placeholders sit inside JSON strings.
	quoted := func(s string) string { b, _ := json.Marshal(s); return string(b[1 : len(b)-1]) }
	replacer := strings.NewReplacer("{P}", quoted(target), "{S}", quoted(string(filepath.Separator)))
	decode := map[string]func([]byte) error{
		"client":     func(b []byte) error { _, err := transport.DecodeConfig(b); return err },
		"nonce":      func(b []byte) error { _, err := local.DecodeNonceConfig(b); return err },
		"server-key": func(b []byte) error { _, _, err := serverkey.DecodeServerKeyProfile(b); return err },
	}
	commandFor := map[string]string{"client": "whoami", "nonce": "nonce-inspect", "server-key": "server-key-status"}
	for _, c := range loadContract(t).ConfigCases {
		document := []byte(replacer.Replace(c.Document))
		if err := decode[c.Type](document); (err == nil) != c.Accepted {
			t.Errorf("%s: accepted = %v, want %v", c.ID, err == nil, c.Accepted)
			continue
		}
		if c.Accepted {
			continue
		}
		path := cmdtest.Save(t, directory, c.ID+".json", document)
		var out, diagnostics bytes.Buffer
		if Run(context.Background(), []string{commandFor[c.Type], "--config", path}, Options{Stdout: &out, Stderr: &diagnostics}) != 1 || out.Len() != 0 || diagnostics.String() != "jack: "+failure.ErrConfig.Error()+"\n" {
			t.Errorf("%s: %q", c.ID, diagnostics.String())
		}
	}
	oversized := cmdtest.Save(t, directory, "oversized.json", append([]byte(`{"version":1,"path":"`+quoted(target)+`","deployment_id":"d","window":1}`), bytes.Repeat([]byte(" "), 16384)...))
	var diagnostics bytes.Buffer
	if Run(context.Background(), []string{"nonce-init-unused", "--config", oversized, "--confirm-unused-deployment", "d"}, Options{Stderr: &diagnostics}) != 1 {
		t.Error("oversized configuration accepted")
	}
}

// The README quickstart runs only existing commands, and its bridge uses a
// separate non-admin key.
func TestReadmeQuickstart(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	_, section, found := strings.Cut(text, "## Quickstart: Go CLI")
	section, _, _ = strings.Cut(section, "## Quickstart: SDK client")
	_, script, fenced := strings.Cut(section, "```sh\n")
	script, _, closed := strings.Cut(script, "```")
	if !found || !fenced || !closed {
		t.Fatal("quickstart script not found")
	}
	missing := filepath.Join(t.TempDir(), "missing")
	secrets := map[string]string{} // public file -> secret file
	ordinary, commandCount := "", 0
	for _, line := range strings.Split(script, "\n") {
		args := strings.Fields(line)
		if len(args) < 2 || args[0] != "jack" {
			continue
		}
		args = args[1:]
		if args[0] == "gateway" || args[0] == "bridge" {
			if len(args) != 3 || args[1] != "--config" {
				t.Fatalf("service line %q", line)
			}
			continue
		}
		commandCount++
		if args[0] == "keygen" && len(args) == 6 {
			secrets[args[5]] = args[3]
		}
		if args[0] == "user-create" && strings.HasSuffix(line, "--admin false") && len(args) > 4 {
			ordinary = secrets[args[4]]
		}
		for i, arg := range args {
			if strings.HasPrefix(arg, "/") {
				args[i] = filepath.Join(missing, filepath.Base(arg))
			}
		}
		// Past the grammar, every command fails on its absent files.
		var out, diagnostics bytes.Buffer
		status := Run(context.Background(), args, Options{Stdout: &out, Stderr: &diagnostics})
		if status != 1 || diagnostics.String() != "jack: "+failure.ErrConfig.Error()+"\n" {
			t.Fatalf("%q: status %d, %q", line, status, diagnostics.String())
		}
	}
	if commandCount < 6 || ordinary == "" {
		t.Fatalf("commands %d, non-admin key %q", commandCount, ordinary)
	}
	if !strings.Contains(section, `"key_file": "`+ordinary+`"`) || !strings.Contains(section, `"native_admin": true`) || strings.Contains(section, `"durable_nonces": {`) {
		t.Fatal("quickstart configs do not match its commands")
	}
}
