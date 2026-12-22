// Package native implements the protocol-native tools of spec 03: enrollment,
// key rotation, whoami and user and invite administration.
package native

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"sort"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/server/internal/invite"
	"github.com/PHPCraftdream/mcp-jack/server/internal/jsonvalue"
	"github.com/PHPCraftdream/mcp-jack/server/internal/state"
	"github.com/PHPCraftdream/mcp-jack/server/internal/verify"
)

// NativeOptions configures NewNativeTools.
type NativeOptions struct {
	// RandomBytes returns n bytes from a CSPRNG; nil means crypto/rand. Invite
	// codes come from it, so tests may inject a deterministic source but
	// production must not.
	RandomBytes func(n int) ([]byte, error)
}

// Native implements the protocol-native tools of spec 03: enrollment, key
// rotation, whoami and user and invite administration. Every state change is
// one StateStore.Update, so it is atomic (spec 03 section 9). An
// invite-editing update also removes expired invites in the same edit; a
// rejected update rolls the purge back.
type Native struct {
	random func(n int) ([]byte, error)
}

var _ verify.NativeTools = (*Native)(nil)

// NewNativeTools returns the native tool implementation.
func NewNativeTools(opts NativeOptions) *Native {
	random := opts.RandomBytes
	if random == nil {
		random = func(n int) ([]byte, error) {
			b := make([]byte, n)
			_, err := rand.Read(b)
			return b, err
		}
	}
	return &Native{random: random}
}

func perr(status int, code, message string) *jack.Error {
	return &jack.Error{HTTPStatus: status, Code: code, Message: message}
}

func invalidParams() *jack.Error {
	return perr(400, jack.CodeInvalidParams, "an argument is missing, mistyped or out of range")
}

func keyRejected() *jack.Error {
	return perr(400, jack.CodeKeyRejected, "the public key is not acceptable")
}

// asJackError turns an error returned from a StateStore.Update callback back
// into a protocol rejection; anything else is an internal failure (for
// example a file store that could not write).
func asJackError(err error) *jack.Error {
	var je *jack.Error
	if errors.As(err, &je) {
		return je
	}
	return perr(500, "internal_error", "internal error")
}

// argMap is params.arguments looked up by exact member name.
type argMap map[string]json.RawMessage

// parseArgs decodes params.arguments: absent means no arguments, anything but
// an object (null included) is invalid.
func parseArgs(raw json.RawMessage) (argMap, *jack.Error) {
	if len(raw) == 0 {
		return argMap{}, nil
	}
	if jsonvalue.Null(raw) {
		return nil, invalidParams()
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || m == nil {
		return nil, invalidParams()
	}
	return argMap(m), nil
}

func (a argMap) str(key string) (string, bool) { return jsonvalue.String(a[key]) }

// intFrom decodes a JSON number that holds an integer within [min, max]. The
// JSON text must be an integer literal with no fraction and no exponent
// (spec 03 section 3): decoding into int64 rejects 1.0 and 1e3, reads -0 as 0
// and avoids float64 rounding above 2^53.
func intFrom(raw json.RawMessage, min, max int64) (int64, bool) {
	if len(raw) == 0 || jsonvalue.Null(raw) {
		return 0, false
	}
	var v int64
	if err := json.Unmarshal(raw, &v); err != nil || v < min || v > max {
		return 0, false
	}
	return v, true
}

// timeFrom decodes an optional validity bound: absent or null is unbounded.
func timeFrom(raw json.RawMessage) (*int64, bool) {
	if len(raw) == 0 || jsonvalue.Null(raw) {
		return nil, true
	}
	v, ok := intFrom(raw, 0, 999999999999)
	if !ok {
		return nil, false
	}
	return &v, true
}

// adminFrom decodes an optional admin flag (spec 03 section 3): absent is
// false; when present it must be a strict JSON boolean — null, a string or a
// number is invalid.
func adminFrom(raw json.RawMessage) (bool, bool) {
	trimmed := bytes.TrimSpace(raw)
	switch {
	case len(raw) == 0:
		return false, true
	case bytes.Equal(trimmed, []byte("true")):
		return true, true
	case bytes.Equal(trimmed, []byte("false")):
		return false, true
	}
	return false, false
}

// publicKeyFrom decodes a submitted public key and applies the validity rules
// of spec 03 section 2.
func publicKeyFrom(raw json.RawMessage) ([]byte, *jack.Error) {
	s, ok := jsonvalue.String(raw)
	if !ok {
		return nil, invalidParams()
	}
	key, err := jack.DecodeBase64URLFixed(s, 32)
	if err != nil || jack.ValidatePublicKey(key) != nil {
		return nil, keyRejected()
	}
	return key, nil
}

type inviteView struct {
	InviteID  string `json:"invite_id"`
	Admin     bool   `json:"admin"`
	CreatedBy string `json:"created_by"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
}

type usedInviteView struct {
	inviteView
	UsedBy string `json:"used_by"`
	UsedAt int64  `json:"used_at"`
}

func viewOf(v state.InviteRecord) inviteView {
	return inviteView{
		InviteID: v.InviteID, Admin: v.Admin, CreatedBy: v.CreatedBy,
		CreatedAt: v.CreatedAt, ExpiresAt: v.ExpiresAt,
	}
}

// activeAdmins counts entries with admin that are active at now (spec 03
// section 4 rule 2).
func activeAdmins(keys []state.RegistryEntry, now int64) int {
	n := 0
	for _, k := range keys {
		if k.Admin && verify.EntryActive(k, now) {
			n++
		}
	}
	return n
}

// purgeDeadInvites removes every expired invite and every used one past its
// retention from the pending edit, so an invite-editing update never keeps
// dead records (spec 03 section 3.3). It runs inside the
// same atomic update; a later failure rolls it back with the whole edit.
func purgeDeadInvites(e *state.StateEdit, now int64) {
	for _, inv := range e.Invites() {
		if !inv.Kept(now) {
			e.RemoveInvite(inv.InviteID)
		}
	}
}

// removeInvitesOf drops the invites created by kid: an administrator that lost
// its rights must not return through an invite it kept (spec 03 section 4).
// Used records stay: they grant nothing and show who came in through them.
func removeInvitesOf(e *state.StateEdit, kid string) {
	for _, inv := range e.Invites() {
		if !inv.Used() && inv.CreatedBy == kid {
			e.RemoveInvite(inv.InviteID)
		}
	}
}

// Call dispatches one protocol-native tool.
func (n *Native) Call(c *verify.NativeCall) (verify.NativeResult, *jack.Error) {
	switch c.Tool {
	case verify.ToolEnroll:
		return n.enroll(c)
	case verify.ToolWhoAmI:
		return n.whoami(c)
	case verify.ToolRotateKey:
		return n.rotate(c)
	case verify.ToolAdminUserList, verify.ToolAdminUserGet, verify.ToolAdminUserCreate, verify.ToolAdminUserSetAdmin, verify.ToolAdminUserRevoke,
		verify.ToolAdminInviteCreate, verify.ToolAdminInviteList, verify.ToolAdminInviteRevoke:
		return n.admin(c)
	}
	return verify.NativeResult{}, perr(403, jack.CodeOperationDenied, "operation is not permitted")
}

// enroll registers the key that signed the request, using an invite (spec 03
// section 3.2). The verifier has already checked steps 1-4 of the enrollment
// procedure.
func (n *Native) enroll(c *verify.NativeCall) (verify.NativeResult, *jack.Error) {
	if c.Caller != nil {
		return verify.NativeResult{}, perr(409, jack.CodeKeyExists, "the key is already registered")
	}
	args, jerr := parseArgs(c.Arguments)
	if jerr != nil {
		return verify.NativeResult{}, jerr
	}
	_, okInviteKey := args.str("invite_key")
	_, okInviteProof := args.str("invite_proof")
	name, okName := args.str("name")
	publicKey, okKey := args.str("public_key")
	if !okInviteKey || !okInviteProof || !okName || !okKey || !jack.ValidName(name) {
		return verify.NativeResult{}, invalidParams()
	}
	c.Target = name

	proof, ok := invite.ParseProof(args)
	if !ok || !proof.Verify(c.Aud, c.Kid, c.TS) {
		return verify.NativeResult{}, perr(403, jack.CodeInvalidInvite, "the invite is not valid")
	}

	var enrolled state.RegistryEntry
	err := c.State.Update(func(e *state.StateEdit) error {
		purgeDeadInvites(e, c.Now)
		invite, ok := e.Invite(proof.ID)
		if !ok || !invite.Live(c.Now) {
			return perr(403, jack.CodeInvalidInvite, "the invite is not valid")
		}
		if _, taken := e.KeyByName(name); taken {
			return perr(409, jack.CodeNameTaken, "the name is already used")
		}
		if _, exists := e.Key(c.Kid); exists {
			return perr(409, jack.CodeKeyExists, "the key is already registered")
		}
		enrolled = state.RegistryEntry{
			Kid: c.Kid, PublicKey: publicKey, Name: name, Admin: invite.Admin,
		}
		if invite.KeyTTLSeconds != nil {
			notAfter := c.Now + *invite.KeyTTLSeconds
			enrolled.NotAfter = &notAfter
		}
		e.PutKey(enrolled)
		usedAt := c.Now
		invite.UsedBy, invite.UsedAt = c.Kid, &usedAt
		e.PutInvite(invite)
		return nil
	})
	if err != nil {
		return verify.NativeResult{}, asJackError(err)
	}
	return verify.NativeResult{Structured: map[string]any{
		"kid": enrolled.Kid, "name": enrolled.Name, "admin": enrolled.Admin,
	}}, nil
}

func (n *Native) whoami(c *verify.NativeCall) (verify.NativeResult, *jack.Error) {
	if c.Caller == nil {
		return verify.NativeResult{}, perr(401, jack.CodeUnknownKey, "unknown key")
	}
	if _, jerr := parseArgs(c.Arguments); jerr != nil {
		return verify.NativeResult{}, jerr
	}
	v := *c.Caller
	return verify.NativeResult{Structured: map[string]any{
		"kid": v.Kid, "name": v.Name, "admin": v.Admin,
		"not_before": v.NotBefore, "not_after": v.NotAfter,
	}}, nil
}

// rotate replaces the caller's key (spec 03 section 3.1). The proof is checked
// before the new key's existence so a caller cannot learn which keys are
// registered without holding the matching private key.
func (n *Native) rotate(c *verify.NativeCall) (verify.NativeResult, *jack.Error) {
	if c.Caller == nil {
		return verify.NativeResult{}, perr(401, jack.CodeUnknownKey, "unknown key")
	}
	args, jerr := parseArgs(c.Arguments)
	if jerr != nil {
		return verify.NativeResult{}, jerr
	}
	publicKey, okKey := args.str("public_key")
	proof, okProof := args.str("proof")
	if !okKey || !okProof {
		return verify.NativeResult{}, invalidParams()
	}
	raw, jerr := publicKeyFrom(args["public_key"])
	if jerr != nil {
		return verify.NativeResult{}, jerr
	}
	newKid := jack.KeyID(raw)
	c.Target = newKid

	sig, err := jack.DecodeBase64URLFixed(proof, 64)
	signing := jack.RotateProofString(c.Aud, c.Caller.Kid, newKid, c.TS)
	if err != nil || !jack.Verify(raw, []byte(signing), sig) {
		return verify.NativeResult{}, perr(400, jack.CodeInvalidProof, "the proof does not verify")
	}

	err = c.State.Update(func(e *state.StateEdit) error {
		if _, exists := e.Key(newKid); exists {
			return perr(409, jack.CodeKeyExists, "the key is already registered")
		}
		current, ok := e.Key(c.Caller.Kid)
		if !ok {
			return perr(401, jack.CodeUnknownKey, "unknown key")
		}
		e.RemoveKey(current.Kid)
		// created_by follows the key, so a later revoke still finds the invites;
		// used_by follows it, so the list still names a registered key.
		for _, inv := range e.Invites() {
			if inv.CreatedBy != current.Kid && inv.UsedBy != current.Kid {
				continue
			}
			if inv.CreatedBy == current.Kid {
				inv.CreatedBy = newKid
			}
			if inv.UsedBy == current.Kid {
				inv.UsedBy = newKid
			}
			e.PutInvite(inv)
		}
		current.Kid, current.PublicKey = newKid, publicKey
		e.PutKey(current)
		return nil
	})
	if err != nil {
		return verify.NativeResult{}, asJackError(err)
	}
	return verify.NativeResult{Structured: map[string]any{"kid": newKid}}, nil
}

// admin runs the user and invite administration tools in the check order of
// spec 03 section 4: admin flag, arguments, key validity, target, conflicts,
// last administrator, then the atomic change.
func (n *Native) admin(c *verify.NativeCall) (verify.NativeResult, *jack.Error) {
	if c.Caller == nil {
		return verify.NativeResult{}, perr(401, jack.CodeUnknownKey, "unknown key")
	}
	if !c.Caller.Admin {
		return verify.NativeResult{}, perr(403, jack.CodeAdminRequired, "the caller is not an administrator")
	}
	args, jerr := parseArgs(c.Arguments)
	if jerr != nil {
		return verify.NativeResult{}, jerr
	}

	switch c.Tool {
	case verify.ToolAdminUserList:
		keys := c.State.View().Keys
		sort.Slice(keys, func(i, j int) bool { return keys[i].Name < keys[j].Name })
		return verify.NativeResult{Structured: map[string]any{"users": keys}}, nil

	case verify.ToolAdminUserGet:
		kid, ok := args.str("kid")
		if !ok {
			return verify.NativeResult{}, invalidParams()
		}
		c.Target = kid
		entry, found := c.State.Lookup(kid)
		if !found {
			return verify.NativeResult{}, perr(404, jack.CodeUnknownTarget, "no such key")
		}
		return verify.NativeResult{Structured: entry}, nil

	case verify.ToolAdminUserCreate:
		return n.userCreate(c, args)
	case verify.ToolAdminUserSetAdmin:
		return n.userSetAdmin(c, args)
	case verify.ToolAdminUserRevoke:
		return n.userRevoke(c, args)
	case verify.ToolAdminInviteCreate:
		return n.inviteCreate(c, args)
	case verify.ToolAdminInviteList:
		return n.inviteList(c)
	case verify.ToolAdminInviteRevoke:
		return n.inviteRevoke(c, args)
	}
	return verify.NativeResult{}, perr(403, jack.CodeOperationDenied, "operation is not permitted")
}

// currentAdmin re-reads the calling administrator inside a transaction, so a
// concurrent change to its admin flag is honored (spec 03 section 9).
func currentAdmin(e *state.StateEdit, c *verify.NativeCall) (state.RegistryEntry, *jack.Error) {
	caller, ok := e.Key(c.Caller.Kid)
	if !ok {
		return state.RegistryEntry{}, perr(401, jack.CodeUnknownKey, "unknown key")
	}
	if !caller.Admin {
		return state.RegistryEntry{}, perr(403, jack.CodeAdminRequired, "the caller is not an administrator")
	}
	return caller, nil
}

func (n *Native) userCreate(c *verify.NativeCall, args argMap) (verify.NativeResult, *jack.Error) {
	name, ok := args.str("name")
	if !ok || !jack.ValidName(name) {
		return verify.NativeResult{}, invalidParams()
	}
	admin, okAdmin := adminFrom(args["admin"])
	if !okAdmin {
		return verify.NativeResult{}, invalidParams()
	}
	notBefore, okFrom := timeFrom(args["not_before"])
	notAfter, okTo := timeFrom(args["not_after"])
	if !okFrom || !okTo || (notBefore != nil && notAfter != nil && *notBefore >= *notAfter) {
		return verify.NativeResult{}, invalidParams()
	}
	if len(args["public_key"]) == 0 {
		return verify.NativeResult{}, invalidParams()
	}
	raw, jerr := publicKeyFrom(args["public_key"])
	if jerr != nil {
		return verify.NativeResult{}, jerr
	}
	publicKey, _ := args.str("public_key")
	kid := jack.KeyID(raw)
	c.Target = name

	err := c.State.Update(func(e *state.StateEdit) error {
		if _, jerr := currentAdmin(e, c); jerr != nil {
			return jerr
		}
		if _, taken := e.KeyByName(name); taken {
			return perr(409, jack.CodeNameTaken, "the name is already used")
		}
		if _, exists := e.Key(kid); exists {
			return perr(409, jack.CodeKeyExists, "the key is already registered")
		}
		e.PutKey(state.RegistryEntry{Kid: kid, PublicKey: publicKey, Name: name, Admin: admin, NotBefore: notBefore, NotAfter: notAfter})
		return nil
	})
	if err != nil {
		return verify.NativeResult{}, asJackError(err)
	}
	return verify.NativeResult{Structured: map[string]any{"kid": kid}}, nil
}

// userSetAdmin implements jack.admin.user.set_admin (spec 03 section 3.3):
// the admin argument is REQUIRED — absent, null or non-boolean is
// invalid_params — and the last-administrator rule is evaluated against the
// registry as it would be after the change (spec 03 section 4 rule 2).
func (n *Native) userSetAdmin(c *verify.NativeCall, args argMap) (verify.NativeResult, *jack.Error) {
	kid, okKid := args.str("kid")
	admin, okAdmin := adminFrom(args["admin"])
	if !okKid || !okAdmin || len(args["admin"]) == 0 {
		return verify.NativeResult{}, invalidParams()
	}
	c.Target = kid

	var updated state.RegistryEntry
	err := c.State.Update(func(e *state.StateEdit) error {
		if _, jerr := currentAdmin(e, c); jerr != nil {
			return jerr
		}
		target, found := e.Key(kid)
		if !found {
			return perr(404, jack.CodeUnknownTarget, "no such key")
		}
		target.Admin = admin
		after := e.Keys()
		for i := range after {
			if after[i].Kid == kid {
				after[i] = target
			}
		}
		if activeAdmins(after, c.Now) < 1 {
			return perr(409, jack.CodeLastAdmin, "the change would leave no active administrator")
		}
		e.PutKey(target)
		if !admin {
			removeInvitesOf(e, kid)
		}
		updated = target
		return nil
	})
	if err != nil {
		return verify.NativeResult{}, asJackError(err)
	}
	return verify.NativeResult{Structured: updated}, nil
}

func (n *Native) userRevoke(c *verify.NativeCall, args argMap) (verify.NativeResult, *jack.Error) {
	kid, ok := args.str("kid")
	if !ok {
		return verify.NativeResult{}, invalidParams()
	}
	c.Target = kid

	err := c.State.Update(func(e *state.StateEdit) error {
		if _, jerr := currentAdmin(e, c); jerr != nil {
			return jerr
		}
		if _, found := e.Key(kid); !found {
			return perr(404, jack.CodeUnknownTarget, "no such key")
		}
		var rest []state.RegistryEntry
		for _, k := range e.Keys() {
			if k.Kid != kid {
				rest = append(rest, k)
			}
		}
		if activeAdmins(rest, c.Now) < 1 {
			return perr(409, jack.CodeLastAdmin, "the change would leave no active administrator")
		}
		e.RemoveKey(kid)
		removeInvitesOf(e, kid)
		return nil
	})
	if err != nil {
		return verify.NativeResult{}, asJackError(err)
	}
	return verify.NativeResult{Structured: map[string]any{"kid": kid}}, nil
}

const (
	defaultInviteTTL = 3600
	maxInviteTTL     = 604800
	maxKeyTTL        = 31536000
)

// newInviteCode draws a 32-byte invite code and returns it with its invite id.
func (n *Native) newInviteCode() (code, inviteID string, err error) {
	raw, err := n.random(32)
	if err != nil || len(raw) != 32 {
		return "", "", errors.New("server: no randomness for the invite code")
	}
	code = jack.EncodeBase64URL(raw)
	key, err := jack.InviteKey(code)
	if err != nil {
		return "", "", err
	}
	defer clear(key)
	return code, jack.KeyID(key.Public().(ed25519.PublicKey)), nil
}

func (n *Native) inviteCreate(c *verify.NativeCall, args argMap) (verify.NativeResult, *jack.Error) {
	admin, ok := adminFrom(args["admin"])
	if !ok {
		return verify.NativeResult{}, invalidParams()
	}
	ttl := int64(defaultInviteTTL)
	if raw, present := args["ttl_seconds"]; present {
		if ttl, ok = intFrom(raw, 1, maxInviteTTL); !ok {
			return verify.NativeResult{}, invalidParams()
		}
	}
	var keyTTL *int64
	if raw, present := args["key_ttl_seconds"]; present {
		v, ok := intFrom(raw, 1, maxKeyTTL)
		if !ok {
			return verify.NativeResult{}, invalidParams()
		}
		keyTTL = &v
	}

	code, inviteID, err := n.newInviteCode()
	if err != nil {
		return verify.NativeResult{}, perr(500, "internal_error", "internal error")
	}
	c.Target = inviteID

	expiresAt := c.Now + ttl
	err = c.State.Update(func(e *state.StateEdit) error {
		caller, jerr := currentAdmin(e, c)
		if jerr != nil {
			return jerr
		}
		purgeDeadInvites(e, c.Now)
		e.PutInvite(state.InviteRecord{
			InviteID: inviteID, Admin: admin, CreatedBy: caller.Kid,
			CreatedAt: c.Now, ExpiresAt: expiresAt, KeyTTLSeconds: keyTTL,
		})
		return nil
	})
	if err != nil {
		return verify.NativeResult{}, asJackError(err)
	}
	return verify.NativeResult{Structured: map[string]any{"invite_id": inviteID, "code": code, "expires_at": expiresAt}}, nil
}

func (n *Native) inviteList(c *verify.NativeCall) (verify.NativeResult, *jack.Error) {
	var live, used []state.InviteRecord
	for _, i := range c.State.View().Invites {
		switch {
		case i.Live(c.Now):
			live = append(live, i)
		case i.UsedAt != nil && i.Kept(c.Now):
			used = append(used, i)
		}
	}
	sort.Slice(live, func(a, b int) bool {
		if live[a].CreatedAt != live[b].CreatedAt {
			return live[a].CreatedAt < live[b].CreatedAt
		}
		return live[a].InviteID < live[b].InviteID
	})
	out := make([]inviteView, len(live))
	for i, v := range live {
		out[i] = viewOf(v)
	}
	sort.Slice(used, func(a, b int) bool {
		if *used[a].UsedAt != *used[b].UsedAt {
			return *used[a].UsedAt < *used[b].UsedAt
		}
		return used[a].InviteID < used[b].InviteID
	})
	usedOut := make([]usedInviteView, len(used))
	for i, v := range used {
		usedOut[i] = usedInviteView{inviteView: viewOf(v), UsedBy: v.UsedBy, UsedAt: *v.UsedAt}
	}
	return verify.NativeResult{Structured: map[string]any{"invites": out, "used_invites": usedOut}}, nil
}

func (n *Native) inviteRevoke(c *verify.NativeCall, args argMap) (verify.NativeResult, *jack.Error) {
	inviteID, ok := args.str("invite_id")
	if !ok {
		return verify.NativeResult{}, invalidParams()
	}
	c.Target = inviteID

	err := c.State.Update(func(e *state.StateEdit) error {
		if _, jerr := currentAdmin(e, c); jerr != nil {
			return jerr
		}
		purgeDeadInvites(e, c.Now)
		inv, found := e.Invite(inviteID)
		if !found || !inv.Live(c.Now) {
			return perr(404, jack.CodeUnknownTarget, "no such invite")
		}
		e.RemoveInvite(inviteID)
		return nil
	})
	if err != nil {
		return verify.NativeResult{}, asJackError(err)
	}
	return verify.NativeResult{Structured: map[string]any{"invite_id": inviteID}}, nil
}

// BootstrapAdmin creates the first administrator's invite out of band (spec 03
// section 5): one single-use admin invite, valid for ttlSeconds. It returns
// the invite code, which exists nowhere else.
// It is a local operation, not an MCP tool; call it from the service's own
// start-up or an operator command, never from a network handler.
func BootstrapAdmin(stateStore state.StateStore, now, ttlSeconds int64, opts NativeOptions) (string, error) {
	if ttlSeconds < 1 || ttlSeconds > maxInviteTTL {
		return "", errors.New("server: bootstrap ttl must be between 1 and 604800 seconds")
	}
	n := NewNativeTools(opts)
	code, inviteID, err := n.newInviteCode()
	if err != nil {
		return "", err
	}
	err = stateStore.Update(func(e *state.StateEdit) error {
		purgeDeadInvites(e, now)
		e.PutInvite(state.InviteRecord{
			InviteID: inviteID, Admin: true, CreatedBy: "bootstrap",
			CreatedAt: now, ExpiresAt: now + ttlSeconds,
		})
		return nil
	})
	if err != nil {
		return "", err
	}
	return code, nil
}
