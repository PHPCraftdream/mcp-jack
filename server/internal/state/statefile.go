package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/server/internal/jsonvalue"
)

// ErrStateCorrupt reports that an existing state file could not be decoded
// strictly (unknown fields, trailing data, wrong version or duplicate ids).
// It is the default sentinel used by OpenFileState; callers that own their
// own public sentinel (the server facade) pass it to OpenFileStateCorrupt so
// errors.Is keeps matching their exported variable even if it is rebound.
var ErrStateCorrupt = errors.New("state file is corrupt")

// stateDocument is the on-disk layout: deterministic bytes with keys sorted
// by Kid and invites sorted by InviteID.
type stateDocument struct {
	Version int             `json:"version"`
	Keys    []RegistryEntry `json:"keys"`
	Invites []InviteRecord  `json:"invites"`
}

// FileState is a file-backed StateStore. On-disk format is
// {"version":1,"keys":[...],"invites":[...]}; writes are atomic (temp file in
// the same directory, fsync, rename). Rollback semantics match MemoryState:
// an update error leaves both disk and memory untouched.
type FileState struct {
	mu      sync.Mutex
	path    string
	keys    []RegistryEntry
	invites []InviteRecord
}

// Compile-time check that FileState satisfies StateStore.
var _ StateStore = (*FileState)(nil)

// OpenFileState loads the state file at path. A missing file yields an empty
// store; an existing file must decode strictly (unknown fields rejected, no
// trailing data, version 1, no duplicate Kid or InviteID, strict admin
// booleans, legacy kind/scopes fields rejected) or a corrupt error wrapping
// ErrStateCorrupt is returned together with a nil store. Legacy documents are
// never migrated, stripped or rewritten; a failed load never writes the file
// (spec 02 section 1, 03 section 10).
func OpenFileState(path string) (*FileState, error) {
	return OpenFileStateCorrupt(path, ErrStateCorrupt)
}

// OpenFileStateCorrupt is OpenFileState with the caller's corrupt sentinel:
// every corrupt-load error wraps the given error instead of the internal
// ErrStateCorrupt, so the facade's exported variable stays errors.Is-matched
// even when rebound. A nil corrupt falls back to ErrStateCorrupt.
func OpenFileStateCorrupt(path string, corrupt error) (*FileState, error) {
	if corrupt == nil {
		corrupt = ErrStateCorrupt
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &FileState{path: path, keys: []RegistryEntry{}, invites: []InviteRecord{}}, nil
		}
		return nil, fmt.Errorf("read state file %s: %w", path, err)
	}

	doc, err := decodeState(data, corrupt)
	if err != nil {
		return nil, fmt.Errorf("state file %s: %w", path, err)
	}

	return &FileState{path: path, keys: doc.Keys, invites: doc.Invites}, nil
}

func decodeState(data []byte, corrupt error) (*stateDocument, error) {
	// Strict-typing pass on raw JSON, before the typed decode: legacy fields
	// are rejected, never migrated (spec 02 section 1, 03 section 10); admin
	// must be a strict JSON boolean; key_ttl_seconds must be absent or an
	// integer in range.
	var raw struct {
		Keys    []map[string]json.RawMessage `json:"keys"`
		Invites []map[string]json.RawMessage `json:"invites"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%w: %v", corrupt, err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("%w: %v", corrupt, err)
	}
	if name, unknown := firstUnknownMember(top, documentMembers); unknown {
		return nil, fmt.Errorf("%w: unknown field %q in the state document", corrupt, name)
	}
	if raw.Keys == nil {
		return nil, fmt.Errorf("%w: keys must be an array", corrupt)
	}
	if raw.Invites == nil {
		return nil, fmt.Errorf("%w: invites must be an array", corrupt)
	}
	if err := validateRawKeys(raw.Keys, corrupt); err != nil {
		return nil, err
	}
	if err := validateRawInvites(raw.Invites, corrupt); err != nil {
		return nil, err
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var doc stateDocument
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: %v", corrupt, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data after JSON document", corrupt)
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("%w: unsupported version %d", corrupt, doc.Version)
	}

	seenKeys := make(map[string]bool, len(doc.Keys))
	for _, k := range doc.Keys {
		if seenKeys[k.Kid] {
			return nil, fmt.Errorf("%w: duplicate key %s", corrupt, k.Kid)
		}
		seenKeys[k.Kid] = true
	}
	seenInvites := make(map[string]bool, len(doc.Invites))
	for _, v := range doc.Invites {
		if seenInvites[v.InviteID] {
			return nil, fmt.Errorf("%w: duplicate invite %s", corrupt, v.InviteID)
		}
		seenInvites[v.InviteID] = true
	}
	if err := validateKeys(doc.Keys, corrupt); err != nil {
		return nil, err
	}
	return &doc, nil
}

// Exact member names of every state-document level the loader decodes. The
// typed decode matches names case-insensitively, so a case-variant spelling
// such as ADMIN would otherwise load; the Rust and TypeScript loaders match
// exact names only (spec 02 section 1, 03 section 10).
var (
	documentMembers = []string{"version", "keys", "invites"}
	entryMembers    = []string{"kid", "public_key", "name", "admin", "not_before", "not_after"}
	inviteMembers   = []string{"invite_id", "admin", "created_by", "created_at", "expires_at", "key_ttl_seconds", "used_by", "used_at"}
)

// firstUnknownMember returns the first member name that is not exactly one
// of the known names.
func firstUnknownMember(m map[string]json.RawMessage, known []string) (string, bool) {
	for name := range m {
		knownName := false
		for _, k := range known {
			if name == k {
				knownName = true
				break
			}
		}
		if !knownName {
			return name, true
		}
	}
	return "", false
}

// validateRawKeys enforces the raw-JSON rules of 02-authorization.md section
// 1: no legacy kind/scopes fields, and admin present only as a strict JSON
// boolean (absent decodes false).
func validateRawKeys(keys []map[string]json.RawMessage, corrupt error) error {
	for _, m := range keys {
		kid, _ := jsonvalue.String(m["kid"])
		for _, legacy := range []string{"kind", "scopes"} {
			if _, has := m[legacy]; has {
				return fmt.Errorf("%w: legacy field %q in a registry entry (key %s); the server does not migrate, strip or rewrite legacy documents", corrupt, legacy, kid)
			}
		}
		if raw, has := m["admin"]; has {
			trimmed := bytes.TrimSpace(raw)
			if !bytes.Equal(trimmed, []byte("true")) && !bytes.Equal(trimmed, []byte("false")) {
				return fmt.Errorf("%w: key %s: admin must be a strict JSON boolean", corrupt, kid)
			}
		}
		if name, unknown := firstUnknownMember(m, entryMembers); unknown {
			return fmt.Errorf("%w: unknown field %q in a registry entry (key %s)", corrupt, name, kid)
		}
	}
	return nil
}

// validateRawInvites enforces the raw-JSON rules of 03-user-management.md
// section 10: no legacy kind/scopes fields, admin only as a strict JSON
// boolean, non-empty string invite_id/created_by, integer created_at/expires_at
// with created_at <= expires_at, and key_ttl_seconds absent or an integer in
// 1..31536000, never null, and used_by and used_at absent or valid together.
func validateRawInvites(invites []map[string]json.RawMessage, corrupt error) error {
	for _, m := range invites {
		inviteID, _ := jsonvalue.String(m["invite_id"])
		for _, legacy := range []string{"kind", "scopes"} {
			if _, has := m[legacy]; has {
				return fmt.Errorf("%w: legacy field %q in an invite record (invite %s); the server does not migrate, strip or rewrite legacy documents", corrupt, legacy, inviteID)
			}
		}
		if raw, has := m["admin"]; has {
			trimmed := bytes.TrimSpace(raw)
			if !bytes.Equal(trimmed, []byte("true")) && !bytes.Equal(trimmed, []byte("false")) {
				return fmt.Errorf("%w: invite %s: admin must be a strict JSON boolean", corrupt, inviteID)
			}
		}
		for _, member := range []string{"invite_id", "created_by"} {
			s, ok := jsonvalue.String(m[member])
			if !ok || s == "" {
				return fmt.Errorf("%w: invite %s: %s must be a non-empty string", corrupt, inviteID, member)
			}
		}
		var createdAt, expiresAt int64
		for _, ts := range []struct {
			member string
			value  *int64
		}{{"created_at", &createdAt}, {"expires_at", &expiresAt}} {
			raw, has := m[ts.member]
			if !has || jsonvalue.Null(raw) {
				return fmt.Errorf("%w: invite %s: %s must be an integer, not missing or null", corrupt, inviteID, ts.member)
			}
			// Decoding into int64 rejects fractional, exponent and string forms
			// (spec 03 section 3 integer rule); null was excluded above.
			if err := json.Unmarshal(raw, ts.value); err != nil {
				return fmt.Errorf("%w: invite %s: %s must be an integer", corrupt, inviteID, ts.member)
			}
		}
		if createdAt < 0 || expiresAt < 0 || createdAt > expiresAt {
			return fmt.Errorf("%w: invite %s: created_at and expires_at must be non-negative integers with created_at <= expires_at", corrupt, inviteID)
		}
		if raw, has := m["key_ttl_seconds"]; has {
			if jsonvalue.Null(raw) {
				return fmt.Errorf("%w: invite %s: key_ttl_seconds must be absent or an integer, never null", corrupt, inviteID)
			}
			var ttl int64
			if err := json.Unmarshal(raw, &ttl); err != nil {
				return fmt.Errorf("%w: invite %s: key_ttl_seconds must be an integer", corrupt, inviteID)
			}
			if ttl < 1 || ttl > 31536000 {
				return fmt.Errorf("%w: invite %s: key_ttl_seconds must be in 1..31536000", corrupt, inviteID)
			}
		}
		if err := validateRawUse(m, inviteID, corrupt); err != nil {
			return err
		}
		if name, unknown := firstUnknownMember(m, inviteMembers); unknown {
			return fmt.Errorf("%w: unknown field %q in an invite record (invite %s)", corrupt, name, inviteID)
		}
	}
	return nil
}

// validateRawUse checks the two members of a used invite.
func validateRawUse(m map[string]json.RawMessage, inviteID string, corrupt error) error {
	rawBy, hasBy := m["used_by"]
	rawAt, hasAt := m["used_at"]
	if hasBy != hasAt {
		return fmt.Errorf("%w: invite %s: used_by and used_at must be present together", corrupt, inviteID)
	}
	if !hasBy {
		return nil
	}
	if by, ok := jsonvalue.String(rawBy); !ok || by == "" {
		return fmt.Errorf("%w: invite %s: used_by must be a non-empty string", corrupt, inviteID)
	}
	var at int64
	if jsonvalue.Null(rawAt) || json.Unmarshal(rawAt, &at) != nil || at < 0 {
		return fmt.Errorf("%w: invite %s: used_at must be a non-negative integer", corrupt, inviteID)
	}
	return nil
}

// validateKeys enforces the load-time entry rules of 02-authorization.md
// section 1: name shape and uniqueness, validity intervals, kid =
// base64url(SHA-256(public_key)), and the public-key validity rules of 03
// section 2. The strict raw-JSON checks (legacy fields, admin spelling) run
// earlier in decodeState.
func validateKeys(keys []RegistryEntry, corrupt error) error {
	seenNames := make(map[string]bool, len(keys))
	for i := range keys {
		k := keys[i]
		if !jack.ValidName(k.Name) {
			return fmt.Errorf("%w: invalid name %q for key %s", corrupt, k.Name, k.Kid)
		}
		if seenNames[k.Name] {
			return fmt.Errorf("%w: duplicate name %s", corrupt, k.Name)
		}
		seenNames[k.Name] = true
		if k.NotBefore != nil && *k.NotBefore < 0 {
			return fmt.Errorf("%w: negative not_before for key %s", corrupt, k.Kid)
		}
		if k.NotAfter != nil && *k.NotAfter < 0 {
			return fmt.Errorf("%w: negative not_after for key %s", corrupt, k.Kid)
		}
		if k.NotBefore != nil && k.NotAfter != nil && *k.NotBefore >= *k.NotAfter {
			return fmt.Errorf("%w: not_before not before not_after for key %s", corrupt, k.Kid)
		}
		pub, err := base64.RawURLEncoding.Strict().DecodeString(k.PublicKey)
		if err != nil || len(pub) != 32 {
			return fmt.Errorf("%w: invalid public key for key %s", corrupt, k.Kid)
		}
		digest := sha256.Sum256(pub)
		if kid := base64.RawURLEncoding.EncodeToString(digest[:]); kid != k.Kid {
			return fmt.Errorf("%w: kid mismatch for key %s", corrupt, k.Kid)
		}
		if err := jack.ValidatePublicKey(pub); err != nil {
			return fmt.Errorf("%w: key %s: %v", corrupt, k.Kid, err)
		}
	}
	return nil
}

// View returns a deep-copy snapshot of the in-memory state, like MemoryState.
func (s *FileState) View() StateView {
	s.mu.Lock()
	defer s.mu.Unlock()
	return StateView{
		Keys:    sortedKeys(s.keys),
		Invites: sortedInvites(s.invites),
	}
}

// Lookup returns a copy of the entry with the given kid, if present.
func (s *FileState) Lookup(kid string) (RegistryEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return lookupKey(s.keys, kid)
}

// LookupInvite returns a copy of the invite with the given id, if present.
func (s *FileState) LookupInvite(inviteID string) (InviteRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return lookupInvite(s.invites, inviteID)
}

// HasLiveInvite reports whether any invite is still valid at now.
func (s *FileState) HasLiveInvite(now int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return hasLiveInvite(s.invites, now)
}

// Update runs update on a deep copy of the state; on error nothing is
// written and the error is returned unchanged. On success the new state is
// written atomically to the file (temp file in the same directory, fsync,
// rename) and only then swapped into memory. Any write failure removes the
// temp file best-effort and returns a wrapped error leaving disk and memory
// untouched.
func (s *FileState) Update(update StateUpdate) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	edit := &StateEdit{keys: cloneKeys(s.keys), invites: cloneInvites(s.invites)}
	if err := update(edit); err != nil {
		return err
	}
	if err := s.writeLocked(edit); err != nil {
		return err
	}
	s.keys = cloneKeys(edit.keys)
	s.invites = cloneInvites(edit.invites)
	return nil
}

// writeLocked marshals the given state deterministically and atomically
// replaces the file. On failure the temp file is removed best-effort and the
// in-memory state is left untouched.
func (s *FileState) writeLocked(edit *StateEdit) error {
	doc := stateDocument{
		Version: 1,
		Keys:    sortedKeys(edit.keys),
		Invites: sortedInvites(edit.invites),
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".mcp-jack-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	tmpName := tmp.Name()

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("write state file %s: %w", s.path, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("sync state file %s: %w", s.path, err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("close state file %s: %w", s.path, err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("rename state file %s: %w", s.path, err)
	}
	return nil
}
