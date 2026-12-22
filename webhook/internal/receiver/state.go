package receiver

import (
	"bytes"
	"encoding/json"
	"slices"
)

// SecretState exposes the binding of a configured secret, never its key bytes.
type SecretState struct {
	SubscriptionID, CallbackURL string
}

// State is an independent snapshot. IDs are sorted; secrets retain config order.
type State struct {
	Routed, Terminated, Accepted []string
	Secrets                      []SecretState
}

// Route adds the given IDs to the routed set without clearing termination.
func (r *Receiver) Route(ids []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range ids {
		r.routed[id] = struct{}{}
	}
}

// Reinstate clears the terminated mark of the given IDs and routes them again.
// A subscription ID is derived from its key (R8.4), so a subscription created
// again after a terminated envelope has the same ID. Only the application knows
// that this happened; no delivery clears the mark.
func (r *Receiver) Reinstate(ids []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range ids {
		delete(r.terminated, id)
		r.routed[id] = struct{}{}
	}
}

// SetWebhookKeyToolResult replaces the tool result of the R7.6 cross-check, for
// example after the server rotated its webhook key.
func (r *Receiver) SetWebhookKeyToolResult(result json.RawMessage) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cfg.WebhookKey.ToolResult = bytes.Clone(result)
}

// State returns routing, termination, deduplication and secret binding state.
func (r *Receiver) State() State {
	r.mu.Lock()
	defer r.mu.Unlock()
	accepted := make(map[string]struct{}, len(r.accepted)+len(r.persisted))
	for id := range r.accepted {
		accepted[id] = struct{}{}
	}
	for id := range r.persisted {
		accepted[id] = struct{}{}
	}
	state := State{
		Routed:     sortedKeys(r.routed),
		Terminated: sortedKeys(r.terminated),
		Accepted:   sortedKeys(accepted),
		Secrets:    make([]SecretState, len(r.cfg.Secrets)),
	}
	for i, entry := range r.cfg.Secrets {
		state.Secrets[i] = SecretState{SubscriptionID: entry.SubscriptionID, CallbackURL: entry.CallbackURL}
	}
	return state
}

func sortedKeys[V any](set map[string]V) []string {
	keys := make([]string, 0, len(set))
	for id := range set {
		keys = append(keys, id)
	}
	slices.Sort(keys)
	return keys
}
