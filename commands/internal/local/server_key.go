package local

import (
	"github.com/PHPCraftdream/mcp-jack/commands/internal/output"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/serverkey"
)

// ServerKeyInitUnused creates the rotation store of a never-used binding.
func ServerKeyInitUnused(configPath, endpoint, audience string) error {
	return serverkey.ServerKeyInitializeUnused(configPath, endpoint, audience)
}

// ServerKeyStatus returns the public state of the rotation store.
func ServerKeyStatus(configPath string) ([]byte, error) {
	r, err := serverkey.ServerKeyStatus(configPath)
	if err != nil {
		return nil, err
	}
	return output.Line(output.Object{
		{"store_id", r.StoreID}, {"owner_generation", r.OwnerGeneration}, {"window", r.Window},
		{"high_water", r.HighWater}, {"clock_revision", r.ClockRevision}, {"unsafe", r.Unsafe},
		{"dirty", r.Dirty}, {"fenced", r.Fenced}, {"state_revision", r.StateRevision},
		{"head_ordinal", r.HeadOrdinal}, {"head_hash", r.HeadHash},
		{"retained_keys", int64(r.RetainedKeys)}, {"publication_present", r.PublicationPresent},
	}), nil
}

// ServerKeyAnnounce publishes the next server key and returns the record.
func ServerKeyAnnounce(configPath, reference, kid string) ([]byte, error) {
	p, err := serverkey.ServerKeyAnnounce(configPath, reference, kid)
	if err != nil {
		return nil, err
	}
	return output.Line(output.Object{
		{"ordinal", p.Ordinal}, {"hash", p.Hash}, {"published_at", p.PublishedAt},
		{"activates_at", p.ActivatesAt}, {"state_revision", p.StateRevision}, {"record", p.Record},
	}), nil
}
