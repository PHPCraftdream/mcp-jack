package serverkey

import (
	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
	rotationserver "github.com/PHPCraftdream/mcp-jack/server/rotation"
)

type ServerKeyPublication struct {
	Ordinal       uint64 `json:"ordinal"`
	Hash          string `json:"hash"`
	PublishedAt   int64  `json:"published_at"`
	ActivatesAt   int64  `json:"activates_at"`
	StateRevision uint64 `json:"state_revision"`
	Record        string `json:"record"`
}

// ServerKeyStatus reads the rotation store without seeds, clock or changes.
func ServerKeyStatus(configPath string) (durable.ServerInspection, error) {
	config, options, err := OfflineServerKeyProfile(configPath)
	if err != nil || storage.CheckFile(config.StoreFile) != nil {
		return durable.ServerInspection{}, command.ErrConfig
	}
	report, err := durable.InspectServer(config.StoreFile, options)
	if err != nil {
		return durable.ServerInspection{}, command.ErrConfig
	}
	return report, nil
}

// ServerKeyAnnounce publishes one record with the offline exclusive owner. It
// returns only after a clean close; a later failure does not roll it back.
func ServerKeyAnnounce(configPath, reference, kid string) (ServerKeyPublication, error) {
	fail := func() (ServerKeyPublication, error) { return ServerKeyPublication{}, command.ErrConfig }
	config, options, err := OfflineServerKeyProfile(configPath)
	if err != nil || storage.CheckFile(config.StoreFile) != nil {
		return fail()
	}
	found := false
	for _, entry := range config.Signers {
		if entry.Reference == reference && entry.KID == kid {
			found = true
		}
	}
	if !found || storage.CheckFile(config.StoreFile) != nil {
		return fail()
	}
	keys, clearKeys, err := LoadServerKeyInventory(config.Signers)
	if err != nil {
		return fail()
	}
	defer clearKeys()
	store, err := durable.OpenServer(config.StoreFile, options)
	if err != nil {
		return fail()
	}
	defer store.Close()
	provider, err := rotationserver.New(store, keys)
	if err != nil {
		return fail()
	}
	publication, err := provider.Announce(reference, kid)
	if err != nil {
		return fail()
	}
	if err := store.Close(); err != nil {
		return fail()
	}
	return ServerKeyPublication{
		Ordinal: publication.Record.Ordinal, Hash: publication.Record.Hash,
		PublishedAt: publication.Record.PublishedAt, ActivatesAt: publication.Record.ActivatesAt,
		StateRevision: publication.Revision, Record: publication.Record.Wire,
	}, nil
}
