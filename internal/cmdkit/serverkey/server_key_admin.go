package serverkey

import (
	"net/url"
	"strings"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
	"github.com/PHPCraftdream/mcp-jack/internal/strictjson"
	"github.com/PHPCraftdream/mcp-jack/rotation"
)

// maxWindow is the limit of the offline store; the gateway also requires its
// nonce window, which is narrower.
const maxWindow = 120

// Separate private OOB profile; init/status do not load private signer material.
type ServerKeyConfig struct {
	Version         int                     `json:"version"`
	StoreFile       string                  `json:"store_file"`
	Endpoint        string                  `json:"endpoint"`
	Aud             string                  `json:"aud"`
	Window          int64                   `json:"window"`
	AnchorKID       string                  `json:"anchor_kid"`
	AnchorPublicKey string                  `json:"anchor_public_key"`
	AnchorReference string                  `json:"anchor_reference"`
	Signers         []ServerKeySignerConfig `json:"signers,omitempty"`
}

// OfflineServerKeyProfile loads the server key configuration of spec 07
// section 5. It reads no seed file.
func OfflineServerKeyProfile(path string) (ServerKeyConfig, durable.ServerOptions, error) {
	data, err := storage.ReadPrivate(path, storage.ConfigLimit)
	if err != nil {
		return ServerKeyConfig{}, durable.ServerOptions{}, err
	}
	config, options, err := DecodeServerKeyProfile(data)
	if err != nil || storage.PrivateParent(config.StoreFile) != nil {
		return ServerKeyConfig{}, durable.ServerOptions{}, command.ErrConfig
	}
	return config, options, nil
}

// DecodeServerKeyProfile checks everything that does not need the file system.
func DecodeServerKeyProfile(data []byte) (ServerKeyConfig, durable.ServerOptions, error) {
	fail := func() (ServerKeyConfig, durable.ServerOptions, error) {
		return ServerKeyConfig{}, durable.ServerOptions{}, command.ErrConfig
	}
	value, err := strictjson.Scan(data)
	if err != nil {
		return fail()
	}
	f := strictjson.Object(value)
	version := f.Int("version")
	config := ServerKeyConfig{
		Version: int(version), StoreFile: f.String("store_file"), Endpoint: f.String("endpoint"), Aud: f.String("aud"),
		Window: f.Int("window"), AnchorKID: f.String("anchor_kid"), AnchorPublicKey: f.String("anchor_public_key"),
		AnchorReference: f.String("anchor_reference"),
	}
	if f.Has("signers") {
		for _, item := range f.Array("signers") {
			s := strictjson.Object(item)
			config.Signers = append(config.Signers, ServerKeySignerConfig{Reference: s.String("reference"), KID: s.String("kid"), SeedFile: s.String("seed_file")})
			if !s.Close() {
				return fail()
			}
		}
	}
	if !f.Close() || version != 1 || !storage.ValidPath(config.StoreFile) || !validServerKeyInventory(config.Signers) ||
		config.Endpoint == "" || len(config.Endpoint) > 2048 || config.Aud == "" || len(config.Aud) > 1024 ||
		config.Window < 1 || config.Window > maxWindow ||
		config.AnchorReference == "" || len(config.AnchorReference) > rotation.MaxSignerReferenceBytes {
		return fail()
	}
	endpoint, err := url.Parse(config.Endpoint)
	if err != nil || !endpoint.IsAbs() || (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.Host == "" || endpoint.User != nil || endpoint.Opaque != "" || strings.ContainsAny(config.Endpoint, "#\r\n\\") {
		return fail()
	}
	public, err := jack.DecodeBase64URLFixed(config.AnchorPublicKey, 32)
	if err != nil || jack.ValidatePublicKey(public) != nil || jack.KeyID(public) != config.AnchorKID {
		return fail()
	}
	checkpoint := rotation.Checkpoint{Hash: "-", KID: config.AnchorKID}
	copy(checkpoint.PublicKey[:], public)
	options := durable.ServerOptions{
		TrustOptions:    durable.TrustOptions{Binding: rotation.Binding{Endpoint: config.Endpoint, Audience: config.Aud}, Window: config.Window, Checkpoint: checkpoint},
		AnchorReference: config.AnchorReference,
	}
	return config, options, nil
}

// Confirmation is an assertion of a never-used binding, not migration/recovery proof.
func ServerKeyInitializeUnused(configPath, confirmedEndpoint, confirmedAudience string) error {
	config, options, err := OfflineServerKeyProfile(configPath)
	if err != nil || confirmedEndpoint != config.Endpoint || confirmedAudience != config.Aud {
		return command.ErrConfig
	}
	if err := durable.InitializeServerUnused(config.StoreFile, options); err != nil {
		return command.ErrConfig
	}
	return nil
}
