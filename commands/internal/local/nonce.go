package local

import (
	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/commands/internal/output"
	"github.com/PHPCraftdream/mcp-jack/durable"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/command"
	"github.com/PHPCraftdream/mcp-jack/internal/cmdkit/storage"
	"github.com/PHPCraftdream/mcp-jack/internal/strictjson"
	"github.com/PHPCraftdream/mcp-jack/server"
)

// NonceConfig is the nonce store configuration of spec 07 section 5.
type NonceConfig struct {
	Path, DeploymentID string
	Window             int64
}

func (c NonceConfig) options() durable.Options {
	return durable.Options{DeploymentID: c.DeploymentID, Window: c.Window}
}

// DecodeNonceConfig checks the document without touching the store.
func DecodeNonceConfig(data []byte) (NonceConfig, error) {
	value, err := strictjson.Scan(data)
	if err != nil {
		return NonceConfig{}, command.ErrConfig
	}
	f := strictjson.Object(value)
	version := f.Int("version")
	c := NonceConfig{Path: f.String("path"), DeploymentID: f.String("deployment_id"), Window: f.Int("window")}
	if !f.Close() || version != 1 || !storage.ValidPath(c.Path) || c.DeploymentID == "" || len(c.DeploymentID) > 1024 || c.Window < 1 || c.Window > 120 {
		return NonceConfig{}, command.ErrConfig
	}
	return c, nil
}

func loadNonceConfig(path string) (NonceConfig, error) {
	data, err := storage.ReadPrivate(path, storage.ConfigLimit)
	if err != nil {
		return NonceConfig{}, err
	}
	c, err := DecodeNonceConfig(data)
	if err != nil || storage.PrivateParent(c.Path) != nil {
		return NonceConfig{}, command.ErrConfig
	}
	return c, nil
}

// loadNonceStore is loadNonceConfig for a command that reads an existing store.
func loadNonceStore(path string) (NonceConfig, error) {
	c, err := loadNonceConfig(path)
	if err != nil || storage.CheckFile(c.Path) != nil {
		return NonceConfig{}, command.ErrConfig
	}
	return c, nil
}

// NonceInitUnused creates the store. The confirmation is the operator's
// statement that the deployment has never been used.
func NonceInitUnused(configPath, confirmed string) error {
	c, err := loadNonceConfig(configPath)
	if err != nil || confirmed != c.DeploymentID || durable.InitializeUnused(c.Path, c.options()) != nil {
		return command.ErrConfig
	}
	return nil
}

// NonceInspect returns the public recovery snapshot.
func NonceInspect(configPath string) ([]byte, error) {
	c, err := loadNonceStore(configPath)
	if err != nil {
		return nil, err
	}
	r, err := durable.InspectRecovery(c.Path, c.options())
	if err != nil {
		return nil, command.ErrConfig
	}
	return output.Line(output.Object{
		{"version", uint64(r.Version)}, {"deployment_id", r.DeploymentID}, {"store_id", r.StoreID},
		{"store_generation", r.StoreGeneration}, {"owner_generation", r.OwnerGeneration},
		{"window", r.Window}, {"high_water", r.HighWater}, {"dirty", r.Dirty}, {"unsafe", r.Unsafe}, {"hash", r.Hash},
		{"live", receipts(r.Live)}, {"intents", receipts(r.Intents)}, {"tombstones", receipts(r.Tombstones)},
	}), nil
}

func receipts(list []server.NonceReceipt) []output.Object {
	out := make([]output.Object, len(list))
	for i, r := range list {
		out[i] = output.Object{
			{"version", uint64(r.Version)}, {"deployment_id", r.DeploymentID},
			{"store_generation", r.StoreGeneration}, {"owner_generation", r.OwnerGeneration},
			{"intent_id", r.IntentID}, {"operation_id", jack.EncodeBase64URL(r.OperationID[:])},
			{"kid", r.KID}, {"nonce", r.Nonce}, {"signature", r.Signature}, {"request_hash", r.RequestHash},
			{"timestamp", r.Timestamp}, {"retain_until", r.RetainUntil}, {"high_water", r.HighWater},
		}
	}
	return out
}

// DecodeReceipt reads one receipt exactly as nonce-inspect writes it.
func DecodeReceipt(data []byte) (server.NonceReceipt, error) {
	value, err := strictjson.Scan(data)
	if err != nil {
		return server.NonceReceipt{}, command.ErrConfig
	}
	f := strictjson.Object(value)
	version := f.Uint("version")
	r := server.NonceReceipt{
		Version: uint32(version), DeploymentID: f.String("deployment_id"),
		StoreGeneration: f.Uint("store_generation"), OwnerGeneration: f.Uint("owner_generation"),
		IntentID: f.String("intent_id"), KID: f.String("kid"), Nonce: f.String("nonce"),
		Signature: f.String("signature"), RequestHash: f.String("request_hash"),
		Timestamp: f.Int("timestamp"), RetainUntil: f.Int("retain_until"), HighWater: f.Int("high_water"),
	}
	operation, err := jack.DecodeBase64URLFixed(f.String("operation_id"), len(r.OperationID))
	if !f.Close() || err != nil || version > 1<<32-1 {
		return server.NonceReceipt{}, command.ErrConfig
	}
	copy(r.OperationID[:], operation)
	return r, nil
}

// NonceReconcileTerminal turns one exact receipt into a tombstone; the dirty
// and unsafe gates stay closed.
func NonceReconcileTerminal(configPath, expectedHash, receiptPath, confirmedIntent string) error {
	c, err := loadNonceStore(configPath)
	if err != nil {
		return err
	}
	data, err := storage.ReadPrivate(receiptPath, storage.ConfigLimit)
	if err != nil {
		return err
	}
	receipt, err := DecodeReceipt(data)
	if err != nil || confirmedIntent != receipt.IntentID || durable.ReconcileUnknown(c.Path, c.options(), expectedHash, receipt) != nil {
		return command.ErrConfig
	}
	return nil
}
