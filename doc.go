// Package jack is the root of the mcp-jack Go SDK. mcp-jack is a secure
// transport protocol that wraps plain MCP (JSON-RPC over HTTP) with
// Ed25519-signed requests, an admin flag gating only the jack.admin.* tools,
// protocol-native user management, and a verified caller identity handed to
// the wrapped MCP handler.
//
// The SDK is in subpackages: server, client, and spec conformance fixtures.
// The root package contains only module documentation.
//
// The durable nonce and rotation file stores are available on Linux, Windows,
// and other Go targets. Linux enforces its strict privacy profile; Windows and
// other targets leave privacy to the operator.
package jack
