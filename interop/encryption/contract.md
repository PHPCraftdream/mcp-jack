# Encryption matrix: program contract

`interop/encryption/matrix.mjs` runs the client program of each SDK against the server program of each SDK and checks the acceptance points 2 to 6 and 8 of [session-encryption](../../spec/candidate/session-encryption.md) section 9. Between them stands a relay that records every byte and can change an answer. In the `port/*` scenarios the relay listens on a network address of the machine instead of 127.0.0.1, so the client talks plain HTTP to another host; they need an IPv4 address besides loopback.

```sh
node interop/encryption/matrix.mjs [--servers go,rust,typescript] [--clients go,rust,typescript] [--scenario <id prefix>] [--list]
```

`targets.json` names the programs `encryption_server` and `encryption_client`. [../README.md](../README.md#encryption-matrix) says how to build them.

## Server

Flags: `--aud`, `--state` (registry file), `--server-seed-hex`, `--encryption off|optional|required`, and optionally `--sessions-per-key N`, `--session-seconds N` and `--durable-file PATH`: the durable nonce store at that path, created when absent, instead of the volatile one. It listens on a free port of 127.0.0.1, accepts both eras and offers signed streams with the SDK's defaults. It ends when stdin closes, and then closes the durable store cleanly.

The first line on stdout is `{"ready":true,"port":N}`. After it, every call of the wrapped handler prints one line before it answers: `{"executed":"<tool, method or GET>","encrypted":<bool>}`, where `encrypted` is the SDK's accessor.

The handler answers:

| Request | Answer |
|---|---|
| `GET` | `200`, `application/json`, body `{}` |
| a message without `id` | `202`, empty body |
| tool `app.fail` | `403`, `{"error":{"code":"application_denied","message":<arguments.text>}}` |
| tool `app.unknown-session` | `409`, `{"error":{"code":"encryption_session_unknown","message":""}}` |
| tool `app.stream` | `text/event-stream` with two `data` events: the notification `{"jsonrpc":"2.0","method":"notifications/progress","params":{"message":<arguments.text>}}` and the result `{"jsonrpc":"2.0","id":<id>,"result":{"text":<arguments.text>}}` |
| any other tool | `200`, header `Mcp-Session-Id: <arguments.text>`, a tool result whose `structuredContent` is `{"text":<arguments.text>,"version":V,"session":S,"method":M,"name":N}`: the request headers `MCP-Protocol-Version`, `Mcp-Session-Id`, `Mcp-Method` and `Mcp-Name`, or `null` |

## Client

Flags: `--url`, `--aud`, `--seed-hex`, `--server-public-key`, `--encryption`. It reads one JSON object per line from stdin, runs it to the end, prints one line, and keeps **one** SDK client object, and so its sessions, for its whole life. It ends when stdin closes.

| Operation | Meaning |
|---|---|
| `{"op":"post","headers":[[name,value],...],"body":"<text>"}` | One `POST` through the SDK's signing transport with exactly this body and these headers besides those the SDK adds. |
| `{"op":"get"}` | One `GET` through the same transport. |
| `{"op":"stream","headers":...,"body":...}` | The same `POST` through the SDK's signed-stream call. |

Answer to `post` and `get`, and to a `stream` that was answered without a stream: `{"status":N,"code":C,"body":"<text>","session":S}`. `C` is `error.code` of the body when the status is 400 or higher, else `null`; `S` is the response header `Mcp-Session-Id` or `null`. Answer to an opened stream: `{"status":200,"code":C,"messages":["<data>",...]}`, with `C` `null` after a complete end, else the code of the failure.

When the SDK returns an error: `{"status":null,"code":"<code>"}`, where the code is that of the SDK's error, or `"error"` when it has none.
