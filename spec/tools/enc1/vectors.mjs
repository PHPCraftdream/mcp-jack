// Builds the enc1 vectors. Expected values of negative cases are stated here
// by hand; the self-test runs the reference model against them.
import { createHash, createPrivateKey, sign } from "node:crypto";
import * as ref from "./reference.mjs";

const { b64u } = ref;
const bytes = (label, size) => createHash("sha256").update(`mcp-jack enc1 test: ${label}`).digest().subarray(0, size);
const text = (value) => Buffer.from(value, "utf8");
const flip = (buffer, index) => {
  const copy = Buffer.from(buffer);
  copy[index < 0 ? copy.length + index : index] ^= 1;
  return copy;
};

const AUD = "https://svc.example.test";
const TARGET = "/mcp?tenant=a%20b";

// Orders 1, 2, 4 and 8, plus non-canonical encodings of them.
const LOW_ORDER = [
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
  "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

const signature = (label) => {
  const key = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), bytes("signer", 32)]),
    format: "der",
    type: "pkcs8",
  });
  return sign(null, text(label), key);
};

function session() {
  const clientSeed = bytes("client x25519", 32);
  const serverSeed = bytes("server x25519", 32);
  const fields = {
    aud: AUD,
    clientKid: b64u(bytes("client kid", 32)),
    requestSig: signature("open"),
    clientPublic: ref.x25519Public(clientSeed),
    serverPublic: ref.x25519Public(serverSeed),
    sid: bytes("sid", 16),
  };
  const shared = ref.x25519(clientSeed, fields.serverPublic);
  const transcript = ref.transcript(fields);
  return { clientSeed, serverSeed, ...fields, shared, transcript, ...ref.deriveSession(shared, transcript) };
}

const raw = (block, body = "{}") => {
  const head = Buffer.isBuffer(block) ? block : text(block);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(head.length);
  return Buffer.concat([length, head, text(body)]);
};

// Section 4.1: [name, plaintext, valid in a request, valid in a response].
function plaintextCases() {
  const pair = (name, value = "x") => raw(JSON.stringify([[name, value]]));
  const oversize = JSON.stringify([["mcp-a", "x".repeat(ref.MAX_HEADER_BLOCK - 13)]]);
  const atLimit = JSON.stringify([["mcp-a", "x".repeat(ref.MAX_HEADER_BLOCK - 14)]]);
  if (atLimit.length !== ref.MAX_HEADER_BLOCK || oversize.length !== atLimit.length + 1) throw new Error("limit cases are off");
  return [
    ["empty-headers", raw("[]"), true, true],
    ["empty-body", raw("[]", ""), true, true],
    ["json-whitespace", raw(' [ [ "mcp-name" , "x" ] ] '), true, true],
    ["escaped-name", raw('[["\\u006dcp-name","x"]]'), true, true],
    ["empty-value", pair("mcp-name", ""), true, true],
    ["inner-tab-value", pair("mcp-name", "a\tb"), true, true],
    ["token-name", pair("mcp-param-a_b.c"), true, true],
    ["block-at-limit", raw(atLimit), true, true],
    ["content-type", pair("content-type", "application/json"), false, true],
    ["block-over-limit", raw(oversize), false, false],
    ["no-length", Buffer.from([0, 0, 0]), false, false],
    ["length-past-end", Buffer.concat([Buffer.from([0, 0, 0, 9]), text("[]")]), false, false],
    ["length-huge", Buffer.concat([Buffer.from([255, 255, 255, 255]), text("[]")]), false, false],
    ["zero-length-block", Buffer.concat([Buffer.alloc(4), text("{}")]), false, false],
    ["not-json", raw("[}"), false, false],
    ["trailing-data", raw("[] []"), false, false],
    ["not-an-array", raw("{}"), false, false],
    ["null-block", raw("null"), false, false],
    ["bom", raw("\ufeff[]"), false, false],
    ["invalid-utf8", raw(Buffer.concat([text('[["mcp-a","'), Buffer.from([0xff]), text('"]]')])), false, false],
    ["pair-too-short", raw('[["mcp-a"]]'), false, false],
    ["pair-too-long", raw('[["mcp-a","x","y"]]'), false, false],
    ["pair-not-array", raw('["mcp-a"]'), false, false],
    ["value-number", raw('[["mcp-a",1]]'), false, false],
    ["value-null", raw('[["mcp-a",null]]'), false, false],
    ["uppercase-name", pair("Mcp-Name"), false, false],
    ["bare-prefix", pair("mcp-"), false, false],
    ["other-header", pair("authorization"), false, false],
    ["host-header", pair("host"), false, false],
    ["name-with-space", pair("mcp-a b"), false, false],
    ["name-with-colon", pair("mcp-a:b"), false, false],
    ["name-with-newline", pair("mcp-a\n"), false, false],
    ["repeated-name", raw('[["mcp-a","x"],["mcp-a","x"]]'), false, false],
    ["value-crlf", pair("mcp-a", "x\r\nhost: evil"), false, false],
    ["value-trailing-newline", pair("mcp-a", "x\n"), false, false],
    ["value-nul", pair("mcp-a", "x\0"), false, false],
    ["value-del", pair("mcp-a", "x\x7f"), false, false],
    ["value-non-ascii", pair("mcp-a", "é"), false, false],
    ["value-leading-space", pair("mcp-a", " x"), false, false],
    ["value-trailing-tab", pair("mcp-a", "x\t"), false, false],
  ].map(([name, plaintext, request, response]) => ({ name, plaintext: b64u(plaintext), request, response }));
}

function requestCases(s) {
  const headers = [["mcp-protocol-version", "2026-07-28"], ["mcp-method", "tools/call"], ["mcp-name", "restart"]];
  const body = text('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"restart","arguments":{"note":"привет"}}}');
  const mid = bytes("mid 1", 16);
  const base = { c2s: s.c2s, sid: s.sid, method: "POST", target: TARGET };
  const plaintext = ref.encodePlaintext(headers, body);
  const envelope = ref.sealRequest({ ...base, mid, plaintext });
  const open = (name, code, changed = {}) => ({
    name,
    method: changed.method ?? "POST",
    target: changed.target ?? TARGET,
    envelope: b64u(changed.envelope ?? envelope),
    ...(code ? { error: code } : { headers: changed.headers ?? headers, body: b64u(changed.body ?? body) }),
  });
  const failed = "decryption_failed";
  const wrongKey = ref.sealRequest({ ...base, c2s: s.s2c, mid, plaintext });
  const badBlock = ref.sealRequest({ ...base, mid: bytes("mid 2", 16), plaintext: raw('[["host","x"]]') });
  const empty = ref.sealRequest({ ...base, mid: bytes("mid 3", 16), plaintext: Buffer.alloc(0) });
  return {
    seal: [{ name: "tools-call", method: "POST", target: TARGET, mid: b64u(mid), plaintext: b64u(plaintext), envelope: b64u(envelope) }],
    open: [
      open("valid"),
      open("changed-sid", "encryption_session_unknown", { envelope: flip(envelope, 4) }),
      open("changed-mid", failed, { envelope: flip(envelope, 20) }),
      open("changed-ciphertext", failed, { envelope: flip(envelope, 36) }),
      open("changed-tag", failed, { envelope: flip(envelope, -1) }),
      open("truncated-tag", failed, { envelope: envelope.subarray(0, -1) }),
      open("appended-byte", failed, { envelope: Buffer.concat([envelope, Buffer.from([0])]) }),
      open("other-target", failed, { target: "/mcp" }),
      open("other-method", "invalid_request", { method: "GET" }),
      open("server-direction-key", failed, { envelope: wrongKey }),
      open("invalid-header-block", failed, { envelope: badBlock }),
      open("empty-plaintext", failed, { envelope: empty }),
      open("below-minimum", "invalid_request", { envelope: envelope.subarray(0, 51) }),
      open("magic-only", "invalid_request", { envelope: envelope.subarray(0, 4) }),
    ],
  };
}

function responseCases(s) {
  const requestSig = signature("request 1");
  const headers = [["content-type", "application/json"], ["mcp-session-id", "s-1"]];
  const body = text('{"jsonrpc":"2.0","id":1,"result":{"content":[]}}');
  const rid = bytes("rid 1", 16);
  const base = { s2c: s.s2c, sid: s.sid, requestSig, status: 200 };
  const plaintext = ref.encodePlaintext(headers, body);
  const envelope = ref.sealResponse({ ...base, rid, plaintext });
  const open = (name, code, changed = {}) => ({
    name,
    request_sig: b64u(changed.requestSig ?? requestSig),
    status: changed.status ?? 200,
    envelope: b64u(changed.envelope ?? envelope),
    ...(code ? { error: code } : { headers, body: b64u(body) }),
  });
  const bad = "encryption_bad_response";
  const wrongKey = ref.sealResponse({ ...base, s2c: s.c2s, rid, plaintext });
  const badBlock = ref.sealResponse({ ...base, rid: bytes("rid 2", 16), plaintext: raw('[["set-cookie","x"]]') });
  const otherSession = ref.sealResponse({ ...base, sid: bytes("other sid", 16), rid, plaintext });
  return {
    seal: [{ name: "result", request_sig: b64u(requestSig), status: 200, rid: b64u(rid), plaintext: b64u(plaintext), envelope: b64u(envelope) }],
    open: [
      open("valid"),
      open("changed-rid", bad, { envelope: flip(envelope, 4) }),
      open("changed-ciphertext", bad, { envelope: flip(envelope, 20) }),
      open("changed-tag", bad, { envelope: flip(envelope, -1) }),
      open("other-status", bad, { status: 403 }),
      open("other-request", bad, { requestSig: signature("request 2") }),
      open("other-session", bad, { envelope: otherSession }),
      open("client-direction-key", bad, { envelope: wrongKey }),
      open("invalid-header-block", bad, { envelope: badBlock }),
      open("below-minimum", bad, { envelope: envelope.subarray(0, 35) }),
      open("plain-json", "encryption_plaintext_response", { envelope: body }),
      open("request-magic", "encryption_plaintext_response", { envelope: Buffer.concat([text("JKE1"), envelope.subarray(4)]) }),
    ],
  };
}

function streamCases(s) {
  const requestSig = signature("request 1");
  const streamSid = bytes("stream sid", 16);
  const key = ref.streamKey(s.s2c, requestSig, streamSid);
  const seal = [
    [0, '{"jsonrpc":"2.0","method":"notifications/progress"}'],
    [1, '{"a":\n1}'],
    [2, '{"jsonrpc":"2.0","method":"notifications/jack/stream_error","params":{"code":"stream_frame_too_large","limit":1024}}'],
    [4294967296, "{}"],
    [Number.MAX_SAFE_INTEGER, "{}"],
  ].map(([seq, data]) => ({ seq, data: b64u(text(data)), wire: ref.sealFrame(key, seq, text(data)) }));
  const wire = seal[0].wire;
  const error = "encryption_bad_response";
  const otherStream = ref.streamKey(s.s2c, requestSig, bytes("stream sid 2", 16));
  const otherRequest = ref.streamKey(s.s2c, signature("request 2"), streamSid);
  return {
    request_sig: b64u(requestSig),
    stream_sid: b64u(streamSid),
    key: b64u(key),
    seal,
    open_errors: [
      { name: "other-seq", seq: 1, wire, error },
      { name: "other-stream", seq: 0, wire: ref.sealFrame(otherStream, 0, text("{}")), error },
      { name: "other-request", seq: 0, wire: ref.sealFrame(otherRequest, 0, text("{}")), error },
      { name: "changed-byte", seq: 0, wire: b64u(flip(ref.unb64u(wire), 0)), error },
      { name: "plain-json", seq: 0, wire: "{}", error },
      { name: "padded-base64", seq: 0, wire: `${wire}=`, error },
      { name: "short", seq: 0, wire: b64u(Buffer.alloc(15)), error },
      { name: "raw-cr", seq: 0, wire: ref.sealFrame(key, 0, text('{"a":\r1}')), error },
      { name: "invalid-utf8", seq: 0, wire: ref.sealFrame(key, 0, Buffer.from([0x22, 0xff, 0x22])), error },
      { name: "empty-message", seq: 0, wire: ref.sealFrame(key, 0, Buffer.alloc(0)), error },
    ],
  };
}

export function buildVectors() {
  const s = session();
  return {
    note: "TEST ONLY. Generated by spec/tools/enc1/gen.mjs from spec/candidate/session-encryption.md. Binary values are canonical unpadded base64url.",
    session: {
      aud: s.aud,
      client_kid: s.clientKid,
      request_sig: b64u(s.requestSig),
      client_private: b64u(s.clientSeed),
      client_public: b64u(s.clientPublic),
      server_private: b64u(s.serverSeed),
      server_public: b64u(s.serverPublic),
      sid: b64u(s.sid),
      shared: b64u(s.shared),
      transcript: s.transcript,
      prk: b64u(s.prk),
      k_c2s: b64u(s.c2s),
      k_s2c: b64u(s.s2c),
    },
    rejected_public_keys: LOW_ORDER.map((hex) => b64u(Buffer.from(hex, "hex"))),
    plaintext: plaintextCases(),
    request: requestCases(s),
    response: responseCases(s),
    stream: streamCases(s),
  };
}
