//! Every remote command against a real SDK server.

use serde_json::{json, Value};

use mcp_jack::encoding::{decode_b64url, encode_b64url};
use mcp_jack::user_key::{server::issue_user_key, ClientSigningKey, ConnectionData};

use super::server::{server_key, Behaviour, Seen, Server, AUD};
use super::*;

/// A bootstrapped server with the key of its first administrator-to-be.
pub struct World {
    pub files: Sandbox,
    pub server: Server,
}

impl World {
    pub fn new() -> Self {
        let files = Sandbox::new();
        let (secret, public) = (files.path("admin.seed"), files.path("admin.public"));
        run(&["keygen", "user", "--secret", &secret, "--public", &public]).ok();
        let (state, invite) = (files.path("state"), files.path("bootstrap.invite"));
        run(&["bootstrap", "--state", &state, "--invite-file", &invite]).ok();
        let server = Server::start(&state);
        Self { files, server }
    }

    pub fn key(&self, seed: &str) -> ClientSigningKey {
        ClientSigningKey::from_seed(&self.files.read(seed)).unwrap()
    }

    /// The client configuration of the key in `key_file`.
    pub fn document(&self, key_file: &str, format: &str) -> Value {
        let server = server_key();
        json!({
            "version": 1, "endpoint": self.server.endpoint(), "aud": AUD,
            "server_public_key": encode_b64url(&server.public_key()),
            "server_kid": server.kid(), "key_file": self.files.path(key_file),
            "key_format": format, "call_timeout_ms": 30000,
        })
    }

    pub fn config(&self, name: &str, key_file: &str) -> String {
        let document = self.document(key_file, "raw-seed").to_string();
        self.files.write(name, document)
    }

    pub fn enroll(&self) -> String {
        let config = self.config("admin.json", "admin.seed");
        let invite = self.files.path("bootstrap.invite");
        run(&[
            "enroll",
            "--config",
            &config,
            "--invite-file",
            &invite,
            "--name",
            "admin",
        ])
        .ok();
        config
    }

    /// The one request the command must have sent.
    pub fn one(&self, args: &[&str]) -> (Outcome, Seen) {
        let before = self.server.count();
        let outcome = run(args);
        let mut seen = self.server.seen();
        assert_eq!(seen.len(), before + 1, "{args:?}: {outcome:?}");
        (outcome, seen.pop().unwrap())
    }
}

fn body(tool: &str, arguments: &str) -> String {
    format!(
        r#"{{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{{"arguments":{arguments},"name":"{tool}"}}}}"#
    )
}

fn sent(seen: &Seen) -> &str {
    std::str::from_utf8(&seen.body).unwrap()
}

#[test]
fn every_remote_command() {
    let world = World::new();
    let admin = world.key("admin.seed");
    let code = String::from_utf8(world.files.read("bootstrap.invite")).unwrap();
    let mut streams = String::new();
    let mut ok = |args: &[&str], tool: &str| {
        let (outcome, seen) = world.one(args);
        assert_eq!(
            (seen.method.as_str(), seen.target.as_str()),
            ("POST", "/mcp")
        );
        let message: Value = serde_json::from_slice(&seen.body).unwrap();
        assert_eq!(message["params"]["name"], tool);
        let out = outcome.ok();
        streams.push_str(&out);
        (out, seen)
    };

    let config = world.config("admin.json", "admin.seed");
    let invite = world.files.path("bootstrap.invite");
    let (out, seen) = ok(
        &[
            "enroll",
            "--config",
            &config,
            "--invite-file",
            &invite,
            "--name",
            "admin",
        ],
        "jack.enroll",
    );
    assert_eq!(out, "");
    assert!(!sent(&seen).contains(&code), "the code is never sent");
    assert_eq!(world.files.read("bootstrap.invite"), code.as_bytes());

    let (out, seen) = ok(&["whoami", "--config", &config], "jack.whoami");
    assert_eq!(
        out,
        format!(
            "{{\"kid\":\"{}\",\"name\":\"admin\",\"admin\":true,\"not_before\":null,\"not_after\":null}}\n",
            admin.kid()
        )
    );
    assert_eq!(sent(&seen), body("jack.whoami", "{}"));
    for (name, value) in [
        ("content-type", "application/json"),
        ("accept", "application/json, text/event-stream"),
        ("mcp-protocol-version", "2025-11-25"),
    ] {
        assert_eq!(seen.headers[name], value);
    }
    assert!(seen.headers.contains_key("jack-auth"));
    assert!(!seen.headers.contains_key("mcp-method"));

    // Users.
    let (secret, public) = (
        world.files.path("dave.seed"),
        world.files.path("dave.public"),
    );
    run(&["keygen", "user", "--secret", &secret, "--public", &public]).ok();
    let dave = world.key("dave.seed");
    let x = encode_b64url(&dave.public_key());
    let (out, seen) = ok(
        &[
            "user-create",
            "--config",
            &config,
            "--public",
            &public,
            "--name",
            "dave",
            "--admin",
            "false",
            "--not-before",
            "0",
            "--not-after",
            "999999999999",
        ],
        "jack.admin.user.create",
    );
    assert_eq!(out, format!("{{\"kid\":\"{}\"}}\n", dave.kid()));
    assert_eq!(
        sent(&seen),
        body(
            "jack.admin.user.create",
            &format!(
                r#"{{"admin":false,"name":"dave","not_after":999999999999,"not_before":0,"public_key":"{x}"}}"#
            )
        )
    );
    let entry = |admin: bool| {
        format!(
            "{{\"kid\":\"{}\",\"public_key\":\"{x}\",\"name\":\"dave\",\"admin\":{admin},\"not_before\":0,\"not_after\":999999999999}}",
            dave.kid()
        )
    };
    let kid = dave.kid().to_owned();
    let (out, _) = ok(
        &["user-get", "--config", &config, "--kid", &kid],
        "jack.admin.user.get",
    );
    assert_eq!(out, entry(false) + "\n");
    let (out, seen) = ok(
        &[
            "user-set-admin",
            "--config",
            &config,
            "--kid",
            &kid,
            "--admin",
            "true",
        ],
        "jack.admin.user.set_admin",
    );
    assert_eq!(out, format!("{{\"kid\":\"{kid}\",\"admin\":true}}\n"));
    assert_eq!(
        sent(&seen),
        body(
            "jack.admin.user.set_admin",
            &format!(r#"{{"admin":true,"kid":"{kid}"}}"#)
        )
    );
    let (out, _) = ok(&["user-list", "--config", &config], "jack.admin.user.list");
    assert!(out.starts_with('[') && out.ends_with("]\n"));
    assert!(out.contains(&entry(true)));
    let (out, _) = ok(
        &["user-revoke", "--config", &config, "--kid", &kid],
        "jack.admin.user.revoke",
    );
    assert_eq!(out, format!("{{\"kid\":\"{kid}\"}}\n"));

    // Invites.
    let file = world.files.path("first.invite");
    let (out, seen) = ok(
        &[
            "invite-create",
            "--config",
            &config,
            "--invite-file",
            &file,
            "--admin",
            "false",
        ],
        "jack.admin.invite.create",
    );
    assert_eq!(
        sent(&seen),
        body(
            "jack.admin.invite.create",
            r#"{"admin":false,"ttl_seconds":3600}"#
        )
    );
    let first = String::from_utf8(world.files.read("first.invite")).unwrap();
    let first_id = mcp_jack::signing::invite_id(&first).unwrap();
    assert!(out.starts_with(&format!("{{\"invite_id\":\"{first_id}\",\"expires_at\":")));
    let second = world.files.path("second.invite");
    let (out2, seen) = ok(
        &[
            "invite-create",
            "--config",
            &config,
            "--invite-file",
            &second,
            "--admin",
            "true",
            "--ttl-seconds",
            "60",
            "--key-ttl-seconds",
            "90",
        ],
        "jack.admin.invite.create",
    );
    assert_eq!(
        sent(&seen),
        body(
            "jack.admin.invite.create",
            r#"{"admin":true,"key_ttl_seconds":90,"ttl_seconds":60}"#
        )
    );
    let second_id = serde_json::from_str::<Value>(&out2).unwrap()["invite_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (out, _) = ok(
        &["invite-list", "--config", &config],
        "jack.admin.invite.list",
    );
    assert!(out.starts_with("[{\"invite_id\":"));
    assert!(out.contains(&format!(
        "{{\"invite_id\":\"{first_id}\",\"admin\":false,\"created_by\":\"{}\",\"created_at\":",
        admin.kid()
    )));
    let (out, seen) = ok(
        &[
            "invite-revoke",
            "--config",
            &config,
            "--invite-id",
            &second_id,
        ],
        "jack.admin.invite.revoke",
    );
    assert_eq!(out, format!("{{\"invite_id\":\"{second_id}\"}}\n"));
    assert_eq!(
        sent(&seen),
        body(
            "jack.admin.invite.revoke",
            &format!(r#"{{"invite_id":"{second_id}"}}"#)
        )
    );
    let (out, _) = ok(
        &["invite-list-used", "--config", &config],
        "jack.admin.invite.list",
    );
    assert!(out.contains(&format!("\"used_by\":\"{}\",\"used_at\":", admin.kid())));

    // Rotation.
    let new_key = world.files.path("rotated.seed");
    let (out, seen) = ok(
        &[
            "key-rotate",
            "--config",
            &config,
            "--new-key-file",
            &new_key,
        ],
        "jack.key.rotate",
    );
    let rotated = world.key("rotated.seed");
    assert_eq!(out, format!("{{\"kid\":\"{}\"}}\n", rotated.kid()));
    assert!(sent(&seen).starts_with(
        r#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"proof":""#
    ));
    let after = world.config("rotated.json", "rotated.seed");
    let (out, _) = ok(&["whoami", "--config", &after], "jack.whoami");
    assert!(out.contains(rotated.kid()));

    // No seed or code on either stream; the diagnostics were empty throughout.
    for file in ["admin.seed", "dave.seed", "rotated.seed"] {
        assert!(!streams.contains(&encode_b64url(&world.files.read(file))));
    }
    assert!(!streams.contains(&code) && !streams.contains(&first));

    // The old key is gone: the server answers a signed or unsigned refusal.
    let (outcome, _) = world.one(&["whoami", "--config", &config]);
    assert_eq!(outcome.status, 1);
    assert!(outcome.out.is_empty());
}

#[test]
fn a_lost_answer_keeps_the_new_key() {
    let world = World::new();
    let config = world.enroll();
    let new_key = world.files.path("rotated.seed");
    world.server.behave(Behaviour::LoseAnswer);
    let args = [
        "key-rotate",
        "--config",
        &config,
        "--new-key-file",
        &new_key,
    ];
    let (outcome, _) = world.one(&args);
    outcome.fails(REMOTE);
    world.server.behave(Behaviour::Serve);
    let after = world.config("rotated.json", "rotated.seed");
    let out = run(&["whoami", "--config", &after]).ok();
    assert!(out.contains(world.key("rotated.seed").kid()));
    // The same file is never reused: nothing is sent.
    let before = world.server.count();
    run(&args).fails(CONFIG);
    assert_eq!(world.server.count(), before);
}

#[test]
fn the_modern_form() {
    let world = World::new();
    world.enroll();
    for (era, modern) in [("modern", true), ("auto", false), ("legacy", false)] {
        let mut document = world.document("admin.seed", "raw-seed");
        document["era"] = era.into();
        let config = world.files.write("era.json", document.to_string());
        let (outcome, seen) = world.one(&["whoami", "--config", &config]);
        outcome.ok();
        if modern {
            assert_eq!(
                sent(&seen),
                r#"{"id":1,"jsonrpc":"2.0","method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"arguments":{},"name":"jack.whoami"}}"#
            );
            assert_eq!(seen.headers["mcp-protocol-version"], "2026-07-28");
            assert_eq!(seen.headers["mcp-method"], "tools/call");
            assert_eq!(seen.headers["mcp-name"], "jack.whoami");
        } else {
            assert_eq!(sent(&seen), body("jack.whoami", "{}"), "{era}");
            assert_eq!(seen.headers["mcp-protocol-version"], "2025-11-25");
        }
    }
}

#[test]
fn key_formats() {
    let world = World::new();
    let config = world.enroll();
    let server = server_key();
    let connection = ConnectionData::new(
        world.server.endpoint(),
        AUD,
        encode_b64url(&server.public_key()),
        server.kid(),
    )
    .unwrap();
    let issued = issue_user_key(&connection, &mut |length| Ok(vec![9; length])).unwrap();
    let credential = issued.credential_bytes();
    let text: Value = serde_json::from_slice(&credential).unwrap();
    let envelope = text["client_key"]
        .as_str()
        .expect("private envelope")
        .to_owned();
    let public = world.files.write(
        "issued.public",
        mcp_jack::user_key::client::export_public_envelope(
            &ClientSigningKey::from_seed(&[9; 32]).unwrap(),
        )
        .unwrap(),
    );
    run(&[
        "user-create",
        "--config",
        &config,
        "--public",
        &public,
        "--name",
        "issued",
        "--admin",
        "false",
    ])
    .ok();
    for (format, content) in [
        ("credential", credential.clone()),
        ("private-envelope", envelope.into_bytes()),
    ] {
        world.files.write("issued.key", content);
        let document = world.document("issued.key", format).to_string();
        let config = world.files.write("issued.json", document);
        let out = run(&["whoami", "--config", &config]).ok();
        assert!(out.contains("\"name\":\"issued\""), "{format}: {out}");
    }
    // The server key is not a client key, and nothing is sent.
    world.files.write("server.seed", [42; 32]);
    let same = world.config("same.json", "server.seed");
    let before = world.server.count();
    run(&["whoami", "--config", &same]).fails(CONFIG);
    assert_eq!(world.server.count(), before);
    assert!(decode_b64url(server.kid()).is_ok());
}

#[test]
fn refusals_by_the_server() {
    let world = World::new();
    // Not enrolled yet: an unsigned or signed 401.
    let config = world.config("admin.json", "admin.seed");
    let (outcome, _) = world.one(&["whoami", "--config", &config]);
    assert_eq!(outcome.status, 1);
    let config = world.enroll();
    // The invite has been used.
    let secret = world.files.path("late.seed");
    let public = world.files.path("late.public");
    run(&["keygen", "user", "--secret", &secret, "--public", &public]).ok();
    let late = world.config("late.json", "late.seed");
    let invite = world.files.path("bootstrap.invite");
    let (outcome, _) = world.one(&[
        "enroll",
        "--config",
        &late,
        "--invite-file",
        &invite,
        "--name",
        "late",
    ]);
    outcome.fails(ENROLL_401);
    // A user who is no administrator gets a signed status.
    run(&[
        "user-create",
        "--config",
        &config,
        "--public",
        &public,
        "--name",
        "late",
        "--admin",
        "false",
    ])
    .ok();
    let (outcome, _) = world.one(&["user-list", "--config", &late]);
    outcome.fails("authenticated HTTP 403; no retry performed");
    // A failed invite-create leaves its empty reservation.
    let reserved = world.files.path("reserved.invite");
    let (outcome, _) = world.one(&[
        "invite-create",
        "--config",
        &late,
        "--invite-file",
        &reserved,
        "--admin",
        "false",
    ]);
    outcome.fails("authenticated HTTP 403; no retry performed");
    assert_eq!(world.files.read("reserved.invite"), b"");
}

#[test]
fn one_deadline_and_no_server() {
    let world = World::new();
    let mut document = world.document("admin.seed", "raw-seed");
    document["call_timeout_ms"] = 200.into();
    let config = world.files.write("quick.json", document.to_string());
    world.server.behave(Behaviour::Stall);
    run(&["whoami", "--config", &config]).fails(REMOTE);
    // A port nobody listens on.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    document["endpoint"] = format!("http://127.0.0.1:{port}/mcp").into();
    let config = world.files.write("gone.json", document.to_string());
    run(&["whoami", "--config", &config]).fails(REMOTE);
}

fn works_inside(runtime: tokio::runtime::Runtime) {
    let world = World::new();
    let config = world.enroll();
    let out = runtime.block_on(async { run(&["whoami", "--config", &config]).ok() });
    assert!(out.contains("\"name\":\"admin\""));
    let spawned = runtime.block_on(async {
        tokio::spawn(async move { run(&["whoami", "--config", &config]).ok() })
            .await
            .unwrap()
    });
    assert_eq!(spawned, out);
}

#[test]
fn inside_a_current_thread_runtime() {
    works_inside(
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap(),
    );
}

#[test]
fn inside_a_multi_thread_runtime() {
    works_inside(tokio::runtime::Runtime::new().unwrap());
}

/// Reads one whole request off a raw socket and drops the connection.
fn raw_request(listener: std::net::TcpListener) -> std::thread::JoinHandle<String> {
    use std::io::Read;
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut chunk = [0; 1024];
        loop {
            let read = stream.read(&mut chunk).unwrap();
            assert_ne!(read, 0, "request cut short");
            request.extend_from_slice(&chunk[..read]);
            let text = String::from_utf8_lossy(&request);
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .expect("Content-Length")
                    .1
                    .trim()
                    .parse::<usize>()
                    .unwrap();
                if body.len() >= length {
                    return text.into_owned();
                }
            }
        }
    })
}

#[test]
fn the_request_has_exactly_the_contract_headers() {
    let world = World::new();
    for modern in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut document = world.document("admin.seed", "raw-seed");
        document["endpoint"] = format!("http://{address}/mcp").into();
        document["era"] = if modern { "modern" } else { "legacy" }.into();
        let config = world.files.write("raw.json", document.to_string());
        let server = raw_request(listener);
        run(&["whoami", "--config", &config]).fails(REMOTE);
        let request = server.join().unwrap();
        let (head, _) = request.split_once("\r\n\r\n").unwrap();
        let mut lines = head.split("\r\n");
        assert_eq!(lines.next(), Some("POST /mcp HTTP/1.1"));
        let mut names = Vec::new();
        for line in lines {
            let (name, value) = line.split_once(':').unwrap();
            let name = name.to_ascii_lowercase();
            if name == "connection" {
                assert_eq!(value.trim(), "close");
            }
            if name == "host" {
                assert_eq!(value.trim(), address.to_string());
            }
            names.push(name);
        }
        names.sort();
        let mut expected = vec![
            "accept",
            "connection",
            "content-length",
            "content-type",
            "host",
            "jack-auth",
            "mcp-protocol-version",
        ];
        if modern {
            expected.extend(["mcp-method", "mcp-name"]);
        }
        expected.sort_unstable();
        assert_eq!(names, expected);
    }
}
