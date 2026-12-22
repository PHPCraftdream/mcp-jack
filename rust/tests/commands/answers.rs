//! The checks of a remote answer, against a scripted server.

use mcp_jack::encoding::encode_b64url;

use super::remote::World;
use super::server::{self, Behaviour, Reply};
use super::*;

const WHO: &str = r#"{"kid":"k","name":"n","admin":true,"not_before":null,"not_after":5}"#;

fn with(mut reply: Reply, name: &'static str, value: &str) -> Reply {
    if name == "Content-Type" {
        reply.headers.clear();
    }
    reply.headers.push((name, value.to_owned()));
    reply
}

fn ask(world: &World, config: &str, reply: Reply) -> Outcome {
    world.server.behave(Behaviour::Answer(reply));
    world.one(&["whoami", "--config", config]).0
}

#[test]
fn the_accepted_answer() {
    let world = World::new();
    let config = world.config("admin.json", "admin.seed");
    let expected = format!("{WHO}\n");
    let extra =
        r#"{"extra":[1],"kid":"k","name":"n","admin":true,"not_before":null,"not_after":5}"#;
    for reply in [
        Reply::result(WHO),
        Reply::result(extra),
        // An unknown member of the envelope is ignored, `method` included.
        Reply::body(format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"x","result":{{"structuredContent":{WHO}}}}}"#
        )),
        with(
            Reply::result(WHO),
            "Content-Type",
            "Application/JSON; charset=utf-8",
        ),
        with(Reply::result(WHO), "MCP-Protocol-Version", "2025-11-25"),
        Reply::body(format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"isError":false,"structuredContent":{WHO}}},"other":0}}"#
        )),
    ] {
        assert_eq!(ask(&world, &config, reply).ok(), expected);
    }
    // Only quotes, backslashes and controls are escaped on output.
    let text = r#"{"kid":"k","name":"<\u00e9\u2028\u007f\u0001\n\"\\/>","admin":true,"not_before":null,"not_after":null}"#;
    let out = ask(&world, &config, Reply::result(text)).ok();
    assert!(out.contains("\"name\":\"<\u{e9}\u{2028}\u{7f}\\u0001\\n\\\"\\\\/>\""));
}

#[test]
fn rejected_answers() {
    let world = World::new();
    let config = world.config("admin.json", "admin.seed");
    let status = |status, reply: Reply| Reply { status, ..reply };
    let unsigned = |status| Reply {
        status,
        signed: false,
        ..Reply::result(WHO)
    };
    let forged = with(
        unsigned(200),
        "Jack-Auth",
        &format!(
            "v1;kid={};ts=1;sig={}",
            server::server_key().kid(),
            encode_b64url(&[1; 64])
        ),
    );
    let body = |text: &str| Reply::body(text.to_owned());
    let mut huge = Reply::result(WHO);
    huge.body.resize(1_048_577, b' ');
    let member = |from: &str, to: &str| Reply::result(&WHO.replace(from, to));
    let cases: Vec<(&str, Reply, &str)> = vec![
        ("unsigned", unsigned(200), REMOTE),
        ("unsigned 401", unsigned(401), REMOTE),
        ("forged", forged, REMOTE),
        (
            "201",
            status(201, Reply::result(WHO)),
            "authenticated HTTP 201; no retry performed",
        ),
        (
            "500",
            status(500, body("{}")),
            "authenticated HTTP 500; no retry performed",
        ),
        (
            "401",
            status(401, body("{}")),
            "authenticated HTTP 401; no retry performed",
        ),
        ("nested 65", Reply::result(&nested(65)), REMOTE),
        (
            "nested 65 outside",
            body(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"structuredContent":{WHO}}},"x":{}}}"#,
                arrays(64)
            )),
            REMOTE,
        ),
        (
            "negative zero",
            member("\"not_after\":5", "\"not_after\":-0"),
            REMOTE,
        ),
        (
            "surrogate",
            member("\"name\":\"n\"", "\"name\":\"\\ud800\""),
            REMOTE,
        ),
        (
            "not UTF-8",
            Reply::body(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"x\":\"\xff\"}".to_vec()),
            REMOTE,
        ),
        (
            "encoding",
            with(Reply::result(WHO), "Content-Encoding", "identity"),
            PROTOCOL,
        ),
        (
            "media",
            with(Reply::result(WHO), "Content-Type", "text/plain"),
            PROTOCOL,
        ),
        (
            "two types",
            {
                let mut reply = Reply::result(WHO);
                reply
                    .headers
                    .push(("Content-Type", "application/json".to_owned()));
                reply
            },
            PROTOCOL,
        ),
        (
            "no type",
            Reply {
                headers: Vec::new(),
                ..Reply::result(WHO)
            },
            PROTOCOL,
        ),
        (
            "version",
            with(Reply::result(WHO), "MCP-Protocol-Version", "2026-07-28"),
            PROTOCOL,
        ),
        (
            "two versions",
            with(
                with(Reply::result(WHO), "MCP-Protocol-Version", "2025-11-25"),
                "MCP-Protocol-Version",
                "2025-11-25",
            ),
            PROTOCOL,
        ),
        // A stream is judged like any other content type, after the signature.
        (
            "stream",
            with(Reply::result(WHO), "Content-Type", "text/event-stream"),
            PROTOCOL,
        ),
        (
            "stream 500",
            status(
                500,
                with(Reply::result(WHO), "Content-Type", "text/event-stream"),
            ),
            "authenticated HTTP 500; no retry performed",
        ),
        (
            "unsigned stream",
            with(unsigned(200), "Content-Type", "text/event-stream"),
            REMOTE,
        ),
        ("too large", huge, REMOTE),
        ("not JSON", body("no"), REMOTE),
        (
            "id 2",
            body(&format!(
                r#"{{"jsonrpc":"2.0","id":2,"result":{{"structuredContent":{WHO}}}}}"#
            )),
            REMOTE,
        ),
        (
            "id 1.0",
            body(&format!(
                r#"{{"jsonrpc":"2.0","id":1.0,"result":{{"structuredContent":{WHO}}}}}"#
            )),
            REMOTE,
        ),
        (
            "no version",
            body(&format!(
                r#"{{"id":1,"result":{{"structuredContent":{WHO}}}}}"#
            )),
            REMOTE,
        ),
        (
            "error",
            body(r#"{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"x"}}"#),
            REMOTE,
        ),
        (
            "both",
            body(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"error":null,"result":{{"structuredContent":{WHO}}}}}"#
            )),
            REMOTE,
        ),
        (
            "tool error",
            body(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"isError":true,"structuredContent":{WHO}}}}}"#
            )),
            REMOTE,
        ),
        (
            "null error flag",
            body(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"isError":null,"structuredContent":{WHO}}}}}"#
            )),
            REMOTE,
        ),
        (
            "no content",
            body(r#"{"jsonrpc":"2.0","id":1,"result":{}}"#),
            REMOTE,
        ),
        (
            "duplicate",
            member("\"not_after\":5", "\"not_after\":5,\"x\":{\"a\":1,\"a\":2}"),
            REMOTE,
        ),
        ("missing", member(",\"not_after\":5", ""), REMOTE),
        ("type", member("\"admin\":true", "\"admin\":1"), REMOTE),
        (
            "null name",
            member("\"name\":\"n\"", "\"name\":null"),
            REMOTE,
        ),
        (
            "fraction",
            member("\"not_after\":5", "\"not_after\":5.0"),
            REMOTE,
        ),
    ];
    for (name, reply, expected) in cases {
        let outcome = ask(&world, &config, reply);
        assert_eq!(
            (outcome.status, outcome.out.as_str(), outcome.err.as_str()),
            (1, "", format!("jack: {expected}\n").as_str()),
            "{name}"
        );
    }
}

fn arrays(levels: usize) -> String {
    "[".repeat(levels) + &"]".repeat(levels)
}

/// The `whoami` content with the whole answer `levels` deep: the outer object,
/// `result` and `structuredContent` are the first three.
fn nested(levels: usize) -> String {
    WHO.replace('{', &format!(r#"{{"deep":{},"#, arrays(levels - 3)))
}

#[test]
fn nesting_up_to_64_levels_is_accepted() {
    let world = World::new();
    let config = world.config("admin.json", "admin.seed");
    let out = ask(&world, &config, Reply::result(&nested(64))).ok();
    assert_eq!(out, format!("{WHO}\n"));
}

#[test]
fn a_redirect_is_remote_signed_or_not() {
    let world = World::new();
    let config = world.config("admin.json", "admin.seed");
    for status in [301, 302, 303, 307, 308] {
        for signed in [true, false] {
            let reply = Reply {
                status,
                signed,
                ..with(Reply::result(WHO), "Location", "http://127.0.0.1:1/")
            };
            ask(&world, &config, reply).fails(REMOTE);
        }
    }
}

#[test]
fn answers_must_repeat_what_was_named() {
    let world = World::new();
    let config = world.config("admin.json", "admin.seed");
    let named = encode_b64url(&[1; 32]);
    let other = encode_b64url(&[2; 32]);
    let entry = |kid: &str, admin: bool| {
        Reply::result(&format!(
            r#"{{"kid":"{kid}","public_key":"p","name":"n","admin":{admin},"not_before":null,"not_after":null,"invite_id":"{kid}"}}"#
        ))
    };
    let public = world.files.path("admin.public");
    let commands: [(&[&str], Reply); 6] = [
        (
            &["user-get", "--config", &config, "--kid", &named],
            entry(&other, true),
        ),
        (
            &["user-revoke", "--config", &config, "--kid", &named],
            entry(&other, true),
        ),
        (
            &[
                "user-set-admin",
                "--config",
                &config,
                "--kid",
                &named,
                "--admin",
                "true",
            ],
            entry(&named, false),
        ),
        (
            &[
                "user-set-admin",
                "--config",
                &config,
                "--kid",
                &named,
                "--admin",
                "true",
            ],
            entry(&other, true),
        ),
        (
            &["invite-revoke", "--config", &config, "--invite-id", &named],
            entry(&other, true),
        ),
        (
            &[
                "user-create",
                "--config",
                &config,
                "--public",
                &public,
                "--name",
                "n",
                "--admin",
                "true",
            ],
            entry(&other, true),
        ),
    ];
    for (args, reply) in commands {
        world.server.behave(Behaviour::Answer(reply));
        world.one(args).0.fails(REMOTE);
    }
    let new_key = world.files.path("new.seed");
    world.server.behave(Behaviour::Answer(entry(&other, true)));
    world
        .one(&[
            "key-rotate",
            "--config",
            &config,
            "--new-key-file",
            &new_key,
        ])
        .0
        .fails(REMOTE);
    assert_eq!(world.files.read("new.seed").len(), 32);
    // Lists need both arrays, whichever is printed.
    world
        .server
        .behave(Behaviour::Answer(Reply::result(r#"{"invites":[]}"#)));
    for command in ["invite-list", "invite-list-used"] {
        world.one(&[command, "--config", &config]).0.fails(REMOTE);
    }

    // The invite id of the answer must be that of the code.
    let code = encode_b64url(&[3; 32]);
    let id = mcp_jack::signing::invite_id(&code).unwrap();
    for (index, answer) in [
        format!(r#"{{"invite_id":"{other}","code":"{code}","expires_at":9}}"#),
        format!(r#"{{"invite_id":"{id}","code":"short","expires_at":9}}"#),
        format!(r#"{{"invite_id":"{id}","expires_at":9}}"#),
    ]
    .iter()
    .enumerate()
    {
        let name = format!("invite-{index}");
        let file = world.files.path(&name);
        world
            .server
            .behave(Behaviour::Answer(Reply::result(answer)));
        let (outcome, _) = world.one(&[
            "invite-create",
            "--config",
            &config,
            "--invite-file",
            &file,
            "--admin",
            "false",
        ]);
        assert!(!outcome.err.contains(&code));
        outcome.fails(REMOTE);
        assert_eq!(world.files.read(&name), b"", "the reservation stays empty");
    }
}

#[test]
fn enroll_answers() {
    let world = World::new();
    let config = world.config("admin.json", "admin.seed");
    let invite = world.files.path("bootstrap.invite");
    let args = [
        "enroll",
        "--config",
        &config,
        "--invite-file",
        &invite,
        "--name",
        "admin",
    ];
    let kid = world.key("admin.seed").kid().to_owned();
    let unsigned = Reply {
        status: 401,
        signed: false,
        ..Reply::body("{}")
    };
    let signed = Reply {
        status: 401,
        ..Reply::body("{}")
    };
    for (reply, expected) in [
        (unsigned, ENROLL_401),
        (signed, ENROLL_401),
        (
            Reply::result(&format!(r#"{{"kid":"{kid}","name":"other"}}"#)),
            REMOTE,
        ),
        (Reply::result(r#"{"kid":"other","name":"admin"}"#), REMOTE),
    ] {
        world.server.behave(Behaviour::Answer(reply));
        world.one(&args).0.fails(expected);
    }
}
