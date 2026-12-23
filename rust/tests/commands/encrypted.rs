//! The client setting of the commands (spec 07 section 6).

use mcp_jack::encryption::Encryption;

use super::remote::World;
use super::*;

/// `whoami` with the given setting against a server with the given one.
fn whoami(client: &str, server: Encryption) -> (Outcome, Vec<Vec<u8>>) {
    let mut world = World::new();
    world.enroll();
    world.server.restart_encrypted(server);
    let mut document = world.document("admin.seed", "raw-seed");
    document["encryption"] = client.into();
    let config = world.files.write("enc.json", document.to_string());
    let before = world.server.count();
    let outcome = run(&["whoami", "--config", &config]);
    let sent = world.server.seen().split_off(before);
    (outcome, sent.into_iter().map(|seen| seen.body).collect())
}

#[test]
fn a_command_opens_a_session_and_sends_one_request_in_it() {
    for client in ["optional", "required"] {
        let (outcome, sent) = whoami(client, Encryption::Required);
        assert!(outcome.ok().contains("admin"));
        assert_eq!(sent.len(), 2, "{client}");
        assert!(sent[1].starts_with(b"JKE1"), "{client}");
    }
}

#[test]
fn an_optional_command_falls_back_and_a_required_one_does_not() {
    let (outcome, sent) = whoami("optional", Encryption::Off);
    assert!(outcome.ok().contains("admin"));
    assert_eq!(sent.len(), 2);
    assert!(!sent[1].starts_with(b"JKE1"));
    let (outcome, sent) = whoami("required", Encryption::Off);
    outcome.fails(REMOTE);
    assert_eq!(sent.len(), 1, "the command's own request is not sent");
}

#[test]
fn a_command_without_the_setting_is_refused_by_a_required_server() {
    let (outcome, sent) = whoami("off", Encryption::Required);
    assert_eq!(outcome.status, 1);
    assert_eq!(sent.len(), 1);
}
