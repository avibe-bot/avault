use super::*;
use crate::{AgentMasterSource, Engine, MasterKey, B64};
use avault_store::BootInstant;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicU64, Ordering},
        Barrier,
    },
    thread,
    time::Instant,
};

const ID: &str = "00112233445566778899aabbccddeeff";
const VAULT: &str = "abcdefghijklmnopqrstuvwxyz";
const ITEM: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaa";
const TOKEN: &[u8] = b"ops_synthetic_only";
const MASTER: [u8; 32] = [123; 32];

fn rpc(agent: &AgentShared, v: Value) -> Value {
    let frame = crate::handle_agent_frame(&serde_json::to_vec(&v).unwrap(), agent, None);
    let text = std::str::from_utf8(&frame).unwrap();
    for bad in [
        "ops_synthetic_only",
        "synthetic-field",
        "helper-diagnostic-not-for-user",
        "c3ludGhldGljLWZpZWxk",
    ] {
        assert!(!text.contains(bad));
    }
    serde_json::from_slice(&frame).unwrap()
}
fn env() -> Value {
    json!(SourceEnvelope::seal(&MASTER, ID, VAULT, TOKEN).unwrap())
}
fn input(env: &Value, field: &str) -> Value {
    json!({"tier":"source","source_envelope":env,"item_id":ITEM,"field_id":field,"name":"LOGIN"})
}
fn run(env: &Value, field: &str) -> Value {
    let mut s = input(env, field);
    s["env"] = json!("LOGIN");
    json!({"type":"deliver.run","command":["/bin/sh","-c","test \"$LOGIN\" = synthetic-field"],"secrets":[s]})
}
fn status(env: &Value, probe: bool) -> Value {
    json!({"type":"source.status","envelope":env,"probe":probe})
}
fn make_agent() -> AgentShared {
    AgentShared::new(
        avault_core::generate_blind_box_keypair(),
        AgentMasterSource::Unlocked(Arc::new(MasterKey::from_bytes(&MASTER).unwrap())),
        Duration::from_secs(1),
    )
}
fn fake(root: &Path, seconds: Arc<AtomicU64>) -> AgentShared {
    let mut agent = make_agent();
    let start = BootInstant::now();
    agent.sources.clock =
        Box::new(move || start + Duration::from_secs(seconds.load(Ordering::SeqCst)));
    let dir = root.to_owned();
    fs::write(root.join("mode"), "").unwrap();
    fs::write(root.join("version"), "1").unwrap();
    agent.sources.launcher.fake = Some(Arc::new(move || {
        let mut cmd = Command::new("/usr/bin/python3");
        cmd.arg("-IBS")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/fake_op.py"
            ))
            .arg(&dir);
        cmd
    }));
    agent
}
fn wait_for(check: impl Fn() -> bool) {
    let start = Instant::now();
    while !check() {
        assert!(
            start.elapsed() < Duration::from_secs(6),
            "deadline waiting for test peer"
        );
        thread::sleep(Duration::from_millis(10));
    }
}
fn count(root: &Path, word: &str) -> usize {
    fs::read_to_string(root.join("trace"))
        .unwrap_or_default()
        .lines()
        .filter(|line| *line == word)
        .count()
}

#[test]
fn run_bridge() {
    let Ok(command) = std::env::var("TEST_RUN_COMMAND") else {
        return;
    };
    let mut args = vec!["--stdin-null".into(), "--".into()];
    args.extend(serde_json::from_str::<Vec<std::ffi::OsString>>(&command).unwrap());
    crate::agent_run_helper_cmd(&args, &mut std::io::stdin().lock()).unwrap();
}

#[test]
fn source_connect_domain_choice_approval_metadata_and_status() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let agent = fake(root, Arc::default());
    let now = crate::current_unix_secs().unwrap();
    let nonce = [45; 16];
    let connect = |ctx: &BlindBoxContext, end: u64| json!({"type":"source.connect","source_id":ID,"approval":{"nonce":B64.encode(nonce),"expires_at_unix":end},"blind_box":avault_core::seal_blind_box(&agent.keypair.public_key_b64(),TOKEN,ctx).unwrap()});
    let valid = |end: u64| {
        connect(
            &BlindBoxContext::external_source_connect(ID, &nonce, end).unwrap(),
            end,
        )
    };
    for bad in [
        connect(&BlindBoxContext::seal(ID), now + 300),
        valid(now - 1),
        valid(now + 600),
    ] {
        assert_eq!(rpc(&agent, bad)["code"], "failed");
    }
    assert_eq!(count(root, "open"), 0);
    fs::write(root.join("mode"), "choose").unwrap();
    let mut request = valid(now + 300);
    let choice = rpc(&agent, request.clone());
    assert_eq!(choice["code"], "choose_vault");
    assert_eq!(choice["vaults"][0]["id"], VAULT);
    assert!(choice.get("result").is_none() && choice.get("envelope").is_none());
    request["vault_id"] = json!(VAULT);
    let connected = rpc(&agent, request.clone());
    assert_eq!(connected["requests"], 5);
    assert_eq!(connected["ok"], true);
    let env = &connected["result"]["envelope"];
    let entries = &connected["result"]["entries"];
    assert_eq!(entries[0]["hosts"], json!(["example.org"]));
    assert!(entries[0].get("fields").is_none());
    wait_for(|| count(root, "eof") == 2);
    let info = rpc(&agent, status(env, false));
    assert_eq!(info["requests"], 0);
    assert_eq!(info["result"]["held_values"], 0);
    assert_eq!(info["result"]["content_version"], 1);
    let list = rpc(&agent, json!({"type":"source.list","envelope":env}));
    assert_eq!(list["result"]["entries"], *entries);
    assert_eq!(count(root, "read") + count(root, "item"), 0);
    let item = rpc(
        &agent,
        json!({"type":"source.item","item_id":ITEM,"envelope":env}),
    );
    assert_eq!(item["result"]["fields"][0]["empty"], false);
    assert_eq!(
        rpc(&agent, json!({"type":"source.forget","source_id":ID}))["ok"],
        true
    );
    assert_eq!(rpc(&agent, request)["code"], "failed");
}

#[test]
fn source_forgetting_another_id_does_not_strand_a_pending_connection() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let agent = fake(root, Arc::default());
    let end = crate::current_unix_secs().unwrap() + 300;
    let ctx = BlindBoxContext::external_source_connect(ID, &[2; 16], end).unwrap();
    let request = json!({"type":"source.connect","source_id":ID,"approval":{"nonce":B64.encode([2;16]),"expires_at_unix":end},"blind_box":avault_core::seal_blind_box(&agent.keypair.public_key_b64(),TOKEN,&ctx).unwrap()});
    fs::write(root.join("mode"), "pause:open").unwrap();
    thread::scope(|scope| {
        let task = scope.spawn(|| rpc(&agent, request));
        wait_for(|| count(root, "paused") == 1);
        let forget = json!({"type":"source.forget","source_id":"b".repeat(32)});
        assert_eq!(rpc(&agent, forget)["ok"], true);
        fs::write(root.join("resume"), "").unwrap();
        assert_eq!(task.join().unwrap()["ok"], true);
        assert!(agent.sources.registry().unwrap().connecting.is_empty());
    });
}

#[test]
fn source_five_minute_sleep_version_invalidation_and_no_sliding_idle() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let secs = Arc::new(AtomicU64::new(0));
    let agent = fake(root, secs.clone());
    let env = env();
    let a = run(&env, "password");
    let b = run(&env, "username");
    assert_eq!(rpc(&agent, a.clone())["result"]["exit_code"], 0);
    assert_eq!(rpc(&agent, b.clone())["requests"], 2);
    let mut forged = env.clone();
    forged["ciphertext"] = json!("AAAA");
    assert_eq!(rpc(&agent, run(&forged, "password"))["code"], "cannot_open");
    secs.store(299, Ordering::SeqCst);
    assert_eq!(rpc(&agent, a.clone())["requests"], 0);
    secs.store(300, Ordering::SeqCst);
    fs::write(root.join("mode"), "version:limit").unwrap();
    let denied = rpc(&agent, a.clone());
    assert_eq!(denied["code"], "limit");
    assert_eq!(denied["retry_after_secs"], 9);
    assert_eq!(denied["requests"], 8);
    assert_eq!(count(root, "version"), 2);
    fs::write(root.join("mode"), "").unwrap();
    fs::write(root.join("version"), "2").unwrap();
    assert_eq!(rpc(&agent, a.clone())["requests"], 3);
    assert_eq!(rpc(&agent, status(&env, false))["result"]["held_values"], 1);
    assert_eq!(rpc(&agent, b)["requests"], 2);
    secs.store(1200, Ordering::SeqCst);
    agent.purge().unwrap();
    assert_eq!(rpc(&agent, status(&env, false))["result"]["held_values"], 0);
    wait_for(|| count(root, "eof") == 1);
    fs::write(root.join("mode"), "open:token_refused").unwrap();
    assert_eq!(rpc(&agent, a)["code"], "revoked");
}

#[test]
fn source_no_stale_handover_or_resurrection() {
    let dir = tempfile::tempdir().unwrap();
    let sec = Arc::new(AtomicU64::new(0));
    let agent = fake(dir.path(), sec.clone());
    let env = SourceEnvelope::seal(&MASTER, ID, VAULT, TOKEN).unwrap();
    let batch = agent
        .sources
        .batch(
            &agent.master,
            &mut Usage::default(),
            &env,
            &[(ITEM.into(), "password".into())],
        )
        .unwrap();
    sec.store(300, Ordering::SeqCst);
    assert_eq!(batch.check(&agent.sources), Err(Code::Unreachable));
    fs::write(dir.path().join("mode"), "version:vault_gone").unwrap();
    let env = json!(env);
    assert_eq!(rpc(&agent, status(&env, true))["code"], "vault_gone");
    assert_eq!(rpc(&agent, status(&env, false))["result"]["held_values"], 0);
    wait_for(|| count(dir.path(), "eof") == 1);
}

#[test]
fn source_single_flight_and_forget() {
    let dir = tempfile::tempdir().unwrap();
    let agent = fake(dir.path(), Arc::default());
    let env = env();
    let barrier = Barrier::new(10);
    thread::scope(|scope| {
        let handles: Vec<_> = (0..10)
            .map(|_| {
                scope.spawn(|| {
                    let input: SourceEnvelope = serde_json::from_value(env.clone()).unwrap();
                    barrier.wait();
                    let mut usage = Usage::default();
                    let batch = agent
                        .sources
                        .batch(
                            &agent.master,
                            &mut usage,
                            &input,
                            &[(ITEM.into(), "password".into())],
                        )
                        .unwrap();
                    assert!(batch.get(ITEM, "password").unwrap().as_slice() == b"synthetic-field");
                    usage.requests
                })
            })
            .collect();
        assert_eq!(
            handles.into_iter().map(|h| h.join().unwrap()).sum::<u64>(),
            5
        );
    });
    assert_eq!(count(dir.path(), "read"), 1);
    rpc(&agent, json!({"type":"source.forget","source_id":ID}));
    wait_for(|| count(dir.path(), "eof") == 1);
    assert_eq!(rpc(&agent, status(&env, false))["result"]["held_values"], 0);
}

#[test]
fn source_timeout_does_not_block_standard_delivery_or_grants() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = fake(dir.path(), Arc::default());
    let env = env();
    agent.sources.launcher.timeout = Some(Duration::from_secs(2));
    fs::write(dir.path().join("mode"), "hang:read").unwrap();
    thread::scope(|scope| {
        let work = scope.spawn(|| rpc(&agent, run(&env, "password")));
        wait_for(|| count(dir.path(), "read") == 1);
        let local = avault_core::seal(&MASTER, "LOCAL", b"ok").unwrap();
        let plain = rpc(
            &agent,
            json!({"type":"deliver.run","command":["/bin/sh","-c","test \"$LOCAL\" = ok"],"secrets":[{"env":"LOCAL","name":"LOCAL","envelope":local}]}),
        );
        assert_eq!(plain["result"]["exit_code"], 0);
        assert_eq!(
            rpc(&agent, json!({"type":"release","grant_id":"missing"}))["ok"],
            true
        );
        assert!(!work.is_finished());
        let err = work.join().unwrap();
        assert_eq!(err["code"], "unreachable");
        assert_eq!(err["requests"], 4);
    });
}

#[test]
fn source_inject_and_fetch_share_the_authenticated_field() {
    use std::io::{Read, Write};
    let dir = tempfile::tempdir().unwrap();
    let agent = fake(dir.path(), Arc::default());
    let env = env();
    let secret = input(&env, "password");
    let file = dir.path().join("explicit-output");
    let local = avault_core::seal(&MASTER, "LOCAL", b"ok").unwrap();
    let inject = json!({"type":"deliver.inject","format":"json","path":file,"secrets":[secret,{"name":"LOCAL","envelope":local}]});
    assert_eq!(rpc(&agent, inject)["result"]["ok"], true);
    let written: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    assert!(written == json!({"LOGIN":"synthetic-field","LOCAL":"ok"}));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            conn.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
        }
        assert!(String::from_utf8_lossy(&request)
            .to_lowercase()
            .contains("authorization: bearer synthetic-field"));
        conn.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nsynthetic-field",
        )
        .unwrap();
    });
    let fetch = json!({"type":"deliver.fetch","auth":secret,"request":{"method":"GET","url":url,"allowed_hosts":["127.0.0.1"]}});
    let reply = rpc(&agent, fetch);
    assert_eq!(reply["result"]["status"], 200);
    assert_eq!(reply["requests"], 0);
    server.join().unwrap();
    agent.begin_shutdown();
    wait_for(|| count(dir.path(), "eof") == 1);
}

#[test]
fn source_types_mixed_inputs_one_shot_and_sanitized_failure() {
    let dir = tempfile::tempdir().unwrap();
    let agent = fake(dir.path(), Arc::default());
    let env = env();
    let mut code = input(&env, "otp");
    code["type"] = json!("totp");
    let reply = rpc(&agent, code.clone());
    assert_eq!(reply["result"]["code"], "654321");
    code["field_id"] = json!("password");
    assert_eq!(rpc(&agent, code)["code"], "wrong_kind");
    assert_eq!(rpc(&agent, run(&env, "otp"))["code"], "wrong_kind");
    let request = run(&env, "password");
    let raw = serde_json::to_vec(&request["secrets"]).unwrap();
    let err = crate::deliver_run_cmd(
        &["--".into(), "/bin/true".into()],
        &crate::CliConfig {
            store: crate::StoreSelection::File,
        },
        &mut &raw[..],
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "agent_required");
    for bad in ["envelope", "extra"] {
        let mut mixed = request.clone();
        mixed["secrets"][0][bad] = json!(null);
        let err = rpc(&agent, mixed);
        assert_eq!(err["ok"], false);
        assert_eq!(err["requests"], 0);
    }
    let mut neither = request.clone();
    neither["secrets"][0]
        .as_object_mut()
        .unwrap()
        .remove("source_envelope");
    assert_eq!(rpc(&agent, neither)["ok"], false);
    fs::write(
        dir.path().join("mode"),
        "read:helper-diagnostic-not-for-user",
    )
    .unwrap();
    let error = rpc(&agent, request);
    assert_eq!(error["code"], "failed");
    assert_eq!(error["requests"], 7);
}

// A real agent process death, not Drop: a running exec child must not keep
// the fake's stdin open. The trace contains only op names and EOF markers.
#[test]
fn source_killed_parent_bridge() {
    let Some(root) = std::env::var_os("TEST_SOURCE_PARENT") else {
        return;
    };
    let root = PathBuf::from(root);
    let agent = fake(&root, Arc::default());
    let mut request = run(&env(), "password");
    request["command"]=json!(["/bin/sh","-c","test \"$LOGIN\" = synthetic-field || exit 1; : > \"$1/started\"; n=0; while test ! -f \"$1/stop\" && test \"$n\" -lt 100; do /bin/sleep 0.1; n=$((n+1)); done; : > \"$1/done\"","sh",root]);
    rpc(&agent, request);
}
#[test]
fn source_no_inherited_pipe_on_parent_death() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut parent = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "source::tests::source_killed_parent_bridge",
            "--nocapture",
        ])
        .env("TEST_SOURCE_PARENT", root)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(|| root.join("started").exists());
    assert_eq!(count(root, "eof"), 0);
    parent.kill().unwrap();
    parent.wait().unwrap();
    wait_for(|| count(root, "eof") == 1);
    fs::write(root.join("stop"), "").unwrap();
    wait_for(|| root.join("done").exists());
}

#[test]
fn source_unpinned_build_is_inert() {
    if option_env!("AVAULT_OP_HELPER_SHA256").is_some() {
        return;
    }
    let agent = make_agent();
    for op in ["connect", "list", "item", "status", "forget"] {
        let error = rpc(&agent, json!({"type":format!("source.{op}")}));
        assert_eq!(error["code"], "helper_unavailable");
        assert_eq!(error["requests"], 0);
    }
}
