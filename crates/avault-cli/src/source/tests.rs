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
const OTHER: &str = "zzzzzzzzzzzzzzzzzzzzzzzzzz";
const ITEM: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaa";
const TOKEN: &[u8] = b"ops_synthetic_only";
const MASTER: [u8; 32] = [123; 32];

fn rpc(agent: &AgentShared, v: Value) -> Value {
    let frame = crate::handle_agent_frame(&serde_json::to_vec(&v).unwrap(), agent, None);
    let text = std::str::from_utf8(&frame).unwrap();
    for bad in [
        "ops_synthetic_only",
        "ops_second_only",
        "second-field",
        "synthetic-field",
        "fake-crash-diagnostic",
        "helper-diagnostic-not-for-user",
        "c3ludGhldGljLWZpZWxk",
    ] {
        assert!(!text.contains(bad));
    }
    let response: Value = serde_json::from_slice(&frame).unwrap();
    if let Some(n) = response.get("requests") {
        let by_source = response["requests_by_source"].as_object().unwrap();
        assert!(by_source.keys().all(|id| valid_source(id)));
        assert_eq!(
            by_source
                .values()
                .map(|count| count.as_u64().unwrap())
                .sum::<u64>(),
            n.as_u64().unwrap()
        );
    }
    response
}
fn env() -> Value {
    json!(SourceEnvelope::seal(&MASTER, ID, &[VAULT.into(), OTHER.into()], TOKEN).unwrap())
}
fn input(env: &Value, field: &str) -> Value {
    json!({"tier":"source","source_envelope":env,"vault_id":VAULT,"item_id":ITEM,"field_id":field,"name":"LOGIN"})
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
fn source_connect_all_vaults_approval_metadata_and_status() {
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
    let request = valid(now + 300);
    let mut old = request.clone();
    old["vault_id"] = json!(VAULT);
    assert_eq!(rpc(&agent, old)["code"], "failed");
    for code in ["too_many_vaults", "vault_gone", "token_refused"] {
        fs::write(root.join("mode"), format!("open:{code}")).unwrap();
        let denied = rpc(&agent, request.clone());
        assert_eq!(denied["code"], code);
        assert_eq!(denied["requests"], 4);
        assert!(denied.get("result").is_none());
    }
    // Expiry before the first reply requires replacing exactly the pending
    // child, not dropping the connection or consuming approval a second time.
    fs::write(root.join("mode"), "exit-once:open").unwrap();
    let connected = rpc(&agent, request.clone());
    assert!(root.join("exited").exists());
    assert!(agent.sources.registry().unwrap().connecting.is_empty());
    assert_eq!(count(root, "discover"), 1);
    assert_eq!(connected["requests"], 8);
    assert_eq!(connected["ok"], true);
    let env = &connected["result"]["envelope"];
    assert_eq!(env["vaults"], json!([VAULT, OTHER]));
    assert!(connected["result"].get("entries").is_none());
    assert_eq!(connected["result"]["vaults"][1]["content_version"], 7);
    assert_eq!(count(root, "eof"), 0);
    let info = rpc(&agent, status(env, false));
    assert_eq!(info["requests"], 0);
    assert_eq!(info["result"]["vaults"][0]["held_values"], 0);
    assert_eq!(info["result"]["vaults"][0]["content_version"], 1);
    let list = rpc(
        &agent,
        json!({"type":"source.list","vault_id":VAULT,"envelope":env}),
    );
    assert_eq!(list["requests"], 2);
    assert_eq!(list["result"]["title"], "Example");
    let entries = &list["result"]["entries"];
    assert_eq!(entries[0]["hosts"], json!(["example.org"]));
    assert!(entries[0].get("fields").is_none());
    assert_eq!(count(root, "read") + count(root, "item"), 0);
    let item = rpc(
        &agent,
        json!({"type":"source.item","vault_id":VAULT,"item_id":ITEM,"envelope":env}),
    );
    assert_eq!(item["result"]["fields"][0]["empty"], false);
    assert_eq!(count(root, "bound"), 0);
    assert_eq!(count(root, "discover"), 1);
    assert_eq!(
        rpc(&agent, json!({"type":"source.forget","source_id":ID}))["ok"],
        true
    );
    wait_for(|| count(root, "eof") == 1);
    assert_eq!(rpc(&agent, request)["code"], "failed");
}

#[test]
fn source_noncanonical_vaults_never_reach_a_key_or_helper() {
    let dir = tempfile::tempdir().unwrap();
    let mut agent = fake(dir.path(), Arc::default());
    agent.master.source = AgentMasterSource::Store(Box::new(|_| panic!("unexpected key load")));
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../tests/vectors/external_source.json"
    ))
    .unwrap();
    for case in ["reject_unsorted", "reject_duplicate", "reject_empty"] {
        let env = &vectors[case]["envelope"];
        for req in [status(env, true), run(env, "password")] {
            let denied = rpc(&agent, req);
            assert_eq!(denied["code"], "failed", "{case}");
            assert_eq!(denied["requests"], 0);
        }
    }
    assert!(agent.sources.registry().unwrap().slots.is_empty());
    assert_eq!(count(dir.path(), "open"), 0);
}

#[test]
fn source_reopened_helper_cannot_enlarge_the_bound_set() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let agent = fake(root, Arc::default());
    let env = env();
    fs::write(root.join("mode"), "extra:open").unwrap();
    let denied = rpc(&agent, run(&env, "password"));
    assert_eq!(denied["code"], "failed");
    assert_eq!(denied["requests"], 8);
    assert_eq!(count(root, "bound"), 1);
    assert_eq!(count(root, "read"), 0);
    wait_for(|| count(root, "eof") == 1);
    fs::write(root.join("mode"), "extra:version").unwrap();
    assert_eq!(rpc(&agent, run(&env, "password"))["requests"], 9);
    assert_eq!(rpc(&agent, status(&env, true))["code"], "failed");
    wait_for(|| count(root, "eof") == 2);
    let info = rpc(&agent, status(&env, false));
    let vaults = info["result"]["vaults"].as_array().unwrap();
    assert_eq!(vaults.len(), 2);
    for v in vaults {
        assert_eq!(v["held_values"], 0);
        assert!(v["content_version"].is_null());
    }
    assert_eq!(count(root, "discover"), 0);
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
    assert_eq!(rpc(&agent, b.clone())["requests"], 1);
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
    assert_eq!(denied["statuses"], json!([403, 429]));
    assert_eq!(denied["requests"], 4);
    assert_eq!(count(root, "version"), 1);
    fs::write(root.join("mode"), "").unwrap();
    fs::write(root.join("version"), "2").unwrap();
    assert_eq!(rpc(&agent, a.clone())["requests"], 2);
    assert_eq!(
        rpc(&agent, status(&env, false))["result"]["vaults"][0]["held_values"],
        1
    );
    assert_eq!(rpc(&agent, b)["requests"], 1);
    secs.store(1200, Ordering::SeqCst);
    agent.purge().unwrap();
    assert_eq!(
        rpc(&agent, status(&env, false))["result"]["vaults"][0]["held_values"],
        0
    );
    assert_eq!(count(root, "eof"), 0);
    secs.store(3900, Ordering::SeqCst);
    agent.purge().unwrap();
    wait_for(|| count(root, "eof") == 1);
    fs::write(root.join("mode"), "open:token_refused").unwrap();
    assert_eq!(rpc(&agent, a)["code"], "revoked");
}

#[test]
fn source_proofs_span_all_vaults_but_invalidation_is_local() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let secs = Arc::new(AtomicU64::new(0));
    let agent = fake(root, secs.clone());
    let env = env();
    let a = run(&env, "password");
    let mut b = a.clone();
    b["secrets"][0]["vault_id"] = json!(OTHER);
    assert_eq!(rpc(&agent, a.clone())["requests"], 9);
    secs.store(100, Ordering::SeqCst);
    assert_eq!(rpc(&agent, b.clone())["requests"], 1);
    secs.store(300, Ordering::SeqCst);
    fs::write(root.join("version"), "2").unwrap();
    assert_eq!(rpc(&agent, b.clone())["requests"], 1);
    assert_eq!(rpc(&agent, a.clone())["requests"], 1);
    let info = rpc(&agent, status(&env, false));
    for index in 0..2 {
        assert_eq!(info["result"]["vaults"][index]["proof_age_secs"], 0);
        assert_eq!(info["result"]["vaults"][index]["held_values"], 1);
    }
    fs::write(root.join("mode"), "gone").unwrap();
    secs.store(600, Ordering::SeqCst);
    assert_eq!(rpc(&agent, a.clone())["code"], "vault_gone");
    assert_eq!(rpc(&agent, b.clone())["requests"], 0);
    let info = rpc(&agent, status(&env, false));
    assert_eq!(info["result"]["vaults"][0]["held_values"], 0);
    assert_eq!(info["result"]["vaults"][1]["held_values"], 1);
    assert_eq!(
        info["result"]["vaults"][0],
        json!({"id":VAULT,"gone":true,"content_version":null,"proof_age_secs":null,"held_values":0})
    );
    assert_eq!(info["result"]["vaults"][1]["id"], OTHER);
    assert_eq!(info["result"]["vaults"][1]["gone"], false);
    assert_eq!(count(root, "version"), 2);
    let probed = rpc(&agent, status(&env, true));
    assert_eq!(probed["requests"], 1);
    assert_eq!(probed["result"]["vaults"], info["result"]["vaults"]);
    fs::write(root.join("mode"), "").unwrap();
    let returned = rpc(&agent, status(&env, true));
    assert_eq!(returned["result"]["vaults"][0]["gone"], false);
    assert_eq!(returned["result"]["vaults"][0]["held_values"], 0);
    assert_eq!(count(root, "open"), 1);
    fs::write(root.join("mode"), "version:revoked").unwrap();
    assert_eq!(rpc(&agent, status(&env, true))["code"], "revoked");
    let info = rpc(&agent, status(&env, false));
    assert_eq!(info["result"]["vaults"][1]["held_values"], 0);
    assert_eq!(info["result"]["last_code"], "revoked");
    wait_for(|| count(root, "ended") == 1);
}

#[test]
fn source_named_operations_never_refresh_or_forget_another_vault() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let secs = Arc::new(AtomicU64::new(0));
    let agent = fake(root, secs.clone());
    let env = env();
    let a = run(&env, "password");
    let mut b = a.clone();
    b["secrets"][0]["vault_id"] = json!(OTHER);
    assert_eq!(rpc(&agent, b.clone())["requests"], 9);
    let list = json!({"type":"source.list","vault_id":VAULT,"envelope":env});
    let item = json!({"type":"source.item","vault_id":VAULT,"envelope":env,"item_id":ITEM});
    for (at, req) in [(50, a.clone()), (100, list.clone()), (150, item)] {
        secs.store(at, Ordering::SeqCst);
        assert_eq!(rpc(&agent, req)["ok"], true);
        let info = rpc(&agent, status(&env, false));
        assert_eq!(info["result"]["vaults"][0]["proof_age_secs"], at % 100);
        assert_eq!(info["result"]["vaults"][1]["proof_age_secs"], at);
    }
    fs::write(root.join("mode"), "gone").unwrap();
    assert_eq!(rpc(&agent, list)["code"], "vault_gone");
    for _ in 0..3 {
        let denied = rpc(&agent, a.clone());
        assert_eq!(denied["code"], "vault_gone");
        assert_eq!(denied["requests"], 0);
    }
    assert_eq!(rpc(&agent, b.clone())["requests"], 0);
    secs.store(300, Ordering::SeqCst);
    assert_eq!(rpc(&agent, b)["requests"], 1);
    assert_eq!(count(root, "bound"), 1);
    assert_eq!(count(root, "read"), 2);
}

#[test]
fn source_equal_versions_using_a_every_minute_cannot_extend_b() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let secs = Arc::new(AtomicU64::new(0));
    let agent = fake(root, secs.clone());
    fs::write(root.join("version"), "7").unwrap();
    let env = env();
    let a = run(&env, "password");
    let mut b = a.clone();
    b["secrets"][0]["vault_id"] = json!(OTHER);
    assert_eq!(rpc(&agent, b.clone())["result"]["exit_code"], 0);
    assert_eq!(rpc(&agent, a.clone())["result"]["exit_code"], 0);
    fs::write(root.join("other_version"), "8").unwrap();
    for minute in 1..=5 {
        secs.store(minute * 60, Ordering::SeqCst);
        assert_eq!(rpc(&agent, a.clone())["result"]["exit_code"], 0);
    }
    assert_eq!(count(root, "version"), 1);
    assert_eq!(count(root, "read"), 2);
    b["command"] = json!(["/bin/sh", "-c", "test \"$LOGIN\" = changed"]);
    let reply = rpc(&agent, b);
    assert_eq!(reply["result"]["exit_code"], 0);
    assert_eq!(reply["requests"], 1);
    assert_eq!(count(root, "read"), 3);
}

#[test]
fn source_echoed_versions_do_not_renew_the_proof() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let secs = Arc::new(AtomicU64::new(0));
    let agent = fake(root, secs.clone());
    let env = env();
    for minute in 0..=6 {
        secs.store(minute * 60, Ordering::SeqCst);
        let reply = rpc(&agent, run(&env, &format!("field_{minute}")));
        assert_eq!(reply["result"]["exit_code"], 0);
        assert_eq!(count(root, "version"), usize::from(minute >= 5));
        let info = rpc(&agent, status(&env, false));
        assert_eq!(
            info["result"]["vaults"][0]["proof_age_secs"],
            minute * 60 % 300
        );
    }
    assert_eq!(count(root, "proven"), 7);
    assert_eq!(count(root, "open"), 1);
}

#[test]
fn source_changed_number_requires_independent_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let secs = Arc::new(AtomicU64::new(0));
    let agent = fake(root, secs.clone());
    let env = env();
    assert_eq!(rpc(&agent, run(&env, "password"))["requests"], 9);
    secs.store(60, Ordering::SeqCst);
    fs::write(root.join("mode"), "mismatch").unwrap();
    let reply = rpc(&agent, run(&env, "username"));
    assert_eq!(reply["result"]["exit_code"], 0);
    assert_eq!(reply["requests"], 3); // discard, prove, read again
    assert_eq!(count(root, "version"), 1);
    let info = rpc(&agent, status(&env, false));
    assert_eq!(info["result"]["vaults"][0]["held_values"], 1);
    assert_eq!(info["result"]["vaults"][0]["content_version"], 1);
    secs.store(90, Ordering::SeqCst);
    fs::write(root.join("version"), "3").unwrap();
    fs::write(root.join("mode"), "higher").unwrap();
    assert_eq!(rpc(&agent, run(&env, "password"))["requests"], 2);
    let info = rpc(&agent, status(&env, false));
    assert_eq!(info["result"]["vaults"][0]["held_values"], 1);
    assert_eq!(info["result"]["vaults"][0]["content_version"], 3);
    assert_eq!(info["result"]["vaults"][0]["proof_age_secs"], 0);
    assert_eq!(info["result"]["vaults"][1]["proof_age_secs"], 30);
    assert_eq!(count(root, "version"), 1);
}

#[test]
fn source_helper_expires_after_sleep_or_twelve_hours_even_with_activity() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let secs = Arc::new(AtomicU64::new(0));
    let agent = fake(root, secs.clone());
    let env = env();
    assert_eq!(rpc(&agent, status(&env, true))["requests"], 8);
    secs.store(3599, Ordering::SeqCst);
    agent.purge().unwrap();
    assert_eq!(count(root, "eof"), 0);
    secs.store(3600, Ordering::SeqCst);
    assert_eq!(rpc(&agent, status(&env, true))["requests"], 8); // no purge after waking
    wait_for(|| count(root, "eof") == 1);
    for n in 1..24 {
        secs.store(3600 + 1800 * n, Ordering::SeqCst);
        assert_eq!(rpc(&agent, status(&env, true))["requests"], 1);
    }
    secs.store(3600 + 12 * 3600, Ordering::SeqCst);
    assert_eq!(rpc(&agent, status(&env, true))["requests"], 8);
    wait_for(|| count(root, "eof") == 2);
    assert_eq!(count(root, "bound"), 3);
    assert_eq!(count(root, "version"), 23);
}

const SECOND_ID: &str = "22112233445566778899aabbccddeeff";
fn two_accounts(env: &Value) -> Value {
    let second = json!(SourceEnvelope::seal(
        &MASTER,
        SECOND_ID,
        &[VAULT.into(), OTHER.into()],
        b"ops_second_only"
    )
    .unwrap());
    let mut request = run(env, "password");
    let mut other = input(&second, "password");
    other["name"] = json!("WORK");
    other["env"] = json!("WORK");
    request["secrets"].as_array_mut().unwrap().insert(0, other);
    request["command"] = json!([
        "/bin/sh",
        "-c",
        "test \"$LOGIN\" = synthetic-field && test \"$WORK\" = second-field"
    ]);
    request
}

#[test]
fn source_several_accounts_are_isolated_and_metered_even_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let agent = fake(root, Arc::default());
    let env = env();
    let request = two_accounts(&env);
    let mut conflict = request.clone();
    conflict["secrets"][0]["source_envelope"]["source"] = json!(ID);
    assert_eq!(rpc(&agent, conflict)["requests"], 0);
    assert_eq!(count(root, "open"), 0);
    fs::write(root.join("mode"), "second:limit").unwrap();
    let denied = rpc(&agent, request.clone());
    assert_eq!(denied["code"], "limit");
    assert_eq!(denied["requests_by_source"], json!({(ID):9,(SECOND_ID):9}));
    assert!(denied.get("result").is_none());
    fs::write(root.join("mode"), "").unwrap();
    let success = rpc(&agent, request.clone());
    assert_eq!(success["result"]["exit_code"], 0);
    assert_eq!(success["requests_by_source"], json!({(ID):0,(SECOND_ID):1}));
    assert_eq!(
        rpc(&agent, request)["requests_by_source"],
        json!({(ID):0,(SECOND_ID):0})
    );
    assert_eq!(count(root, "open"), 2);
}

#[test]
fn source_slow_second_account_requires_rechecking_the_first_before_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let secs = Arc::new(AtomicU64::new(0));
    let agent = fake(root, secs.clone());
    let env = env();
    assert_eq!(rpc(&agent, run(&env, "password"))["requests"], 9);
    secs.store(250, Ordering::SeqCst);
    fs::write(root.join("mode"), "second:pause").unwrap();
    thread::scope(|scope| {
        let task = scope.spawn(|| rpc(&agent, two_accounts(&env)));
        wait_for(|| count(root, "paused") == 1);
        secs.store(300, Ordering::SeqCst);
        fs::write(root.join("resume"), "").unwrap();
        let reply = task.join().unwrap();
        assert_eq!(reply["result"]["exit_code"], 0);
        assert_eq!(reply["requests_by_source"], json!({(ID):1,(SECOND_ID):9}));
        assert_eq!(count(root, "version"), 1);
        assert_eq!(count(root, "read"), 2);
    });
}

#[test]
fn source_unbound_vault_rejected_before_any_io() {
    let dir = tempfile::tempdir().unwrap();
    let agent = fake(dir.path(), Arc::default());
    let env = env();
    let bad = "b".repeat(26);
    let mut run = run(&env, "password");
    run["secrets"][0]["vault_id"] = json!(bad);
    let mut totp = input(&env, "otp");
    totp["vault_id"] = json!(bad);
    totp["type"] = json!("totp");
    let mut auth = input(&env, "password");
    auth["vault_id"] = json!(bad);
    for req in [
        run,
        totp,
        json!({"type":"deliver.fetch","auth":auth,"request":{"method":"GET","url":"http://127.0.0.1/","allowed_hosts":["127.0.0.1"]}}),
        json!({"type":"source.item","envelope":env,"vault_id":bad,"item_id":ITEM}),
        json!({"type":"source.list","envelope":env,"vault_id":bad}),
    ] {
        let reply = rpc(&agent, req);
        assert_eq!(reply["code"], "wrong_kind");
        assert_eq!(reply["requests"], 0);
    }
    for req in [
        json!({"type":"source.item","envelope":env,"item_id":ITEM}),
        json!({"type":"source.list","envelope":env}),
    ] {
        assert_eq!(rpc(&agent, req)["code"], "failed");
    }
    assert_eq!(count(dir.path(), "open"), 0);
}

#[test]
fn source_sleep_during_read_does_not_rebase_the_proof() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let secs = Arc::new(AtomicU64::new(0));
    let agent = fake(root, secs.clone());
    let env = env();
    assert_eq!(rpc(&agent, run(&env, "other"))["requests"], 9);
    secs.store(299, Ordering::SeqCst);
    fs::write(root.join("mode"), "pause:read").unwrap();
    thread::scope(|scope| {
        let task = scope.spawn(|| rpc(&agent, run(&env, "password")));
        wait_for(|| count(root, "paused") == 1);
        secs.store(300, Ordering::SeqCst);
        fs::write(root.join("version"), "2").unwrap();
        fs::write(root.join("resume"), "").unwrap();
        let reply = task.join().unwrap();
        assert_eq!(reply["result"]["exit_code"], 0);
        assert_eq!(reply["requests"], 3); // expired read, version, new read
        assert_eq!(count(root, "version"), 1);
        assert_eq!(count(root, "read"), 3);
        let info = rpc(&agent, status(&env, false));
        let vault = &info["result"]["vaults"][0];
        assert_eq!(vault["content_version"], 2);
        assert_eq!(vault["held_values"], 1);
    });
}

#[test]
fn source_no_stale_handover_or_resurrection() {
    let dir = tempfile::tempdir().unwrap();
    let sec = Arc::new(AtomicU64::new(0));
    let agent = fake(dir.path(), sec.clone());
    let env = SourceEnvelope::seal(&MASTER, ID, &[VAULT.into(), OTHER.into()], TOKEN).unwrap();
    let batch = agent
        .sources
        .batch(
            &agent.master,
            &mut Usage::default(),
            &env,
            &[(VAULT.into(), ITEM.into(), "password".into())],
        )
        .unwrap();
    sec.store(300, Ordering::SeqCst);
    let batches = BTreeMap::from([(ID.to_owned(), batch)]);
    assert_eq!(
        Batch::check_all(&agent.sources, &batches),
        Err(Code::Unreachable)
    );
    fs::write(dir.path().join("mode"), "version:vault_gone").unwrap();
    let env = json!(env);
    for probe in [true, false] {
        let info = rpc(&agent, status(&env, probe));
        assert_eq!(info["result"]["last_code"], "vault_gone");
        for (index, id) in [VAULT, OTHER].iter().enumerate() {
            assert_eq!(
                info["result"]["vaults"][index],
                json!({"id":id,"gone":true,"held_values":0,"content_version":null,"proof_age_secs":null})
            );
        }
    }
    wait_for(|| count(dir.path(), "ended") == 1);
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
                            &[(VAULT.into(), ITEM.into(), "password".into())],
                        )
                        .unwrap();
                    assert!(
                        batch.get(VAULT, ITEM, "password").unwrap().as_slice()
                            == b"synthetic-field"
                    );
                    usage.requests()
                })
            })
            .collect();
        assert_eq!(
            handles.into_iter().map(|h| h.join().unwrap()).sum::<u64>(),
            9
        );
    });
    assert_eq!(count(dir.path(), "read"), 1);
    rpc(&agent, json!({"type":"source.forget","source_id":ID}));
    wait_for(|| count(dir.path(), "eof") == 1);
    assert_eq!(
        rpc(&agent, status(&env, false))["result"]["vaults"][0]["held_values"],
        0
    );
}

fn wait_for_queue(agent: &AgentShared, n: usize) {
    wait_for(|| {
        agent
            .sources
            .registry()
            .unwrap()
            .slots
            .get(ID)
            .is_some_and(|s| s.waiters() == n)
    });
}

#[test]
fn source_six_callers_share_one_silent_open_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mut agent = fake(root, Arc::default());
    agent.sources.launcher.timeout = Some(Duration::from_secs(2));
    let env = env();
    fs::write(root.join("mode"), "hang:open").unwrap();
    thread::scope(|scope| {
        let first = scope.spawn(|| rpc(&agent, run(&env, "password")));
        wait_for(|| count(root, "open") == 1);
        let waiting: Vec<_> = (0..5)
            .map(|_| scope.spawn(|| rpc(&agent, run(&env, "password"))))
            .collect();
        wait_for_queue(&agent, 5);
        let reply = first.join().unwrap();
        assert_eq!(reply["code"], "unreachable");
        assert_eq!(reply["requests"], 1);
        for waiter in waiting {
            let reply = waiter.join().unwrap();
            assert_eq!(reply["code"], "unreachable");
            assert_eq!(reply["requests_by_source"], json!({(ID):0}));
        }
    });
    assert_eq!(count(root, "open"), 1);
}

#[test]
fn source_waiters_share_account_errors_not_the_charge_or_a_negative_cache() {
    for (mode, code, elapsed, opens) in [
        ("open:limit", "limit", 0, 1),
        ("open:token_refused", "revoked", 0, 1),
        ("open:unreachable", "unreachable", 0, 2),
        ("open:unreachable", "unreachable", 20, 1),
        ("exit:open", "failed", 0, 2),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let secs = Arc::new(AtomicU64::new(0));
        let agent = fake(root, secs.clone());
        let env = env();
        fs::write(root.join("mode"), "pause:open").unwrap();
        thread::scope(|scope| {
            let first = scope.spawn(|| rpc(&agent, run(&env, "password")));
            wait_for(|| count(root, "paused") == 1);
            let waiter = scope.spawn(|| rpc(&agent, run(&env, "other")));
            wait_for_queue(&agent, 1);
            secs.store(elapsed, Ordering::SeqCst);
            fs::write(root.join("mode"), mode).unwrap();
            fs::write(root.join("resume"), "").unwrap();
            let first = first.join().unwrap();
            let waiter = waiter.join().unwrap();
            assert_eq!(count(root, "open"), opens, "{mode}");
            assert_eq!(first["code"], code);
            assert_eq!(waiter["code"], code);
            assert_eq!(waiter["error"], code);
            assert_eq!(waiter["requests"], 0);
            assert_eq!(waiter["statuses"], first["statuses"]);
            if code == "limit" {
                assert_eq!(first["requests"], 4);
                assert_eq!(waiter["statuses"], json!([403, 429]));
                assert_eq!(waiter["retry_after_secs"], 9);
            }
        });
        fs::write(root.join("mode"), "").unwrap();
        assert_eq!(rpc(&agent, run(&env, "password"))["result"]["exit_code"], 0);
    }
}

#[test]
fn source_waiter_for_another_entry_does_not_inherit_not_found_or_named_errors() {
    for code in ["not_found", "wrong_kind", "vault_gone"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let agent = fake(root, Arc::default());
        let env = env();
        let mut bad = run(&env, "password");
        let mut good = bad.clone();
        match code {
            "not_found" => bad["secrets"][0]["item_id"] = json!("c".repeat(26)),
            "wrong_kind" => bad["secrets"][0]["field_id"] = json!("otp"),
            _ => good["secrets"][0]["vault_id"] = json!(OTHER),
        }
        fs::write(root.join("mode"), "pause:read").unwrap();
        thread::scope(|scope| {
            let first = scope.spawn(|| rpc(&agent, bad));
            wait_for(|| count(root, "paused") == 1);
            let waiter = scope.spawn(|| rpc(&agent, good));
            wait_for_queue(&agent, 1);
            if code == "vault_gone" {
                fs::write(root.join("mode"), "gone").unwrap();
            }
            fs::write(root.join("resume"), "").unwrap();
            assert_eq!(first.join().unwrap()["code"], code);
            let reply = waiter.join().unwrap();
            assert_eq!(reply["result"]["exit_code"], 0);
            assert_eq!(reply["requests"], 1);
        });
        assert_eq!(count(root, "open"), 1);
        assert_eq!(count(root, "read"), 2);
    }
}

#[test]
fn source_disconnected_waiter_leaves_before_the_active_read_finishes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let agent = fake(root, Arc::default());
    let env = env();
    let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
    fs::write(root.join("mode"), "pause:read").unwrap();
    thread::scope(|scope| {
        let first = scope.spawn(|| rpc(&agent, run(&env, "password")));
        wait_for(|| count(root, "paused") == 1);
        let waiter = scope.spawn(|| {
            let frame = serde_json::to_vec(&run(&env, "other")).unwrap();
            crate::handle_agent_frame(&frame, &agent, Some(&server))
        });
        wait_for_queue(&agent, 1);
        drop(client);
        wait_for(|| waiter.is_finished());
        let reply: Value = serde_json::from_slice(&waiter.join().unwrap()).unwrap();
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["requests"], 0);
        assert!(!first.is_finished());
        fs::write(root.join("resume"), "").unwrap();
        assert_eq!(first.join().unwrap()["result"]["exit_code"], 0);
    });
    assert_eq!(count(root, "read"), 1);
}

#[test]
fn source_restart_only_before_any_answer_and_only_once() {
    for (mode, opens, reads, expected) in [
        ("exit-once:open", 2, 1, Some(9)),
        ("exit-once:read", 2, 2, Some(17)),
        ("exit:open", 2, 0, None),
        ("exit:read", 2, 2, None),
        ("partial:read", 1, 1, None),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let agent = fake(dir.path(), Arc::default());
        fs::write(dir.path().join("mode"), mode).unwrap();
        let result = rpc(&agent, run(&env(), "password"));
        if let Some(n) = expected {
            assert_eq!(result["result"]["exit_code"], 0, "{mode}");
            assert_eq!(result["requests"], n, "{mode}");
        } else {
            assert_eq!(result["code"], "failed", "{mode}");
        }
        assert_eq!(count(dir.path(), "open"), opens, "{mode}");
        assert_eq!(count(dir.path(), "read"), reads, "{mode}");
    }
}

// Run explicitly with the Go module cache populated. The overlay adds a
// test entry point, not a second implementation of the pipe protocol.
#[test]
#[ignore = "requires Go and the op-helper dependencies"]
fn source_pipe_go_interop() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let helper = manifest.join("../../op-helper").canonicalize().unwrap();
    let overlay = dir.path().join("overlay.json");
    let test_file = manifest.join("tests/fixtures/rust_pipe_test.go");
    let virtual_file = helper.join("rust_pipe_test.go");
    fs::write(
        &overlay,
        serde_json::to_vec(&json!({"Replace":{(virtual_file.to_str().unwrap()):test_file}}))
            .unwrap(),
    )
    .unwrap();
    let peer = dir.path().join("go-peer");
    let built = Command::new("go")
        .current_dir(helper)
        .env("GOPROXY", "off")
        .env("GOTOOLCHAIN", "local")
        .env("GOMAXPROCS", "2")
        .env("CGO_ENABLED", "0")
        .args(["test", "-c", "-p=2", "-overlay"])
        .arg(overlay)
        .arg("-o")
        .arg(&peer)
        .status()
        .unwrap();
    assert!(built.success());
    let mut agent = make_agent();
    agent.sources.launcher.fake = Some(Arc::new(move || {
        let mut cmd = Command::new(&peer);
        cmd.arg("-test.run=^TestRustPipePeer$");
        cmd
    }));
    let vault = "a".repeat(26);
    let item = "c".repeat(26);
    let token = format!("ops_{}", "a".repeat(200));
    let env =
        json!(
            SourceEnvelope::seal(&MASTER, ID, std::slice::from_ref(&vault), token.as_bytes())
                .unwrap()
        );
    let list = rpc(
        &agent,
        json!({"type":"source.list","envelope":env,"vault_id":vault}),
    );
    assert_eq!(list["result"]["content_version"], 14);
    assert_eq!(list["result"]["entries"][0]["id"], item);
    let meta = rpc(
        &agent,
        json!({"type":"source.item","envelope":env,"vault_id":vault,"item_id":item}),
    );
    assert_eq!(meta["requests"], 1);
    assert!(meta["result"]["fields"].is_array());
    assert_eq!(rpc(&agent, status(&env, true))["requests"], 1);
    let mut delivery = run(&env, "password");
    delivery["secrets"][0]["vault_id"] = json!(vault);
    delivery["secrets"][0]["item_id"] = json!(item);
    delivery["command"] = json!(["/bin/sh", "-c", "test -n \"$LOGIN\""]);
    let result = rpc(&agent, delivery);
    assert_eq!(result["result"]["exit_code"], 0);
    assert_eq!(result["requests"], 1);
    agent.begin_shutdown();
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
        assert_eq!(err["requests"], 9);
    });
}

fn local_input() -> Value {
    json!({"name":"LOCAL","envelope":avault_core::seal(&MASTER, "LOCAL", b"ok").unwrap()})
}

#[test]
fn source_full_places_refuse_promptly_but_leave_standard_and_status_available() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let agent = fake(root, Arc::default());
    let env = env();
    fs::write(root.join("mode"), "pause:read").unwrap();
    thread::scope(|scope| {
        let work: Vec<_> = (0..16)
            .map(|_| scope.spawn(|| rpc(&agent, run(&env, "password"))))
            .collect();
        wait_for(|| count(root, "paused") == 1);
        wait_for_queue(&agent, 15);
        let mut local = local_input();
        local["env"] = json!("LOCAL");
        let plain = rpc(
            &agent,
            json!({"type":"deliver.run","command":["/bin/sh","-c","test \"$LOCAL\" = ok"],"secrets":[local]}),
        );
        assert_eq!(plain["result"]["exit_code"], 0);
        assert_eq!(rpc(&agent, status(&env, false))["ok"], true);
        for request in [run(&env, "password"), status(&env, true)] {
            let busy = rpc(&agent, request);
            assert_eq!(busy["code"], "busy");
            assert_eq!(busy["requests"], 0);
        }
        assert!(work.iter().all(|w| !w.is_finished()));
        fs::write(root.join("mode"), "read:limit").unwrap();
        fs::write(root.join("resume"), "").unwrap();
        for w in work {
            assert_eq!(w.join().unwrap()["code"], "limit");
        }
    });
    assert_eq!(count(root, "read"), 1);
}

#[test]
fn source_seventeen_running_children_leave_places_for_the_next_read() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let agent = fake(root, Arc::default());
    let env = env();
    let mut request = run(&env, "password");
    request["command"] = json!(["/bin/sh", "-c",
        "test \"$LOGIN\" = synthetic-field || exit 1; echo ready >> \"$1/ready\"; n=0; while test ! -f \"$1/stop\" && test \"$n\" -lt 100; do /bin/sleep 0.2; n=$((n+1)); done; test -f \"$1/stop\"", "sh", root]);
    thread::scope(|scope| {
        let mut work = Vec::new();
        for n in 1..=17 {
            work.push(scope.spawn(|| rpc(&agent, request.clone())));
            wait_for(|| {
                fs::read_to_string(root.join("ready"))
                    .unwrap_or_default()
                    .lines()
                    .count()
                    == n
            });
        }
        let next = rpc(&agent, run(&env, "other"));
        assert_eq!(next["result"]["exit_code"], 0);
        assert_eq!(next["requests"], 1);
        assert_eq!(agent.active_run_child_count(), 17);
        fs::write(root.join("stop"), "").unwrap();
        for w in work {
            assert_eq!(w.join().unwrap()["result"]["exit_code"], 0);
        }
    });
}

#[test]
fn source_cancelled_during_read_never_posts_or_runs() {
    for what in ["fetch", "run"] {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let agent = fake(root, Arc::default());
        let env = env();
        fs::write(root.join("mode"), "pause:read").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let mark = root.join("ran");
        let secret = input(&env, "password");
        let request = match what {
            "fetch" => {
                json!({"type":"deliver.fetch","auth":secret,"request":{"url":format!("http://{}/pay", listener.local_addr().unwrap()),"method":"POST","allowed_hosts":["127.0.0.1"]}})
            }
            _ => {
                let mut request = run(&env, "password");
                request["command"] = json!(["/usr/bin/touch", mark]);
                request
            }
        };
        let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        thread::scope(|scope| {
            let task = scope.spawn(|| {
                crate::handle_agent_frame(
                    &serde_json::to_vec(&request).unwrap(),
                    &agent,
                    Some(&server),
                )
            });
            wait_for(|| count(root, "paused") == 1);
            drop(client);
            wait_for(|| avault_store::unix_stream_peer_disconnected(&server));
            fs::write(root.join("resume"), "").unwrap();
            wait_for(|| {
                assert!(
                    matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
                );
                task.is_finished()
            });
            let reply: Value = serde_json::from_slice(&task.join().unwrap()).unwrap();
            assert_eq!(
                reply["error"], "agent client disconnected before delivery",
                "{what}"
            );
            assert_eq!(reply["code"], "delivery_failed");
            assert_eq!(reply["requests"], 9);
            assert!(!mark.exists());
        });
    }
}

#[test]
fn source_local_errors_keep_the_ordinary_text_including_a_missing_protected_grant() {
    let dir = tempfile::tempdir().unwrap();
    let agent = fake(dir.path(), Arc::default());
    let env = env();
    let mut mixed = run(&env, "password");
    let mut protected = local_input();
    protected["tier"] = json!("protected");
    protected["env"] = json!("LOCAL");
    mixed["secrets"].as_array_mut().unwrap().push(protected);
    assert_eq!(rpc(&agent, mixed.clone())["error"], "grant_id is required");
    mixed["grant_id"] = json!("gone");
    assert!(
        rpc(&agent, mixed)
            == json!({"ok":false,"error":"grant is missing or expired","code":"delivery_failed","requests":9,"requests_by_source":{(ID):9}})
    );

    let fetch = |auth: Value, url: &str| {
        rpc(
            &agent,
            json!({"type":"deliver.fetch","auth":auth,"request":{"url":url,"method":"GET","allowed_hosts":["127.0.0.1"]}}),
        )
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let refused = format!("http://{}/", listener.local_addr().unwrap());
    drop(listener);
    for (url, expected) in [
        ("https://example.org/", "fetch host is not allowed"),
        (refused.as_str(), "HTTP transport failed"),
    ] {
        let local = fetch(local_input(), url);
        let source = fetch(input(&env, "password"), url);
        assert!(local["error"].as_str().unwrap().contains(expected));
        assert!(local.get("code").is_none());
        assert_eq!(source["code"], "delivery_failed");
        assert_eq!(source["error"], local["error"]);
        assert!(source.get("statuses").is_none());
    }
}

#[test]
fn source_inject_rejects_whole_plan_before_helper_or_file() {
    let dir = tempfile::tempdir().unwrap();
    let agent = fake(dir.path(), Arc::default());
    let file = dir.path().join("output");
    let secret = input(&env(), "password");
    let local = avault_core::seal(&MASTER, "LOCAL", b"ok").unwrap();
    for secrets in [
        json!([secret]),
        json!([{"name":"LOCAL","envelope":local},secret]),
    ] {
        let plan = json!({"format":"json","path":file,"secrets":secrets});
        let mut request = plan.clone();
        request["type"] = json!("deliver.inject");
        let reply = rpc(&agent, request);
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["code"], "not_to_file");
        assert_eq!(reply["error"], "not_to_file");
        assert_eq!(reply["requests"], 0);
        let err = crate::deliver_inject_cmd(
            &[],
            &crate::CliConfig {
                store: crate::StoreSelection::File,
            },
            &mut serde_json::to_vec(&plan).unwrap().as_slice(),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "not_to_file");
        assert!(!file.exists());
        assert!(!dir.path().join("trace").exists());
    }
}

#[test]
fn source_fetch_uses_the_authenticated_field() {
    use std::io::{Read, Write};
    let dir = tempfile::tempdir().unwrap();
    let agent = fake(dir.path(), Arc::default());
    let env = env();
    let secret = input(&env, "password");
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
    assert_eq!(reply["requests"], 9);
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
    assert_eq!(rpc(&agent, run(&env, "duplicate"))["code"], "failed");
    let mut archived = run(&env, "password");
    archived["secrets"][0]["item_id"] = json!("c".repeat(26));
    assert_eq!(rpc(&agent, archived)["code"], "not_found");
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
    assert_eq!(error["requests"], 4);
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
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(|| root.join("started").exists());
    assert_eq!(count(root, "eof"), 0);
    let killed = Instant::now();
    parent.kill().unwrap();
    parent.wait().unwrap();
    wait_for(|| count(root, "eof") == 1);
    let elapsed = killed.elapsed();
    assert!(!root.join("done").exists());
    fs::write(root.join("stop"), "").unwrap();
    wait_for(|| root.join("done").exists());
    let captured = parent.wait_with_output().unwrap();
    for stream in [captured.stdout, captured.stderr] {
        assert!(!String::from_utf8_lossy(&stream).contains("fake-crash-diagnostic"));
    }
    assert!(
        elapsed < Duration::from_secs(1),
        "helper still running after {elapsed:?}"
    );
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

// Exercise a real resident delivery. The child checks every selected field
// without writing any values to a file, diagnostic or stdout.
fn many_fields(accounts: usize, fields: usize) -> Value {
    let mut secrets = Vec::new();
    let mut checks = Vec::new();
    for account in 0..accounts {
        let id = format!("{account:032x}");
        let env = json!(
            SourceEnvelope::seal(&MASTER, &id, &[VAULT.into(), OTHER.into()], TOKEN).unwrap()
        );
        for field in 0..fields {
            let name = format!("FIELD_{account}_{field}");
            let mut secret = input(&env, &format!("field{field}"));
            secret["env"] = json!(name);
            secret["name"] = json!(name);
            secrets.push(secret);
            checks.push(format!("test \"${name}\" = synthetic-field"));
        }
    }
    json!({"type":"deliver.run","command":["/bin/sh","-c",checks.join(" && ")],"secrets":secrets})
}

// Set the limit only in a fresh process: other tests also own locked
// pages. This runs under the normal cargo test job, including Linux CI.
#[test]
fn source_memlock_64_kib_and_exhaustion() {
    for limit in ["64", "0"] {
        let status = Command::new("/bin/bash")
            .args(["--noprofile", "--norc", "-c",
                r#"ulimit -l "$1" && exec "$2" --exact source::tests::source_memlock_child --nocapture"#,
                "memlock", limit])
            .arg(std::env::current_exe().unwrap())
            .env("TEST_SOURCE_MEMLOCK", limit)
            .status().unwrap();
        assert!(status.success(), "memlock limit {limit} KiB");
    }
}

#[test]
fn source_memlock_child() {
    let Ok(limit) = std::env::var("TEST_SOURCE_MEMLOCK") else {
        return;
    };
    if limit == "0" {
        let dir = tempfile::tempdir().unwrap();
        let agent = fake(dir.path(), Arc::default());
        let env = env();
        let reply = rpc(&agent, run(&env, "password"));
        assert_eq!(reply["code"], "memory_limit");
        assert_eq!(reply["error"], "memory_limit");
        assert_eq!(reply["requests"], 9);
        assert!(reply.get("result").is_none());
        let info = rpc(&agent, status(&env, false));
        assert_eq!(info["result"]["vaults"][0]["held_values"], 0);
        assert!(info["result"]["last_code"].is_null());
        return;
    }
    assert_eq!(limit, "64");
    for (accounts, fields) in [(1, 12), (3, 4), (3, 12)] {
        let dir = tempfile::tempdir().unwrap();
        let agent = fake(dir.path(), Arc::default());
        let request = many_fields(accounts, fields);
        let reply = rpc(&agent, request.clone());
        assert_eq!(reply["result"]["exit_code"], 0);
        assert_eq!(reply["requests"], accounts * 9);
        let hit = rpc(&agent, request);
        assert_eq!(hit["result"]["exit_code"], 0);
        assert_eq!(hit["requests"], 0);
        #[cfg(target_os = "linux")]
        {
            let status = fs::read_to_string("/proc/self/status").unwrap();
            let locked = status
                .lines()
                .find_map(|s| s.strip_prefix("VmLck:"))
                .unwrap();
            let kib = locked
                .split_whitespace()
                .next()
                .unwrap()
                .parse::<usize>()
                .unwrap();
            assert!((1..=64).contains(&kib));
            println!("memlock 64 KiB: {accounts} x {fields} fields, locked {kib} KiB, cold and cached delivery OK");
        }
    }
}

#[test]
fn source_disconnect_during_open_keeps_successful_helper_and_status() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let agent = fake(root, Arc::default());
    let env = env();
    let request = run(&env, "password");
    fs::write(root.join("mode"), "pause:open").unwrap();
    let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
    thread::scope(|scope| {
        let task = scope.spawn(|| {
            crate::handle_agent_frame(
                &serde_json::to_vec(&request).unwrap(),
                &agent,
                Some(&server),
            )
        });
        wait_for(|| count(root, "paused") == 1);
        drop(client);
        wait_for(|| avault_store::unix_stream_peer_disconnected(&server));
        fs::write(root.join("resume"), "").unwrap();
        let reply: Value = serde_json::from_slice(&task.join().unwrap()).unwrap();
        assert_eq!(reply["ok"], false);
        assert_eq!(reply["requests"], 8);
    });
    assert_eq!(count(root, "read"), 0);
    let info = rpc(&agent, status(&env, false));
    assert_eq!(info["result"]["last_code"], Value::Null);
    assert_eq!(info["result"]["vaults"][0]["held_values"], 0);
    fs::write(root.join("mode"), "").unwrap();
    let next = rpc(&agent, request);
    assert_eq!(next["result"]["exit_code"], 0);
    assert_eq!(next["requests"], 1);
    assert_eq!(count(root, "open"), 1);
}

#[test]
fn source_held_values_need_no_place() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let agent = fake(root, Arc::default());
    let env = env();
    let mut other = two_accounts(&env);
    assert_eq!(rpc(&agent, other.clone())["result"]["exit_code"], 0);
    other["secrets"].as_array_mut().unwrap().truncate(1);
    other["command"] = json!(["/bin/sh", "-c", "test \"$WORK\" = second-field"]);
    fs::write(root.join("mode"), "pause:read").unwrap();
    thread::scope(|scope| {
        let work: Vec<_> = (0..16)
            .map(|_| scope.spawn(|| rpc(&agent, run(&env, "other"))))
            .collect();
        wait_for(|| count(root, "paused") == 1);
        wait_for_queue(&agent, 15);
        // Neither a healthy account nor the busy one's own held values queue.
        for request in [other, run(&env, "password")] {
            let reply = rpc(&agent, request);
            assert_eq!(reply["result"]["exit_code"], 0);
            assert_eq!(reply["requests"], 0);
        }
        fs::write(root.join("resume"), "").unwrap();
        for w in work {
            assert_eq!(w.join().unwrap()["result"]["exit_code"], 0);
        }
    });
}
