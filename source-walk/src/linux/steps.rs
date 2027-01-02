use super::*;

struct Selection<'a> {
    envelope: &'a Value,
    a: Value,
    b: Value,
    otp: Value,
}
fn field(
    agent: &mut Agent,
    envelope: &Value,
    list: &(String, Value),
    entry: &str,
    label: Option<&str>,
    step: &'static str,
) -> Result<Value> {
    let (vault, items) = list;
    let item = unique(&items["entries"], |v| v["title"] == entry)?;
    let id = text(&item["id"])?;
    let meta = agent
        .rpc(
            step,
            json!({"type":"source.item","envelope":envelope,"vault_id":vault,"item_id":id}),
        )?
        .ok()?;
    let field = unique(&meta["fields"], |f| match label {
        Some(name) => {
            f["type"] == "Concealed"
                && f["title"]
                    .as_str()
                    .is_some_and(|t| t.eq_ignore_ascii_case(name))
        }
        None => f["type"] == "Totp",
    })?;
    ensure!(field["empty"] != true);
    Ok(
        json!({"tier":"source","source_envelope":envelope,"vault_id":vault,"item_id":id,
        "field_id": text(&field["id"])?,"name":"WALK_FIELD"}),
    )
}
fn select<'a>(a: &mut Agent, connect: &'a Value, args: &[&str]) -> Result<Selection<'a>> {
    let envelope = &connect["envelope"];
    let vaults = rows(&connect["vaults"])?;
    ensure!(vaults.len() == 2 && connect["may_write"] != true);
    println!(
        "{} connect vaults=2 entries_1={} entries_2={}",
        stamp(),
        number(&vaults[0]["active_items"])?,
        number(&vaults[1]["active_items"])?
    );
    let status = a.rpc("look", status(envelope, true))?.ok()?;
    ensure!(rows(&status["vaults"])?.len() == 2);
    let mut lists = Vec::new();
    for (v, step) in vaults.iter().zip(["list_1", "list_2"]) {
        let id = text(&v["id"])?;
        let list = a
            .rpc(
                step,
                json!({"type":"source.list","envelope":envelope,"vault_id":id}),
            )?
            .ok()?;
        let entries = rows(&list["entries"])?;
        println!("{} {step} entries={}", stamp(), entries.len());
        lists.push((id.to_owned(), list));
    }
    // Provider ID order is not necessarily the order in the custodian's browser.
    let locate = |title: &str| -> Result<usize> {
        let mut found = None;
        for (i, (_, list)) in lists.iter().enumerate() {
            for v in rows(&list["entries"])? {
                if v["title"] == title {
                    ensure!(found.replace(i).is_none());
                }
            }
        }
        found.context("entry")
    };
    let (ia, ib, it) = (locate(args[0])?, locate(args[1])?, locate(args[2])?);
    ensure!(ia != ib && ia == it);
    println!("{} selected A={} B={}", stamp(), ia + 1, ib + 1);
    let first = field(a, envelope, &lists[ia], args[0], Some(args[3]), "item_A")?;
    let second = field(a, envelope, &lists[ib], args[1], Some(args[3]), "item_B")?;
    let mut otp = field(a, envelope, &lists[it], args[2], None, "item_otp")?;
    otp["type"] = json!("totp");
    Ok(Selection {
        envelope,
        a: first,
        b: second,
        otp,
    })
}
fn status(env: &Value, probe: bool) -> Value {
    json!({"type":"source.status","envelope":env,"probe":probe})
}

struct Snapshot {
    held: [u64; 2],
    version: [Option<u64>; 2],
}
impl Selection<'_> {
    fn local(&self, agent: &mut Agent, step: &'static str) -> Result<Snapshot> {
        let r = agent.rpc(step, status(self.envelope, false))?;
        ensure!(r.requests == 0);
        let data = r.ok()?;
        let v = &data["vaults"];
        ensure!(rows(v)?.len() == 2);
        let a = unique(v, |row| row["id"] == self.a["vault_id"])?;
        let b = unique(v, |row| row["id"] == self.b["vault_id"])?;
        ensure!(a["gone"] == false && b["gone"] == false);
        let held = [number(&a["held_values"])?, number(&b["held_values"])?];
        println!(
            "{} {step} vaults=2 held_A={} held_B={}",
            stamp(),
            held[0],
            held[1]
        );
        Ok(Snapshot {
            held,
            version: [a["content_version"].as_u64(), b["content_version"].as_u64()],
        })
    }
}
fn deliver(agent: &mut Agent, step: &'static str, field: &Value) -> Result<(u32, u64)> {
    let mut input = field.clone();
    input["env"] = json!("WALK_FIELD");
    let command = env::current_exe()?;
    let request = json!({"type":"deliver.run","command":[command,"--length"],"secrets":[input]});
    let r = agent.rpc(step, request)?;
    let count = r.requests;
    ensure!(r.ok()?["exit_code"] == 0);
    let pipe = agent.child.stdout.as_mut().context("output")?;
    let mut len = [0; 4];
    ensure!(ready(pipe, seconds(2))?);
    pipe.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len);
    ensure!(len > 0);
    println!("{} {step} length={len}", stamp());
    Ok((len, count))
}
fn otp(agent: &mut Agent, s: &Selection, step: &'static str, kills: usize) -> Result<()> {
    let r = agent.call(step, s.otp.clone(), kills)?;
    if kills == 2 {
        ensure!(r.code == "failed" && r.data.is_null());
    } else {
        let len = number(&r.ok()?["length"])?;
        println!("{} {step} length={len}", stamp());
    }
    Ok(())
}
fn crashes(a: &mut Agent, s: &Selection) -> Result<()> {
    if left(a.deadline)? >= seconds(390) {
        let old = a.helper(None)?;
        otp(a, s, "f1", 1)?;
        old.replaced(a)?;
    } else {
        println!("{} f1 skipped", stamp());
    }
    let old = a.helper(None)?;
    otp(a, s, "f2", 2)?;
    a.no_helper()?;
    // The interrupted TOTP cannot install a held field. Preexisting holds survive.
    ensure!(s.local(a, "after_f2")?.held == [1, 1]);
    otp(a, s, "recover", 0)?;
    old.replaced(a)?;
    Ok(())
}
fn revoke(a: &mut Agent, s: &Selection) -> Result<()> {
    let start = Instant::now();
    println!("{} REVOKE NOW", stamp());
    let walk_deadline = a.deadline;
    let end = walk_deadline.min(start + seconds(240));
    let (mut failed, mut unreachable) = (0, 0);
    while Instant::now() < end {
        let next = (Instant::now() + seconds(4)).min(end);
        // Bound the in-flight look too, but not the subsequent local checks.
        a.deadline = end;
        let look = a.rpc("revoke_look", status(s.envelope, true));
        a.deadline = walk_deadline;
        match look.map(|r| r.code) {
            Ok("revoked") if Instant::now() < end => {
                println!(
                    "{} revoked since_prompt_ms={} failed={failed} unreachable={unreachable}",
                    stamp(),
                    start.elapsed().as_millis()
                );
                let after = s.local(a, "retained")?;
                ensure!(after.held == [0, 0] && after.version == [None, None]);
                a.no_helper()?;
                return Ok(());
            }
            Ok("failed") => {
                failed += 1;
                println!("{} revoke failed count={failed}", stamp());
            }
            Ok("unreachable") => {
                unreachable += 1;
                println!("{} revoke unreachable count={unreachable}", stamp());
            }
            _ => {} // The RPC already reported its code or an incomplete exchange.
        }
        sleep(next.saturating_duration_since(Instant::now()));
    }
    println!(
        "{} revoke timeout failed={failed} unreachable={unreachable}",
        stamp()
    );
    anyhow::bail!("revocation not observed")
}

pub(super) fn walk(agent: &mut Agent, args: Vec<&str>) -> Result<()> {
    let key = agent.rpc("pubkey", json!({"type":"pubkey"}))?.ok()?;
    let frame = token(text(&key["public_key"])?)?;
    let connect = agent.rpc("connect", frame)?.ok()?;
    let s = select(agent, &connect, &args)?;
    let (a, first) = deliver(agent, "read_A", &s.a)?;
    ensure!(first > 0 && deliver(agent, "repeat_A", &s.a)? == (a, 0));
    otp(agent, &s, "otp", 0)?;
    let (b, second) = deliver(agent, "read_B", &s.b)?;
    let before = s.local(agent, "primed")?;
    ensure!(second > 0 && before.held == [1, 1] && before.version.iter().all(Option::is_some));
    ensure!(left(agent.deadline)? > seconds(321));
    println!("{} EDIT A NOW", stamp());
    let start = Instant::now();
    sleep(seconds(321));
    println!("{} wait ms={}", stamp(), start.elapsed().as_millis());
    let (again, cost) = deliver(agent, "expired_B", &s.b)?;
    let after = s.local(agent, "invalidation")?;
    let changed = after.version[0].is_some() && before.version[0] != after.version[0];
    let same = before.version[1] == after.version[1];
    println!(
        "{} versions changed_A={} changed_B={}",
        stamp(),
        u8::from(changed),
        u8::from(!same)
    );
    let (new, read) = deliver(agent, "edited_A", &s.a)?;
    if new == a {
        println!("{} edited_A unchanged_length", stamp());
    }
    let last = deliver(agent, "repeat_B", &s.b)?;
    let edit_ok = changed
        && same
        && after.held == [0, 1]
        && new != a
        && read > 0
        && again == b
        && cost == 1
        && last == (b, 0);
    if !edit_ok {
        println!("{} edit unconfirmed", stamp());
    }
    // An inconclusive edit must not prevent the revocation evidence.
    crashes(agent, &s)?;
    revoke(agent, &s)?;
    ensure!(edit_ok);
    Ok(())
}
