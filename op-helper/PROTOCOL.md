# avault-op: the small program around 1Password's SDK

`avault-op` is a part of avault. It exists because 1Password's SDK is not Rust: the SDK's core is a
WebAssembly module, run here by a Go program. Only avault starts it. On macOS and Linux avault
speaks to it over the two pipes it is born with and ends it. The Windows contract below adds one
local named pipe for reuse by successive invocations of avault.

One helper serves one service account token, and with it every vault that token was given: a person
ticks the vaults at 1Password, and each of them comes in.

What it holds: the token (inside the SDK's client) for as long as it lives, each item it reads until
the answer is written, and the ids of the active entries of its vaults. It keeps no item after
answering. **It cannot wipe its memory** (Go, and the WebAssembly module's own memory): its END is the
wiping. So, said plainly: what it has read may lie in its memory until it ends, and avault ends it at
most 60 minutes after the last use and 12 hours after its start (`docs/DESIGN.md`; see "End"). The
system may write that memory to its own swap or sleep image; the helper cannot forbid it.

It has no arguments, no listening socket, no port, no file of its own. It writes nothing to disk
and nothing to its error output. What it answers is a fixed code, never the SDK's text.

## Start (macOS and Linux)

- Started with no arguments; with any argument it exits with status 3 and does nothing.
- Before it reads the first frame: no core dump (`RLIMIT_CORE` 0; on Linux also `PR_SET_DUMPABLE` 0,
  which also keeps other programs of the same user from reading its memory). If that fails it exits
  with status 3. It sets no parent-death signal: on Linux that follows the THREAD that started it, and
  avault's workers end with their connection. The end of its input is its end (see "End").
- It empties its own environment, keeping exactly `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`,
  `http_proxy`, `NO_PROXY`, `no_proxy`. avault gives it nothing else in the first place. (A proxy
  setting with a password in it is readable by other programs of the same user for the moment before
  the hardening above, as in every program started with one.) On Windows, after clearing, restore
  `SystemRoot` for name resolution from `GetSystemWindowsDirectory`, never from the inherited value.
- Every HTTP request of the SDK goes through one gate of ours: `https` only, and only to a host under
  `1password.com`, `1password.ca` or `1password.eu`. The gate counts every request and notes what came
  back; that is how the codes below are told apart, and how Avibe counts against the day's limit.

## Frames

A frame is a 4-byte big-endian length `N`, then `N` bytes of UTF-8 JSON, one object.

- A request is at most 65,536 bytes. An answer is at most 1,000,000 bytes, so that avault's own answer
  to Avibe stays within the 1 MiB frame Avibe reads.
- One request at a time: avault sends the next only after the answer. Every request carries `"id"`
  (an unsigned integer of avault's choosing); the answer repeats it.
- A length of 0 or over the limit, JSON that is not an object, a member it does not know, an unknown
  `op`, an `op` before `open`, a second `open`, a vault it is not bound to: the helper answers
  `{"ok":false,"code":"failed"}` if it still can, and exits with status 2. Nothing is guessed and
  nothing is put right: a request that names no vault never means "the first one".

Every answer has `ok`, `id`, and `requests`: the number of HTTP requests sent to 1Password for this
request, failed ones included. A failure has `code`, and may have `statuses` (the HTTP status codes
that were not 2xx, at most 8) and, for `limit`, `retry_after_secs` when 1Password said so.

Every good answer has `proof`. `"proof":true`: the content versions in it were read from 1Password
for this very request. `"proof":false`: the answer only repeats a number avault handed over (see
`item` and `read`). ONLY A PROOF MAY RENEW THE TIME OF AVAULT'S PROOF: a number avault has handed over
itself proves nothing when it comes back.

## Requests

### open

```json
{"op":"open","id":1,"token":"ops_...","vaults":["2fvz5lnbcw5tocokeal7uns7sy","q7d3kzt4m2xwvjh5cy6anbe8rp"]}
```

The helper makes the SDK's client and lists the vaults this token opens, in one call.

```json
{"ok":true,"id":1,"proof":true,"protocol":1,"requests":8,"may_write":null,
 "vaults":[{"id":"2fvz5lnbcw5tocokeal7uns7sy","title":"Avibe Test","content_version":14,"active_items":4},
           {"id":"q7d3kzt4m2xwvjh5cy6anbe8rp","title":"Work","content_version":3,"active_items":2}]}
```

- `vaults` left out (avault does so once, when a token is first connected): the helper is bound to
  EVERY vault the token opens at this moment. More than 64: `too_many_vaults`. None: `vault_gone`.
- `vaults` given (every later start; the list comes out of avault's sealed envelope): 1 to 64 ids,
  strictly ascending. A wrong order, a double or an empty list is a broken request. The helper is
  bound to exactly that list, whatever else the token opens by then: what is not in it is not
  listed, not read and not named upward.
- The answer holds the bound vaults the token opens now, in the order of their ids. None of them:
  `vault_gone`.
- From here on every request that reads names one vault of that list, and no request changes it.
- `may_write`: `true` if 1Password says this token may create, change, archive or delete in a vault,
  `false` if it says it may not, `null` if 1Password does not tell. Never guessed, and never tried out.
  The SDK at this version names a vault's accessors but not which of them a token is, so protocol 1
  answers `null`.
- A vault's title is cut at 256 bytes.
- Codes: `token_refused` (not a service account token, or 1Password does not take it), `unreachable`,
  `limit`, `vault_gone`, `too_many_vaults`, `failed`.

### version

```json
{"op":"version","id":2}
{"ok":true,"id":2,"proof":true,"requests":1,
 "vaults":[{"id":"2fvz5lnbcw5tocokeal7uns7sy","title":"Avibe Test","content_version":14,"active_items":4},
           {"id":"q7d3kzt4m2xwvjh5cy6anbe8rp","title":"Work","content_version":3,"active_items":2}]}
```

The proof: ONE call to 1Password, ONE moment, the numbers of ALL bound vaults. A vault's
`content_version` moves at every change 1Password has taken in that vault (a field, a save that changes
a value back, an entry moved out, archived, deleted). It says nothing about a change that has not
reached 1Password yet, and the number of one vault says nothing about another.

A bound vault that the token does not open now is missing from the list. None left: `vault_gone`.

### list

```json
{"op":"list","id":3,"vault":"2fvz5lnbcw5tocokeal7uns7sy"}
{"ok":true,"id":3,"proof":true,"requests":2,"content_version":14,"title":"Avibe Test",
 "entries":[{"id":"r4wkhxvsbwyaoct5spc7j6qnpm","title":"Example login","category":"Login",
             "hosts":["github.com"],"updated":"2027-01-02T05:16:15Z"}]}
```

- `content_version` is that vault's, read BEFORE the list.
- Active entries only. No field and no value: listing reads no secret out of 1Password.
- `hosts`: the host of each website written on the entry, lower case, without scheme, port, path or
  query; no doubles, at most 16. What is not a host is left out.
- `updated` is the time of the program that saved the entry, not of its arrival. Compare it for
  DIFFERENT only, never for newer.
- A title is cut at 1,024 bytes. More than 5,000 entries, or an answer over the limit: `too_large`.

### item

```json
{"op":"item","id":4,"vault":"2fvz5lnbcw5tocokeal7uns7sy","item":"r4wkhxvsbwyaoct5spc7j6qnpm"}
{"ok":true,"id":4,"proof":true,"requests":2,"content_version":14,
 "item":{"id":"r4wkhxvsbwyaoct5spc7j6qnpm","title":"Example login","category":"Login","version":7,
         "hosts":["github.com"],"updated":"2027-01-02T05:16:15Z",
         "fields":[{"id":"username","title":"username","type":"Text"},
                   {"id":"password","title":"password","type":"Concealed"},
                   {"id":"TOTP_qkkbdqdppgzmysdoxsf3s23n2a","title":"one-time password","type":"Totp"},
                   {"id":"hsnb...","title":"recovery","section":"Extras","type":"Concealed","empty":true}]}}
```

The names of an entry's fields, and no value. (1Password hands out an item only whole, so the values
pass through the helper's memory here too; they are not put into the answer.) Files, notes and the
password history are not in it. At most 256 fields; more: `too_large`. A field id that the item
carries twice is left out: it could not be told which one is meant.

Only an ACTIVE entry is read, here and in `read`. 1Password hands out an entry by its id, and whether
it still does once the entry is archived is its habit, not a promise. So the helper reads the vault's
version first and looks the id up in the list of active entries that belongs to that version of that
vault; it lists the vault again only when its version has moved. An id that is not in that list:
`not_found`, and the entry is not asked for. What is remembered of one vault never answers for another,
also when both stand at the same number.

**`"proven":N`**, in `item` and `read`, optional: the content version avault holds as proven for that
vault. With it the helper asks 1Password for NO version of its own: it takes N, checks the entry
against the active list of N (listing once if it has none for N), and answers `content_version` N with
`"proof":false`. That saves one request of the day's limit for every use under a proof avault already
has. What it gives up lies inside avault's five minutes: a change 1Password has taken since that proof
is not noticed by this request. A number only ever goes up: if the helper itself has seen a higher
number for that vault than the one handed over, it does not take it, reads the versions itself, and
answers the number it read with `"proof":true`.

### read

```json
{"op":"read","id":5,"vault":"2fvz5lnbcw5tocokeal7uns7sy","item":"r4wkhxvsbwyaoct5spc7j6qnpm",
 "fields":["password","TOTP_qkkbdqdppgzmysdoxsf3s23n2a","nope"]}
{"ok":true,"id":5,"proof":true,"requests":2,"content_version":14,"item_version":7,
 "values":[{"field":"password","type":"Concealed","value":"aHVudGVyMg=="},
           {"field":"TOTP_qkkbdqdppgzmysdoxsf3s23n2a","type":"Totp","code":"492817","period":30},
           {"field":"nope","missing":true}]}
```

- `content_version` is that vault's, read BEFORE the item, or the `proven` number handed over: either
  way the value belongs to a version proven before it was read.
- 1 to 128 field ids, no doubles. One entry of `values` for each, in the order asked.
- `value` is the standard base64 of the value's bytes. A field without a value: `"empty":true`. A value
  over 262,144 bytes: `"too_large":true`. A field the item does not have: `"missing":true`.
- A field of type `Totp` NEVER gives its value (the seed): it gives `code`, computed by 1Password's own
  code, and `period` in seconds. If 1Password cannot compute it: `"failed":true`.
- A field id that the item carries twice: `"failed":true`. The wrong one must not go out.
- The item is gone or archived: `not_found`.

## Codes

| code | meaning |
|---|---|
| `unreachable` | 1Password did not answer: no network, no name, no TLS, or our deadline passed |
| `limit` | 1Password's limit of requests is reached |
| `token_refused` | at `open` only: not a token, or 1Password does not take it |
| `revoked` | 1Password took this token in this helper and no longer takes it |
| `vault_gone` | the vault named is not among those the token opens now; at `open` and `version`: none of the bound vaults is |
| `too_many_vaults` | at `open` only: the token opens more than 64 vaults |
| `not_found` | the item is not among the vault's active entries (moved away, deleted and archived look alike) |
| `too_large` | more than a limit above |
| `failed` | anything else. It is never a good proof |

How they are told apart, in this order, without reading the SDK's text:

1. Our gate saw a request end without a whole HTTP answer (none at all, or a connection that broke
   while the answer was read) or with a server error (5xx), or our deadline passed: `unreachable`.
2. The SDK's `RateLimitExceededError`, or our gate saw HTTP 429: `limit`.
3. At `open`, the SDK's client does not start otherwise: `token_refused`.
4. A later request failed otherwise. 1Password reports a revoked token to a running client as a plain
   error, so the helper asks again from the start: a NEW client with the same token. It does not start:
   `revoked`. It starts and the vault named is not in its list: `vault_gone`. The vault is there and
   the item is not in its list of entries: `not_found`. Otherwise `failed`.

`token_refused` and `revoked` say that 1Password does not take the token. They do NOT say why: a token
the person took back, an account that is locked or unpaid, and an SDK that 1Password has stopped
serving all look the same from here. Nothing may be deleted on their word.

`vault_gone` is about ONE vault. The helper goes on for the others: asking for a lost vault costs one
look and no new client. It ends only when none of its vaults is left.

After `token_refused`, `revoked`, `too_many_vaults`, a `vault_gone` that leaves no vault, and after a
passed deadline, the helper ends once the answer is written.

## End (macOS and Linux)

- End of input on its pipe: it exits at once with status 0, also in the middle of a request and also
  while an answer waits to be read. This is how avault ends it, and what happens when avault itself
  ends.
- An answer that avault does not read within 20 seconds: it exits with status 2.
- Two nets under avault's own rule, which ends the helper 60 minutes after the last use and 12 hours
  after its start: after 65 minutes without a request it exits with status 0; 12 hours and 5 minutes
  after its start it takes no new request, finishes the one in hand, and exits with status 0. Both are
  measured on the wall clock, so the time the computer sleeps counts. They are looked at every half
  minute and when a request arrives: a request that comes after either time is NOT answered; the
  helper exits with status 0, and avault, finding it ended, starts a new one.
- Deadlines: one HTTP request 20 seconds; `open` 45 seconds in all; every other request 25 seconds in
  all. avault waits a little longer than that and then kills it.
- Exit status: 0 ended, 2 a broken frame or request, 3 it could not start safely.

## Windows: one SDK session, a new connection for each use

This is the wire contract, not a capability advertisement. The operations, sizes, HTTP gate,
request deadlines and error vocabulary above apply with the following changes. There is no
Windows resident Rust agent. The service starts one-shot avault to launch a pinned helper;
a command may be a client, never a launcher. The helper keeps the token, SDK client and
versioned active ids. It neither retains items for reuse nor guarantees erasure of copies in
Go or WebAssembly before exit.

### Creation and ownership

- Before reading input, restrict process access to the user and harden crash reporting (Appendix C).
  The only inherited handles are the private bootstrap input/output, null stderr and a dedicated
  service lifetime signal. Never inherit avault's own standard handles or a command's handles.
  `AVAULT_OP_LIFETIME` is the decimal value of that last handle, the read end of an anonymous
  pipe. The service alone holds the write end. EOF, an error or any input on it means stop.
  Consume the handle number before clearing the environment down to the proxy allowlist above.
  Do not pass `GOTRACEBACK`, diagnostics, arbitrary environment or search paths.
- The **only** token transfer to the helper is the initial length-prefixed JSON on that private
  input. Required: `source` (32 lowercase hex characters), `token` (the service token), `pin`
  (64 lowercase hex characters, the verified helper SHA-256). Optional: `vaults` as for `open`
  (absent for discovery), `once` (32 lowercase hex characters from 16 fresh random bytes for
  one private use). No paths or caller-chosen pipe names. Validate before any SDK call.
- Claim `\\.\pipe\avault-op-v1-<SID>-<source>` (append `-<once>` only for a private use).
  SID is the canonical string of the process token's **user**, never the default owner group.
  Create a duplex byte pipe with that explicit owner and a protected DACL granting that SID alone
  access, `FILE_FLAG_FIRST_PIPE_INSTANCE`, one instance, `PIPE_REJECT_REMOTE_CLIENTS`. Keep that
  instance across disconnects. A loser exits without opening the SDK; the launcher rechecks the
  winner, not a guessed alternative. Exit 4 indicates a possible collision, **not** ownership.
  Other start failures use 3 (unsafe) or 2 (malformed bootstrap).
- For **every** client open, even to stop, set `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`.
  Before writing a byte compare the owner SID from `GetSecurityInfo` on the connected handle
  with the caller's own user SID. Do not give a server impersonation rights, even on an error.
  Never transfer an owner check to a replacement handle. See Appendix C for inaccessible pipes.

### Proof and records (version 1)

The private bootstrap pair after the initial JSON and every new named connection use the same
exchange. `||` denotes byte concatenation. Text constants are ASCII without a terminator. Integers
are unsigned big-endian. Read exactly the specified lengths, with bounded waits even before proof.

1. Client (avault) sends `OPW1 || C`; helper replies `H`. C and H are each 32 fresh, independent
   bytes from the OS cryptographic RNG, never reused on reconnect. These are the only clear bytes
   of a data connection. Refuse other prefixes except the separate end operation below.
2. Derive a 32-byte key with HKDF-SHA256 (RFC 5869, extract and expand). Input key material is the
   **exact token bytes**, including the prefix, not base64-decoded, trimmed or hashed first.
   Salt = `C || H`; info = `avault:op:windows-pipe:v1:` followed by the 32 ASCII source characters.
3. Each following record is `u32(N) || ciphertext || tag` using AES-256-GCM and the full 16-byte
   tag. N counts ciphertext **plus tag**, not the length word. AAD is the four length bytes,
   then the **32 decoded bytes** of the pinned digest, then the concatenated ASCII vault ids in
   strict envelope order (26 bytes each, no separators). For discovery only, the last part is
   empty throughout the private exchange. After discovery, both ends use the complete bound set,
   not just the vaults still accessible. Neither digest nor ids are taken from the named peer.
4. Nonce = `C2H1 || u64(counter)` toward the helper or `H2C1 || u64(counter)` toward avault.
   Each direction starts at zero and advances by one per authenticated record; neither nonce nor
   counter is transmitted. No wrap, skip, reset under the same key, or attempt to resynchronize.
5. Record zero from the client has plaintext `client` (six bytes). Only after authenticating those
   exact bytes does the helper send its record zero, plaintext `helper` (six bytes). Only after
   authenticating that reply may the client ask anything. A proof is not an SDK request, a vault
   version or a use for the idle clock.
6. From counter one, except for the fixed commit exchange below, each plaintext is exactly the
   JSON body above, without an inner length. Check
   N **before allocation**: 22 for proofs, 17–65,552 for requests, 17–1,000,016 for replies. Never
   parse unauthenticated bytes. Truncation, failed authentication, a bad proof or framing error
   closes the connection with no diagnostic on the wire. Discard its key. No plaintext fallback,
   even for errors. A malformed or unauthenticated peer cannot renew the session or invoke the SDK.

`tests/vectors/windows_source_pipe.json` is common to Go and Rust. `ikm_hex` is a counting byte
sequence, **not** a service credential; test the record layer independently of token parsing.
`discovery` and `reuse` give complete hellos and records (including length words), expected keys
and the AAD suffix after the length. `reject_reuse_request` gives independent bad inputs in place
of the first request after both reuse proofs. Also reject changed token, source, random, pin or
bound set, a repeated record and an otherwise valid record in the wrong phase.

### Opening, using and ending

- Claim the name before the private proof. Only on that private pair, accept exactly one sealed
  `{"id":1,"op":"open"}`. Use the token and optional binding from bootstrap. Return the normal
  sealed `open` answer. On failure, lost launcher before commitment or failed binding validation,
  end the helper. On success avault confirms acceptance with a sealed `commit` (the six ASCII
  bytes, client counter 2). The helper answers `ready` (five ASCII bytes, helper counter 2), then
  closes both bootstrap handles. No named operation may run before commitment. The bootstrap
  uses no other records.
- On the named pipe allow only `version`, `list`, `item` and `read`. No `open`, token, `vaults`
  or `proven`. Serialize calls. Check the bound vault and active item as above, always obtain a
  fresh version, and require `proof:true` on success. Read the item anew on every use. Normal
  disconnect, including a failed reply write, ends just that connection unless the operation was
  late or terminal. A stalled named peer (5 seconds for the proof or
  20 seconds for the next record or reply transfer) loses only that connection, not the shared
  session. Cancel and drain its outstanding pipe I/O before taking another peer; no retry,
  provider request or idle renewal on its behalf. A private helper ends after its one authenticated use
  (one connection, possibly several requests), also on client loss. A partial answer, provider
  error or timeout is never an invitation to replay the operation.
- On a **new named connection only**, the four bytes `END1` instead of `OPW1` mean exit without
  reply. This needs the owner check but no token, proof or envelope. It cannot return data and
  is never recognized inside a data connection. Service lifetime signal loss also ends the
  process, including during startup, blocked I/O or an SDK operation. Do not infer exit from
  writing `END1`: the service confirms termination.
- End on the terminal errors above. Independently enforce **60 minutes idle and 12 hours from
  process start**, including sleep, using a boot clock that counts suspend. Check while idle,
  before admitting each request and on completion. No new work at either limit; an admitted
  operation may finish. Only a completed authenticated operation resets idle, never a hello,
  proof, invalid input or background timer. A private helper also has a bounded wait for its
  first caller and is stopped by the service as soon as the use ends.

## What it is built from

Go (the toolchain pinned in the workflows), `CGO_ENABLED=0`, `-trimpath`,
`github.com/1password/onepassword-sdk-go` at the version and sum in `go.mod` and `go.sum`. On macOS it
is signed with the hardened runtime and one entitlement,
`com.apple.security.cs.allow-unsigned-executable-memory`, which the WebAssembly runtime needs; nothing
else in avault carries it.
