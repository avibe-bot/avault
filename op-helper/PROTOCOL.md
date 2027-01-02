# avault-op: the small program around 1Password's SDK

`avault-op` is a part of avault. It exists because 1Password's SDK is not Rust: the SDK's core is a
WebAssembly module, run here by a Go program. avault starts it, speaks to it over the two pipes it is
born with, and ends it. Nothing else starts it, and it speaks to nothing but avault and 1Password.

What it holds: the service account token (inside the SDK's client) for as long as it lives, and each
item it reads until the answer is written. It keeps no item after answering. **It cannot wipe its
memory** (Go, and the WebAssembly module's own memory): its END is the wiping. avault therefore ends it
as early as the design allows (`docs/DESIGN.md`).

It has no arguments, no socket, no port, no file of its own. It writes nothing to disk and nothing to
its error output. What it answers is a fixed code, never the SDK's text.

## Start

- Started with no arguments; with any argument it exits with status 3 and does nothing.
- Before it reads the first frame: no core dump (`RLIMIT_CORE` 0; on Linux also `PR_SET_DUMPABLE` 0,
  which also keeps other programs of the same user from reading its memory). If that fails it exits
  with status 3. It sets no parent-death signal: on Linux that follows the THREAD that started it, and
  avault's workers end with their connection. The end of its input is its end (see "End").
- It empties its own environment, keeping exactly `HTTPS_PROXY`, `https_proxy`, `HTTP_PROXY`,
  `http_proxy`, `NO_PROXY`, `no_proxy`. avault gives it nothing else in the first place.
- Every HTTP request of the SDK goes through one gate of ours: `https` only, and only to a host under
  `1password.com`, `1password.ca` or `1password.eu`. The gate counts every request and notes what came
  back; that is how the codes below are told apart, and how Avibe counts against the day's limit.

## Frames

A frame is a 4-byte big-endian length `N`, then `N` bytes of UTF-8 JSON, one object.

- A request is at most 65,536 bytes. An answer is at most 1,000,000 bytes, so that avault's own answer
  to Avibe stays within the 1 MiB frame Avibe reads.
- One request at a time: avault sends the next only after the answer. Every request carries `"id"`
  (an unsigned integer of avault's choosing); the answer repeats it.
- A length of 0 or over the limit, JSON that is not an object, an unknown `op`, an `op` before `open`,
  a second `open`: the helper answers `{"ok":false,"code":"failed"}` if it still can, and exits with
  status 2.

Every answer has `ok`, `id`, and `requests`: the number of HTTP requests sent to 1Password for this
request, failed ones included. A failure has `code`, and may have `statuses` (the HTTP status codes
that were not 2xx, at most 8) and, for `limit`, `retry_after_secs` when 1Password said so.

## Requests

### open

```json
{"op":"open","id":1,"token":"ops_...","vault":"2fvz5lnbcw5tocokeal7uns7sy"}
```

`vault` may be left out. The helper makes the SDK's client and lists the vaults this token opens.

```json
{"ok":true,"id":1,"protocol":1,"requests":3,"may_write":false,
 "vault":{"id":"2fvz5lnbcw5tocokeal7uns7sy","title":"Avibe Test","content_version":14,"active_items":4}}
```

- No `vault` given and the token opens exactly one: that one. More than one:
  `{"ok":false,"id":1,"code":"choose_vault","vaults":[{"id":"...","title":"..."}],"requests":2}`, and
  the helper ends. None: `vault_gone`.
- `vault` given and not among them: `vault_gone`.
- From here on the helper is bound to that one vault. No later request names a vault, and no other
  vault is ever read or listed.
- `may_write`: `true` if 1Password says this token may create, change, archive or delete in that vault,
  `false` if it says it may not, `null` if 1Password does not tell. Never guessed, and never tried out.
  The SDK at this version names a vault's accessors but not which of them a token is, so protocol 1
  answers `null`.
- Codes: `token_refused` (not a service account token, or 1Password does not take it), `unreachable`,
  `limit`, `vault_gone`, `choose_vault`, `failed`.

### version

```json
{"op":"version","id":2}
{"ok":true,"id":2,"requests":1,"content_version":14,"active_items":4,"title":"Avibe Test"}
```

The proof. `content_version` moves at every change 1Password has taken in that vault (a field, a save
that changes a value back, an entry moved out, archived, deleted). It says nothing about a change that
has not reached 1Password yet.

### list

```json
{"op":"list","id":3}
{"ok":true,"id":3,"requests":3,"content_version":14,"title":"Avibe Test",
 "entries":[{"id":"r4wkhxvsbwyaoct5spc7j6qnpm","title":"Example login","category":"Login",
             "hosts":["github.com"],"updated":"2027-01-02T05:16:15Z"}]}
```

- `content_version` is read BEFORE the list.
- Active entries only. No field and no value: listing reads no secret out of 1Password.
- `hosts`: the host of each website written on the entry, lower case, without scheme, port, path or
  query; no doubles, at most 16. What is not a host is left out.
- `updated` is the time of the program that saved the entry, not of its arrival. Compare it for
  DIFFERENT only, never for newer.
- A title is cut at 1,024 bytes. More than 5,000 entries, or an answer over the limit: `too_large`.

### item

```json
{"op":"item","id":4,"item":"r4wkhxvsbwyaoct5spc7j6qnpm"}
{"ok":true,"id":4,"requests":1,
 "item":{"id":"r4wkhxvsbwyaoct5spc7j6qnpm","title":"Example login","category":"Login","version":7,
         "hosts":["github.com"],"updated":"2027-01-02T05:16:15Z",
         "fields":[{"id":"username","title":"username","type":"Text"},
                   {"id":"password","title":"password","type":"Concealed"},
                   {"id":"TOTP_qkkbdqdppgzmysdoxsf3s23n2a","title":"one-time password","type":"Totp"},
                   {"id":"hsnb...","title":"recovery","section":"Extras","type":"Concealed","empty":true}]}}
```

The names of an entry's fields, and no value. (1Password hands out an item only whole, so the values
pass through the helper's memory here too; they are not put into the answer.) Files, notes and the
password history are not in it. At most 256 fields; more: `too_large`.

### read

```json
{"op":"read","id":5,"item":"r4wkhxvsbwyaoct5spc7j6qnpm","fields":["password","TOTP_qkkbdqdppgzmysdoxsf3s23n2a","nope"]}
{"ok":true,"id":5,"requests":2,"content_version":14,"item_version":7,
 "values":[{"field":"password","type":"Concealed","value":"aHVudGVyMg=="},
           {"field":"TOTP_qkkbdqdppgzmysdoxsf3s23n2a","type":"Totp","code":"492817","period":30},
           {"field":"nope","missing":true}]}
```

- `content_version` is read BEFORE the item: the value belongs to a version proven before it was read.
- 1 to 128 field ids, no doubles. One entry of `values` for each, in the order asked.
- `value` is the standard base64 of the value's bytes. A field without a value: `"empty":true`. A value
  over 262,144 bytes: `"too_large":true`. A field the item does not have: `"missing":true`.
- A field of type `Totp` NEVER gives its value (the seed): it gives `code`, computed by 1Password's own
  code, and `period` in seconds. If 1Password cannot compute it: `"failed":true`.
- The item is gone: `not_found`.

## Codes

| code | meaning |
|---|---|
| `unreachable` | 1Password did not answer: no network, no name, no TLS, or our deadline passed |
| `limit` | 1Password's limit of requests is reached |
| `token_refused` | at `open` only: not a token, or 1Password does not take it |
| `revoked` | the token worked in this helper and no longer does |
| `vault_gone` | the token works, the vault is not among those it opens |
| `choose_vault` | at `open` only: several vaults, none named |
| `not_found` | the item is not in the vault (moved away and deleted look alike) |
| `too_large` | more than a limit above |
| `failed` | anything else. It is never a good proof |

How they are told apart, in this order, without reading the SDK's text:

1. Our gate saw a request end without a whole HTTP answer (none at all, or a connection that broke
   while the answer was read) or with a server error (5xx), or our deadline passed: `unreachable`.
2. The SDK's `RateLimitExceededError`, or our gate saw HTTP 429: `limit`.
3. At `open`, the SDK's client does not start otherwise: `token_refused`.
4. A later request failed otherwise. 1Password reports a revoked token to a running client as a plain
   error, so the helper asks again from the start: a NEW client with the same token. It does not start:
   `revoked`. It starts and the vault is not in its list: `vault_gone`. The vault is there and the item
   is not in its list of entries: `not_found`. Otherwise `failed`.

After `choose_vault`, `token_refused`, `revoked`, `vault_gone`, and after a passed deadline, the helper
ends once the answer is written.

## End

- End of input on its pipe: it exits at once with status 0, also in the middle of a request and also
  while an answer waits to be read. This is how avault ends it, and what happens when avault itself
  ends.
- An answer that avault does not read within 20 seconds: it exits with status 2.
- 16 minutes without a request: it exits with status 0. A net under avault's own rule, not the rule.
- Deadlines: one HTTP request 20 seconds; `open` 45 seconds in all; every other request 25 seconds in
  all. avault waits a little longer than that and then kills it.
- Exit status: 0 ended, 2 a broken frame or request, 3 it could not start safely.

## What it is built from

Go (the version in `go.mod`), `CGO_ENABLED=0`, `-trimpath`, `github.com/1password/onepassword-sdk-go`
at the version and sum in `go.mod` and `go.sum`. On macOS it is signed with the hardened runtime and
one entitlement, `com.apple.security.cs.allow-unsigned-executable-memory`, which the WebAssembly
runtime needs; nothing else in avault carries it.
