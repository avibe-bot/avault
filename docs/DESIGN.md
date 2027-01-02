# avault — a Rust custody core for Avibe Vaults

**Status:** Approved · v1 design — this repo is the authoritative home of the design and its implementation.
**Owners:** Vaults workstream · **Upstream consumer:** [Avibe](https://github.com/avibe-bot/avibe) (Vaults)
**Related (in Avibe):** #631 (Vaults P0), #632 (the "base avibe on vt" proposal that prompted this), `avibe/docs/plans/avault-custody-core.md` (the Avibe-side integration notes).

> This document is the full custody-core design. The interactive walk-through lives on the Avibe Show Page; the Avibe-side integration plan (how the Python daemon calls into avault) is tracked in the Avibe repo.

---

## 0. TL;DR

Build **`avault`** — a small, hardened **Rust** key-custody core under the `avibe-bot` org — and make it the only component in Avibe that ever holds key material or performs cryptography. We write it fresh (we do **not** fork `vt`), but we borrow `vt`'s proven ideas: a pure crypto core (`derive_dek` / AEAD-with-AAD / `Zeroizing`) and the "agent-as-DEK-broker" release protocol.

For User Vault, Python orchestrates; it never receives decrypted values or custody keys. The local service consumes only its own runtime credentials through §10.1 and separately receives opened mail through §10.3. Neither interface accepts User Vault records. The browser account channel has a separate machine-rooted handshake interface (§10.2).

`avault` integrates the same way `askill` does: a dependency that `vibe runtime prepare` ensures, resolved on `PATH`, surfaced in Settings · Dependencies.

Two **trust roots**, chosen per secret:

- **Standard tier (machine-rooted):** the root key lives on the machine (hardware keystore where available, cross-platform file-store fallback). Headless use is allowed. Protects at-rest/disk-theft and keeps values out of the LLM, but does **not** survive a compromised machine.
- **Protected tier (human-rooted):** the root (VMK) is wrapped by a factor only the user can supply in the browser (passkey-PRF or password). The machine alone cannot decrypt. **No headless use.** Survives a compromised machine.

---

## 1. Background & motivation

### 1.1 Where Vaults P0 (#631) stands

P0 ships the **standard tier** in Python:

- Envelope encryption in `storage/vault_crypto.py`: a random per-secret DEK encrypts the value (AES-256-GCM); the DEK is wrapped under a 32-byte **machine key** at `~/.avibe/state/vault/machine.key` (mode 0600).
- Short-lived CLI processes (`vibe vault set/list/run/fetch/request/export/inject/key`) do direct-DB + direct-crypto; no daemon.
- Delivery modes: `run` (child env) and `fetch` (brokered HTTP); `export`/`inject` are help-only.
- The core invariant: **the model handles secret _names_; the platform handles secret _values_.** `$<NAME>` dynamic-ask wakes the agent with a name only; `vault_secrets` is denylisted in `data query`.

P0 is correct for what it is, and it should ship as-is. This document is about **P1+**.

### 1.2 The gaps P0 leaves open

1. **In-memory key hygiene (Python).** The machine key is an immutable `bytes`: it cannot be zeroized, it is copied into OpenSSL (a copy we do not control), and it is exposed to swap / coredump / ptrace with no `mlock` / `PR_SET_DUMPABLE` guard. This is a structural limit of Python's object model (immutability + GC + interning), not a patchable code smell.
2. **The protected tier needs a factor not on the machine.** P0 leans on a browser passkey, which is unavailable in headless / native / IM-only contexts.
3. **The signing oracle must stay outside Python.** Keypair signing (ETH/BTC secp256k1) belongs in `avault` behind the `SignerProvider` seam so Avibe can request signatures without ever receiving private keys.

### 1.3 Why a Rust custody core

For classic memory safety (no UAF/overflow) Python is already fine. The decisive difference is **secret-in-memory hygiene**: deterministic destruction, controlled copies, zeroization, page-locking, constant-time comparison. Python's object model structurally cannot deliver these; Rust can (`zeroize`, `subtle`, `mlock`).

The danger of weak hygiene scales with **how long a secret lives × how often it is reused × whether it is a key**:

- A **long-lived master key** held in Python is catastrophic — one key, alive for the whole daemon lifetime, unlocking every secret, un-zeroizable, GC-copied, swappable.
- A **transient single value** crossing one request handler is a different magnitude — bounded, single-secret, single-request.

The User Vault invariant is therefore not that no byte ever touches Python. It is that Python orchestrates: it never receives decrypted values or custody keys, performs User Vault decryption or keeps reusable User Vault secret state.

### 1.4 Why a fresh project, not a fork of `vt`

`vt` (≈6.7k LOC Rust) is an excellent reference and validates our design, but it is built for a different principal:

- Its **principal is a human at a Mac**; ours is an **autonomous agent**.
- Its **custody surface is macOS-only** (`server_macos/` is ≈54% of the codebase: Keychain, Secure Enclave/Touch ID, the 1.8k-LOC SSH-agent that also embeds its `AuthCache`, FIDO2). Only the ≈1.1k-LOC pure core (`derive_dek`, AEAD+AAD, the v2 envelope, `Zeroizing`) is cross-platform and directly reusable.
- Its trust anchor is **Touch ID**; ours must be **browser passkey/password + a cross-platform machine store**.
- Its signer is **SSH-agent (Ed25519/RSA/ECDSA)**; we need **secp256k1 (ETH)**.

Forking it means inheriting the macOS shell we would rip out, while still rebuilding the cross-platform custody we actually need. Writing fresh lets us own a clean core shaped to our model and borrow `vt`'s ≈1.1k-LOC of proven crypto ideas directly. (See Appendix A.)

---

## 2. Goals & non-goals

**Goals**

- One hardened Rust component is the sole holder of key material and sole crypto engine.
- For User Vault, Python never holds custody keys, decrypts or holds reusable secret state.
- Cross-platform (macOS / Linux / headless), local-first.
- Two explicit trust roots selectable per secret.
- Integrate as a `vibe runtime prepare` dependency, mirroring `askill`.
- An ETH/BTC-first signer with exact-message Ed25519/Solana support and a path to hardware/external signers.

**Non-goals (now)**

- Replacing the P0 Python standard-tier path before P1 lands. P0 ships first.
- Third-party custody (MPC providers, WalletConnect, 1Password import) — deferred.
- A general multi-backend custody abstraction. We commit to one core (`avault`) behind the seam Vaults already designed; we do not build a plugin framework.

---

## 3. The fundamental law

> **Headless autonomous use ⟺ the decryption capability lives on the machine.**

If a secret must be usable by an unattended agent, the machine must be able to decrypt it without a human present — which means the key (or a path to it) is on the machine. You cannot have both "no human needed" and "key not on the machine." There is **no perfectly safe place** for a key that must support headless use; the honest answer is to **tier secrets by value** and pick the trust root per secret.

(Moving the root to a remote KMS/HSM only relocates the problem: the machine still holds a bootstrap credential to call it, and it breaks local-first. Noted as an escape hatch, not the default.)

---

## 4. The two trust roots (tiers)

### 4.1 Standard tier — machine-rooted

- **Where the key lives:** the strongest implemented OS store where available — macOS Keychain, Linux TPM2 sealing, then the file-store floor as the headless fallback (0600 + `mlock` on Unix; protected owner-only DACL + `VirtualLock` on Windows). On macOS and Linux, `auto` preserves existing `machine.key` installs by loading the file key first and mirroring it into the stronger store when possible. If the stronger store is unavailable, `auto` only falls back to a file key when one already exists, or on first use when there is no stronger store available. If file and stronger-store keys both exist but differ, `auto` refuses to choose silently.
- **How it decrypts:** `avault` asks the selected store to release/use the master key. The macOS Keychain backend stores a regular generic-password item without user-presence / biometry access control, creates the item with no-clobber semantics, and hardens process crash-dump behavior before reading raw Keychain bytes. The Linux TPM backend stores only TPM2 sealed-object blobs on disk and seals/unseals in-process through TSS/ESAPI rather than handing key material to a subprocess; it deliberately does not bind the object to PCRs, a PIN/password, or user-presence policy, so standard-tier use remains headless while the OS user has TPM access. Every Keychain call except the explicit `avault key authorize` runs with Keychain user interaction disabled, so neither the one-shot CLI nor the resident agent can raise a Keychain dialog. When macOS needs its one-time application-access approval (for example for a newly installed or re-signed binary), the call fails with a hint to run `avault key authorize`; that is not a per-use Touch ID / passcode policy (Appendix C · Keychain authorization). Future Secure Enclave backends can make the wrapping key non-extractable while still avoiding per-use human authentication.
- **Headless:** yes. This is the point of the tier.
- **What it protects:** at-rest encryption (a stolen disk/backup is useless); other processes (with a hardware store + ACL); swap/coredump; and values never enter the LLM, transcript, or Python's persistent state.
- **What it does _not_ protect:** a machine compromised under your own UID. An attacker running as you can, while you are present/unlocked, coerce a decryption. Hardware keystores make the key **non-extractable**, but **use can still be coerced while unlocked.** The real boundary here is the OS account + the hardware element, not cryptography.
- **Use it for:** API keys an agent uses headlessly.

### 4.2 Protected tier — human-rooted

- **Where the key lives:** the machine stores only the **wrapped VMK** (`wrapped_vmk`). The machine alone cannot unwrap it.
- **How it decrypts:** only in the browser, with the user's factor.
  - **Password:** `scrypt(password, salt)` → KEK → unwrap VMK locally (WebCrypto).
  - **Passkey:** WebAuthn **PRF extension** → the authenticator (Touch ID / security key) returns a stable per-credential secret → unwrap VMK. Without the physical authenticator + the user gesture, the VMK cannot be derived.
- **Headless:** no. Each use requires a live browser unlock ceremony.
- **What it protects:** disk/backup theft, **and a compromised machine** (the attacker cannot produce the passkey gesture).
- **Cost:** no unattended use.
- **Use it for:** signing keys and crown-jewel secrets.

| | Standard (machine-rooted) | Protected (human-rooted) |
|---|---|---|
| Root key at rest | master key in hardware keystore / cross-platform file store | only `wrapped_vmk`; machine can't open it |
| Unlock factor | none (OS account + hardware element) | passkey-PRF or password, **in browser** |
| Headless use | ✅ yes | ❌ no |
| Survives stolen disk | ✅ | ✅ |
| Survives compromised machine | ❌ | ✅ |
| Plaintext ever in Python | transient on create (acceptable) — or 0 with blind box | **never** |
| Typical secret | API keys | signing keys, crown jewels |

---

## 5. The blind-box boundary

For User Vault blind boxes, `avault` holds a keypair; its **public key** is known to the browser. The rule:

> `avault` holds an **X25519** keypair; its public key is published to the browser via the daemon. Sensitive User Vault input crossing the machine boundary is **sealed to that public key with HPKE** (RFC 9180 — DHKEM-X25519-HKDF-SHA256 / AES-256-GCM), producing an opaque envelope `{enc, ct‖tag}`. Python only ever relays a **blob it cannot open**. `avault` is the sole opener — and **plaintext only goes _into_ `avault`; it never comes back _out_ to Python.** `avault` returns only ciphertext, delivery side-effects, exit codes, or signatures. (Protected-tier callers must **pin / attest** `avault`'s public key — see §11.4.)

On these paths Python carries only blind boxes and ciphertext; the **keys** (machine key, VMK, DEKs, `avault`'s private key) are never in Python, and User Vault verbs never return decrypted values. The separate consuming principals in §§10.1 and 10.3 cannot use those interfaces to open a blind box.

### 5.1 What Python holds on each path

| Path | Source does | Python holds | `avault` does |
|---|---|---|---|
| Standard create | seals the value to `avault`'s pubkey | a blind box | open → re-wrap under machine key → returns **ciphertext** to store |
| Protected create | encrypts under VMK in the browser | ciphertext | not involved |
| Standard deliver | — | the DB ciphertext | unwrap with machine key → inject → returns **exit code** |
| Protected deliver | passkey unlock → releases the per-record **DEK**, sealed to `avault` | a blind box | open → decrypt DB ciphertext → deliver → returns **result** |

In every row Python holds only ciphertext or a blind box. (The standard-create row can instead accept a transient plaintext POST; see §11.3.)

---

## 6. Components & responsibilities

```
┌────────────┐   blind box / signature   ┌──────────────────────┐
│  Browser   │ ───────────────────────►  │  Avibe daemon (Py)    │
│ (factor,   │ ◄───────────────────────  │  metadata + relay     │
│  unlock,   │   avault pubkey, ciphertext└──────────┬───────────┘
│  signing)  │                                       │ blind box / ciphertext
└────────────┘                                       │ (never plaintext/keys)
                                                      ▼
                              ┌────────────────────────────────────┐
                              │  avault (Rust)                      │
                              │  • avault-core: AEAD+AAD, derive/   │
                              │    wrap DEK, Zeroizing              │
                              │  • avault-store: master/VMK store   │
                              │  • CLI (one-shot) + agent (resident)│
                              └───────┬───────────────┬─────────────┘
                                      │               │
                              master/VMK store     child process
                              (keychain/SE/TPM/      (env / file / HTTP egress)
                               file+mlock)
```

| | `avault` (Rust) | Avibe daemon (Python) |
|---|---|---|
| Key material | machine key / VMK / DEKs / its own keypair | **never holds any** |
| Crypto | seal, open, sign, release-DEK | **never performs any** |
| Storage | cross-platform master/VMK store | `vault_secrets` DB: ciphertext columns + all metadata |
| Metadata / orchestration | none | tags, links, audit, requests, REST/UI, `$<NAME>`, IM approval cards, grant bookkeeping |
| Delivery | run (child env) / fetch (HTTP egress) / inject (file) | initiates only; never touches plaintext |

The DB (`vault_secrets` and friends) stays Python-owned and is the source of truth for **metadata**. `avault` never touches SQLite; Python passes it ciphertext blobs and gets back ciphertext or results.

---

## 7. End-to-end flows

Running example: secret **`OPENAI_API_KEY`** (standard tier); task: over Slack you tell the agent "run `sync.py`," which needs the key.

Through-line legend: 🔓 plaintext · 📦 blind box (sealed to `avault`) · 🔒 ciphertext · 🗝️ key material.

### 7.1 Create

**Standard tier (blind-box variant, recommended):**

1. Browser collects name + value; 🔓 plaintext is in the browser only.
2. Browser **seals the value to `avault`'s pubkey** → 📦; `POST /api/vault/secrets` carries the blind box.
3. Daemon relays 📦 to `avault` (it cannot open it).
4. `avault`: open 📦 → read/unlock master key from the selected store → fresh DEK → AES-256-GCM encrypt (random nonce, **AAD = `name + scheme + version`**) → wrap DEK under master key → zeroize plaintext + DEK → return 🔒 `{ciphertext, nonce, wrap_meta}`.
5. Daemon writes the row to `vault_secrets` (ciphertext, wrap_meta, preview `…last4`, `protection=standard`, audit `created`). 🔒 only; no plaintext, no key persists in Python.

**Protected tier:** step 2 is the **browser encrypting under the VMK** (it unlocks the VMK with the passkey/password first, or uses an existing VMK session) and the POST body is already 🔒. Python never sees plaintext at all.

### 7.2 Authorize

The agent (a child process of the daemon) knows it needs the **name** `OPENAI_API_KEY`, not the value.

1. Agent invokes the use, e.g. `vibe vault run --env OPENAI_API_KEY -- python sync.py` — it passes the **name**.
2. Daemon checks for an active **grant** covering this secret / session / not expired.
   - **Hit (within TTL):** skip approval, go to §7.3.
   - **Miss:** the daemon pushes an **ApprovalCard** to the current session surface (Web chat card / IM interactive message):

     ```
     🔐 Agent wants to use a secret
     Session: #sync-task  (Claude Code)
     Secret:  OPENAI_API_KEY        ← name only, never the value
     For:     python sync.py        ← the exact command
     Egress:  local child process (no network)
     [✅ Approve once] [⏱️ 15 min · this session] [🚫 Deny]
     ```
3. **Only the user, in the browser/IM, can approve.** Neither the agent nor the daemon can self-grant.
4. On approval the daemon records a **grant** with a first-class `grant_id`, a fixed approved protected-secret snapshot, the session binding, and `expires_at`. Within the TTL the same session reusing the same grant is not re-prompted; a different session / secret set / expiry re-prompts.

Honest boundary: this protects the value from entering the LLM context / transcript / Python, and lets the user **see the exact command** the agent will run. It is not a defense against a fully compromised agent the user blindly approves; the human-reviewed command is that line of defense.

### 7.3 Decrypt & deliver

**Standard tier:**

1. Grant active. Daemon reads the row's 🔒 ciphertext + wrap_meta from the DB and hands them to `avault` with "deliver via run, command = `python sync.py`."
2. `avault`: read master key → unwrap DEK → AES-GCM decrypt + verify AAD → 🔓 plaintext in a `Zeroizing` buffer.
3. `avault` **forks `python sync.py`** with `OPENAI_API_KEY=<plaintext>` in the child's environment, waits, then zeroizes plaintext + DEK.
4. Daemon receives only the **exit code** and writes a value-free `delivered` audit row.

🔓 plaintext lived only in `avault`'s memory (wiped) and in `sync.py`'s environment. It never entered Python, the LLM context, or Slack.

**`fetch` variant:** `avault` makes the HTTP request itself, attaching the secret at egress (header/bearer/query), and returns only the response body. The value never reaches a child env or Python.

**Protected tier (DEK blind-box):** see §8.2 — the browser releases the per-record **DEK** sealed to `avault`; `avault` decrypts the DB ciphertext and delivers; the value materializes only inside `avault` for that one approved use.

---

## 8. Signing & the protected tier specifics

The pivotal distinction:

> A secret **value** (API key) is itself secret and must reach a machine-side consumer. A **signature** is public — so you never need to move the private key. **Sign where the key is unlocked.**

### 8.1 What the browser produces — a key, not a value

On a protected unlock the browser releases the **per-record DEK** (scoped to the grant), **not** the plaintext value and **not** the VMK:

- Browser pipeline: factor → KEK → unwrap **VMK** → unwrap the secret's `wrapped_dek` → **DEK (32 bytes)**. It never needs the bulk ciphertext.
- Releasing the per-record DEK (least privilege) — not the VMK — means `avault` can decrypt exactly the approved secret(s), not everything.
- Keeping the value out of the browser JS heap is deliberate; the value should materialize in `avault`, not in the browser.

### 8.2 Delivering a protected value

Browser seals the DEK to `avault`'s pubkey → 📦 → daemon relays → `avault` opens, decrypts the DB ciphertext with the DEK, and delivers. For a grant, the browser releases the grant's protected DEK-set; `avault` caches it under `grant_id` for the TTL (resident agent, §12). The value materializes only inside `avault`.

### 8.3 secp256k1 signing — sign a digest, not a transaction

`avault` is chain-agnostic: callers compute the exact 32-byte digest/sighash and
choose a named secp256k1 output scheme. Phase A implements:

- `ecdsa-secp256k1-recoverable` for ETH-style signatures (`r || s` plus recovery id).
- `ecdsa-secp256k1-der` for BTC legacy/SegWit DER signatures.
- `schnorr-secp256k1-bip340` for raw BIP340 compatibility (unchanged).
- `schnorr-secp256k1-bip341-keypath` for BIP86 key-path signing of the existing
  empty-script-tree Taproot output keys. No merkle-root field or script-tree signing is
  supported by this additive scheme.

Standard-tier signing unwraps a signing-key envelope with the machine master key.
Protected-tier signing opens a browser-released DEK blind box, uses that DEK to
open the signing-key envelope, signs the digest, and wipes the private key. In all
cases the private key never leaves `avault`; the output signature is public.

Honest constraints:

- **secp256k1 is not supported by Secure Enclave / passkeys (all P-256).** A local
  secp256k1 key is therefore software key material once its envelope is opened.
  Hardware-wallet / WalletConnect support belongs behind the deferred `external`
  `SignerProvider` seam.
- Protected-tier local signing still materializes the private key inside `avault`
  for one operation. The protected boundary is that Python never receives the key
  or plaintext and the machine cannot open the key envelope until the browser
  releases the per-record DEK blind box.

### 8.4 If you want unattended signing

Set the signing key to the **standard tier** and have **`avault` sign** with a
machine-rooted key. Weaker (the machine can sign while you are away) but enables
automation. Choose the tier by the signing key's value.

This maps onto the `SignerProvider` ladder: **local** (`avault` opens the signing
key envelope and signs) → **external** (hardware wallet, strongest, deferred) →
**mpc** (deferred). Ed25519-class chains are a direct local extension later; they
are out of scope for Phase A.

Unifying principle:

> **Value → browser releases the DEK; `avault` decrypts & delivers (value materializes in `avault`).**
> **Signature → sign at the unlock point (browser); return only the signature (the private key never moves).**

---

## 9. Authorization & grants

- **ApprovalCard** (§7.2) is rendered on the current session's surface (Web chat / IM). It shows the agent/session, the secret **name**, the exact command/host, the requested scope, and TTL options. It never shows the value.
- **Grant-id grants:** `grant_id` identifies one user-approved, session-bound, time-limited protected-secret set. Recorded by the daemon; suppresses re-prompts within the TTL.
- **DEK cache (resident agent, P2):** after the first release, `avault` caches protected delivery DEKs by `{grant_id, name}` for the grant TTL. Repeated uses in the window don't re-hit the browser unlock flow or re-prompt. The daemon proves it is the authorized caller via `SO_PEERCRED` (peer credential on the socket) — not a shared token. On expiry the cache is cleared and zeroized.

Generalized from `vt`'s `AuthCache` rigor: strict TTL with **no** sliding refresh, idempotent grants, PID-reuse defense, lock-clears-the-cache — but re-keyed from `{TTY/app}` to `grant_id` and fed by the UI/IM approval path alongside (or instead of) a biometric one.

---

## 10. Envelope & crypto

- **Keep the P0 `wrap_meta` column shape** (`{scheme, wrapped_dek, dek_nonce}`): storing `wrapped_dek` gives **cheap master rotation** (re-wrap DEKs without touching ciphertext) and does not break the P0 DB. We do **not** adopt `vt`'s pure-derive model (`derive_dek(master, salt)` with nothing stored), which forces a full re-encrypt on every master rotation. The hygiene win comes from Rust owning the key + crypto, which is orthogonal to the envelope shape.
- **Borrow from `vt`:** AES-256-GCM with AAD binding so ciphertext can't be transplanted between records. Standard-tier envelopes use `name + scheme + version`; browser-sealed protected values use the protected-record v2 canonical JSON AAD that binds `domain`, `name`, `record`, `scheme`, and `version`.
- **The AAD `name` is a record name.** A record is one encrypted value. Avibe multi-field secrets give each field its own record:
  - a secret's default field uses the bare secret name (`GITHUB_LOGIN`);
  - an extra field uses `<secret>.<field>` (`GITHUB_LOGIN.username`), so record names match `^[A-Za-z_][A-Za-z0-9_]*(\.[a-z][a-z0-9_]{0,63})?$`.

  avault treats the name as an opaque UTF-8 string in envelope AAD, blind-box AAD, operation hashes, and the grant DEK cache key. It must not narrow it to a shell name; only env and inject target names are validated as shell names. Because every envelope binds its record name, a field cannot be opened as another field or as the default value. Keypair records have no fields. Vectors: the `GITHUB_LOGIN.username` cases in `tests/vectors/p2_core_crypto.json`. Avibe contract: `avibe/docs/plans/2026-10-13-vault-multi-field-secrets.md`.
- **Protected tier:** VMK wrapped by N factor-copies (password via scrypt; passkey-PRF copies added browser-side), each secret's DEK wrapped by the VMK — the format already prototyped in `storage/vault_protected.py` and `ui/src/lib/vaultCrypto.ts`, now produced/consumed across the browser ↔ `avault` boundary. Protected value opens reconstruct the v2 AAD from `wrap_meta.record_meta` (`static` or `keypair` public key), `scheme`, and `v`.

### 10.1 System credentials: a separate machine-rooted domain

Avibe is the authorized consumer of its own runtime credentials, like the target of a
`deliver run`, not an orchestrator relaying somebody else's secret. `system unseal` may
return those values to the local caller. It never returns a User Vault value, signing key,
DEK or master key. The runtime is responsible for not persisting or logging the plaintext;
avault does not implement Avibe's config migration or change the `vault_secrets` table.
As with other standard-tier operations, this does not protect against a hostile same-UID
process that can access the unlocked store or socket.

Each field has a distinct key `sys.<domain>.<provider>.<instance>.<field>`: exactly five
segments, the last four each 1–64 ASCII lowercase letters, digits, `_` or `-`, at most 256
bytes total. One field gets one random 32-byte DEK. Both AES-256-GCM operations (value
under DEK, DEK under machine master) authenticate the same UTF-8 JSON, sorted keys, no
spaces or newline, with independent random 12-byte nonces. For example:

```json
{"domain":"avault:system-secret:aad:v1","key":"sys.im.slack.default.bot_token","scheme":"machine-aesgcm-v1","version":1}
```

There are **no AAD fallbacks**. Removing the outer metadata cannot make the record usable
in a User Vault operation, and adding system metadata to an old P0, P1 or protected
record cannot make `system unseal` open it. A User Vault reader also rejects an explicit
`domain: "system"` before opening. See `crates/avault-core/tests/fixtures/system_secret_aad_vector.json`.

### 10.1a External sources: a machine-rooted token, never a deliverable credential

A 1Password service account token opens one or more vaults. Avibe stores an opaque
**source envelope** and metadata, not a mirror of its fields. The browser seals
the token to the resident agent's `pubkey` on macOS and Linux. The Windows
contract in Appendix C substitutes a one-shot recipient, an account lock and a
different helper transport. On the resident path the agent checks the home-issued
approval, opens the blind box, asks the pinned helper which vaults are shared
and binds the token to **all** of them. No verb returns the token, not even `system
unseal`, `rebox`, or delivery. No generic `seal` box opens as a connection or
vice versa. Provider `onepassword`, source `[0-9a-f]{32}` (128 random bits from
the page), vault ids `[a-z0-9]{26}`. `vaults` is a strictly ascending array of
1–64 ids: reject duplicates, empty lists and unsorted input at decode, before
loading a store key or attempting AEAD. Never normalize. The envelope has
exactly these fields:

```json
{"v":1,"domain":"external-source","provider":"onepassword","scheme":"machine-aesgcm-v1","source":"00112233445566778899aabbccddeeff","vaults":["abcdefghijklmnopqrstuvwxyz","zzzzzzzzzzzzzzzzzzzzzzzzzz"],"ciphertext":"…","nonce":"…","wrap_meta":"…"}
```

Both layers use §10.1's DEK, nonce and `wrap_meta` conventions, including a
strict v1 metadata string. After checking every component, both authenticate
the **same** UTF-8 JSON (sorted keys, no whitespace or trailing newline):

```json
{"domain":"avault:external-source:aad:v1","provider":"onepassword","scheme":"machine-aesgcm-v1","source":"00112233445566778899aabbccddeeff","vaults":["abcdefghijklmnopqrstuvwxyz","zzzzzzzzzzzzzzzzzzzzzzzzzz"],"version":1}
```

No AAD fallback. Adding, removing or changing outer tags cannot move either
layer to another domain. See `tests/vectors/external_source.json`.

`avault-op` is part of avault's custody boundary, not a daemon or an Avibe
plugin. See `op-helper/PROTOCOL.md`. The resident agent starts the Go/SDK
process without arguments in `/`, with two private close-on-exec pipes, null
stderr and only `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` and their lowercase
forms. The SDK's WebAssembly core runs in that process. No caller can choose
the executable or digest. For each start avault hashes the opened sibling
`avault-op-<first 12 hex>` against the complete build-time SHA-256. Linux
executes that descriptor through `/proc/self/fd`; macOS copies those bytes into
its own 0700 directory under the socket directory, rechecks the copy and
removes differently named old copies. On macOS the source and run helpers
share one spawn lock, only across pipe creation and spawn: neither can inherit
the other's pipes before close-on-exec is set. The source helper alone needs
the Mac JIT memory entitlement. Input closes on stop, forget, loss of all access or
helper expiry (one hour idle, twelve hours maximum age, including sleep).
The helper’s own 65-minute idle and 12-hour-5-minute age limits use wall
clock time and can slip if that clock is set back. The agent enforces its
shorter limits independently on `BootInstant`.
The agent allows two seconds for exit before killing and reaping. Requests have a
whole-exchange deadline (50 seconds for open, 30 otherwise), then kill. The
helper disables core dumps before input, also disabling dumpability on Linux.

### 10.2 Browser account channel static identity

The verified one-shot `browser-channel provision` operation generates a random X25519
static key and returns its public key and a sealed key record. It derives the AES-256-GCM
wrapping key from the machine root using HKDF-SHA256 with the 32 raw pairing epoch bytes
as the salt and `avault:avibe.browser.v2:static-key:v1` as the info. The pairing epoch is
also the AEAD associated data. The sealed record contains a 12-byte random nonce, the
32-byte encrypted static key and the 16-byte tag. User Vault blind boxes and system
credentials have separate keys and formats.

`browser-channel respond` opens the record only for its supplied `pairing_epoch` and
checks that the derived public key matches `public_key`. It processes the fixed
`Noise_NK_25519_AESGCM_SHA256` pattern with the `avibe.browser.v2` prologue and an empty
payload in each flight. The only success fields are `flight2`, `receive_key`, and
`send_key`. Send and receive are relative to the responder. Both flight input and output
are 48 bytes. The public key, sealed record and binary flights and keys use canonical
unpadded base64url. The pairing epoch is 64 lowercase hexadecimal characters. Unknown
request fields and non-contributory X25519 inputs are errors.

Avibe owns the current pairing and retirement state, then uses the session keys for its
existing transport and account admission. The static private key is only held by the
hardened one-shot helper. The helper wipes the secret buffers it owns. The model has the
same OS account boundary as other machine-rooted operations. It depends on Avibe to
refuse retired epochs, and does not claim that replacing both config and custody state
with an old backup can be prevented locally.

### 10.3 Mail identity

A letter is not a Vault secret. The local Avibe mail service is the consuming principal of one-shot `mail open` and `mail open-piece`. Only an authenticated mail slot and a correctly signed letter or peer piece addressed to it can return content to that service. This is not sender trust, a grant, Agent delivery, `system unseal` or a general decryption or signing facility. No private key is returned. Admission, directory continuity and mailbox access belong to Avibe. The machine-rooted OS-account boundary and its same-UID limits apply.

**Encoding and binding.** `LP(b) = u32be(len(b)) || b`, `D(s) = ASCII(s) || 00`, `H = SHA-256`.
Numbers in byte layouts are hex. Use decoded bytes throughout. JSON binary strings are
unpadded base64url; decoding then re-encoding must give exactly the original text.
`I` is the backend's exact case-sensitive instance ID (1–128 ASCII letters, digits, `_` or
`-`). `O` is the live paired backend's canonical HTTPS origin, at most 512 ASCII bytes:
`https://` plus lowercase DNS A-labels without a final dot, canonical dotted IPv4, or
bracketed lowercase RFC 5952 §4 IPv6. No zone or IPv4-mapped address, including all-hex
spellings. Include only a non-default decimal port 1–65535 without leading zeros; omit
443. Reject userinfo, path (even `/`), query, fragment, escapes, backslashes and whitespace.
Do not normalize a supplied binding or accept one from the relay.

**Keys and slot.** Generate independent, uniform X25519 input `x` (32 bytes, pre-clamp),
Ed25519 seed `a` (32 bytes) and nonce `N` (12 bytes) from the OS CSPRNG. `X` and `A` are
the corresponding public keys. For the 32-byte machine master `M`:

```text
K = H(D("avibe-mail:key:v1") || X || A)
proof = Ed25519.Sign(a, D("avibe-mail:register:v1") || LP(I) || X || A)
B = LP(O) || LP(I)
salt = H(D("avault:mail:slot-salt:v1") || B)
W = HKDF-SHA256(IKM=M, salt=salt, info=D("avault:mail:slot-key:v1"), length=32)
aad = D("avault:mail:slot-aad:v1") || 01 || B || X || A || K
sealed_slot = 01 || N || AES-256-GCM.Seal(W, N, x || a, aad)
```

The slot is exactly 93 bytes including the 16-byte tag. Authenticate it and compare all
three re-derived public values in constant time. No other version, wrap, AAD or old key
fallback. Replace both keys together. Pairing epoch fences use, not wrapping. Attest
from the saved slot immediately before **every** registration attempt; never cache the
proof. It binds the pair to the authenticated instance ID, not an origin, challenge,
current receive-key possession at the server, or authority to update the directory.

Check local, registration, recipient and embedded keys before use; recompute IDs. For
all X25519 inputs including `enc`, require 32 bytes, bit 255 clear and little-endian
`u < 2^255 - 19` before decoding. Reject error or all-zero output for a clamped probe
with 32 copies of `08` and for actual DH. Never expose the probe. For pure RFC 8032
Ed25519, require canonical decompression/recompression, non-small order **and** prime
subgroup membership for both `A` and signature `R`. Require exactly 64 bytes `R || S`,
little-endian `0 ≤ S < L`, and individual `verify_strict` for both transcripts.

**Letters.** RFC 9180 Base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.
`V = 01`, `P = 00 00 20 00 01 00 02`. `U` is the 16 bytes in printed hex order of a
fresh lowercase, hyphenated RFC 9562 UUIDv4 (same `letter_id` on retry). Recipient
`I_r, K_r` come from the checked local slot on open. For sender `J, K_s`:

```text
T = V || P || LP(I_r) || K_r || U
signed = D("avibe-mail:letter:v1") || kind || LP(J) || K_s || T || H(content)
sig = Ed25519.Sign(sender_signing_seed, signed)
01: V || 01 || LP(J) || X_s || A_s || LP(content) || sig
02: V || 02 || LP(J) ||        A_s || LP(content) || sig
```

- `01`: only the slot's own instance may seal, `J != I_r`, `K_s` as above. Content
  1–49,152 bytes; unpadded length `m = 138 + len(J) + len(content)`.
- `02`: open only. `J = smtp.avibe.email`, no `X_s` or placeholder,
  `K_s = H(D("avibe-mail:gateway-key:v1") || A_s)`. Content 1–1,048,576 bytes;
  `m = 122 + len(content)`. A signature alone does not authorize the gateway.

Append zeros to exactly `f = 4096` if `m ≤ 4096`, `16384` if `4096 < m ≤ 16384`, else
`65536 × ceil(m / 65536)`. Seal once at sequence zero with fresh encapsulation, ASCII
info `avibe-mail:seal:v1` **without NUL**, and `aad = D("avibe-mail:aad:v1") || T`.
Wire `enc || ct` is `32 + f + 16` bytes including tag (max 65,584 or 1,114,160).
Bound sizes before allocation. Authenticate before parsing, require the smallest bucket
and all-zero remainder, and verify the sender signature before releasing any content.
See [the shared synthetic known answers and rejection cases](../tests/vectors/mail_v1.json).

**File pieces.** Each piece gets a fresh Base encapsulation, including on retry. Use
`V, P, U, T` and the key checks above. There is no file key. The sender is always an
instance, with `J, X_s, A_s, K_s` from its authenticated slot.

- `03`: peer recipient, `I_r != J`, `K_r = H(D("avibe-mail:key:v1") || X_r || A_r)`.
  `open-piece` accepts only this kind; derive `I_r, K_r` from the authenticated local slot.
- `04`: seal only to `I_r = smtp.avibe.email`. Avibe supplies the pinned X25519 `X_gw`
  (not the gateway signing key). Check `X_gw` and require its supplied fingerprint to
  equal `K_r = H(D("avibe-mail:gateway-seal-key:v1") || X_gw)`. Only the server opens
  this kind and it must match the sender's current registered pair.

```text
M = file_sha256 || u32be(piece_index) || u32be(piece_count) || u64be(file_len)
info = ASCII("avibe-mail:piece-seal:v1")                         (no NUL)
aad = D("avibe-mail:piece-aad:v1") || kind || T || M
signed = D("avibe-mail:piece:v1") || kind || LP(J) || K_s || T || M || H(piece)
frame = V || kind || LP(J) || X_s || A_s || M || LP(piece) || Ed25519.Sign(a_s, signed) || zeros
```

`M` here is 48 bytes of metadata, not the machine master. Both directions enforce
`0 ≤ file_len ≤ 2,000,000,000`, `C = 16,777,216`, `piece_count = max(1, ceil(file_len / C))`,
`0 ≤ piece_index < piece_count` and `len(piece) = min(C, file_len - piece_index × C)`.
For one piece require `H(piece) = file_sha256`, including the empty file. For multiple
pieces Avibe must verify the whole file's length and digest after assembly. Before
accepting any piece it must also compare the returned sender ID and both keys with
those that signed the naming letter. A valid signature alone does not establish this.

Unpadded length `m = 186 + len(J) + len(piece)`. Pad to exactly
`f = 65,536 × ceil((314 + len(piece)) / 65,536)` even for a short ID. Thus the wire
`enc || ciphertext || tag` is `32 + f + 16` bytes independent of sender length:
65,584 for an empty file and 16,842,800 for a full piece. Use one wiping allocation;
check exact wire length and `enc` before opening in place. Verify the authenticated
frame, expected metadata, length, zero padding and strict signature before returning
any bytes. Letters and pieces are separate at info, AAD and signature layers.
See [the shared piece vectors](../tests/vectors/mail_piece_v1.json).

**Limits.** The relay sees routing, lengths and timing. First contact trusts the directory;
a malicious directory can substitute keys then. Pin thereafter; changes need owner
confirmation. The service sees plaintext and may store admitted mail. Keep held mail
sealed; no Agent, Bot, grant, browser or `sys.*` operation can request the opener through
Avibe. Only separately authorized mailbox reads may disclose content to a Bot. Never log
bodies or helper payloads. No defense against hostile same-UID code, root plus slot theft,
inherited mailbox data or full-state rollback. No forward secrecy or cryptographic recall.
Replacing a slot makes old sealed mail unreadable; settle holds or obtain consent first.

---

## 11. Memory hygiene — why Rust, and the honest residuals

### 11.1 Why Python can't

- `bytes`/`str` are **immutable** → no in-place overwrite; you wait for GC and can't verify erasure.
- GC may **move/copy** objects; small strings may be **interned**.
- Passing into the crypto lib makes an **OpenSSL C-side copy** Python doesn't manage.
- No `mlock` → pages can **swap** to disk; no `PR_SET_DUMPABLE=0` → **coredump/ptrace** can read it.

For a **long-lived master key** every one of these is exposed for the whole daemon lifetime. That is the structural problem.

### 11.2 Why Rust can

`Zeroizing<…>` buffers wiped on deterministic `Drop`; constant-time comparison (`subtle`); `mlock` + `PR_SET_DUMPABLE(0)` on the key pages; tight control over copies. `avault` holds keys for the minimum window and wipes them.

### 11.3 The honest residual on standard-create

If standard-create takes a **plaintext POST** (no blind box), the value exists as one transient `bytes` in one Python request — un-zeroizable, briefly swappable. It is bounded (single value, single request, not reused) and the daemon is **in-boundary for the standard tier anyway** (it can ask `avault` to decrypt any standard secret). So it is an acceptable, minimized residual — or eliminated entirely by the **blind-box create** (§7.1), which is the recommended default.

### 11.4 The other honest caveat — pubkey integrity

The blind box assumes the browser gets `avault`'s **genuine** public key. A fully compromised daemon could substitute its own key when relaying. For the **standard tier** the daemon is in-boundary (not in the threat model). For the **protected tier** (where a compromised daemon _is_ in scope), `avault`'s pubkey must be **pinned / attested** (TOFU + pin, or shown to the user) — an explicit control, called out, not buried.

---

## 12. Integration model — like `askill`

`askill` is the precedent: a required local dependency that `vibe runtime prepare` ensures (`ensure_askill_installed`), resolved via `resolve_cli_path("askill")`, reported by `askill_status()`, surfaced in **Settings · Dependencies**, with a managed auto-reconcile loop.

`avault` mirrors the **touchpoints** exactly:

- `vibe runtime prepare` → `ensure_avault_installed` (idempotent; skipped under `--offline`).
- `resolve_cli_path("avault")` on `PATH`; config `agents.avault.cli_path`.
- `avault_status()` → installed / version / path, shown as a Settings · Dependencies card.

**Distribution — decided: a real manifest-pinned release pipeline (not `askill`'s `curl | sh`).** A custody binary is version-sensitive (client/agent must match), so it ships like Show Runtime: per-platform prebuilt `avault` binaries attached to the avibe release, **version-pinned by a manifest**; `vibe runtime prepare` downloads the right platform asset, verifies its checksum, and installs it. Build the full delivery path **stub-first** (wire avibe → download → `PATH` → Settings card against the current stub binary), then implement the crypto behind it — no throwaway dev installer. Targets: `macos-arm64` + `linux-x64` first; macOS releases are Developer ID signed and notarized under a fixed code identity (Appendix C · macOS code identity). The avault repo owns building/releasing the binaries; avibe pins the compatible version.

**Two run modes (same binary) — and which is safer:**

1. **CLI one-shot (P1):** the daemon spawns `avault seal/open/...`; it reads the master key, uses it, wipes it on `Drop`, exits. **This is the more conservative transport** — no listening endpoint to defend, and the key is in memory only for the op (a tiny window).
2. **Resident agent (P2):** `avault agent` listens on a unix socket, holds the grant DEK-set for its TTL, and is the signing oracle. It is **strictly more exposed** (a long-lived key in memory + a socket to defend), so it is used only where cross-call state is required (grant DEK-cache, signing). Harden it: short **idle-timeout zeroize**, cache **DEKs, not the master 24/7** (a machine-store master is cached only while standard-tier requests keep using it and is dropped after the idle timeout; Appendix C · Concurrency and key lifetimes), `mlock` + no-coredump, and `SO_PEERCRED` / `LOCAL_PEERCRED` peer-uid auth (no shared token).

Peer-cred gates *other users* and remote, not a same-uid process — which is correct, because the standard tier's boundary is the OS account anyway (§4.1). Same-uid misuse of User Vault records is bounded by the narrow interface (no User Vault `decrypt → plaintext`), full audit, hardware non-extractability, and — for high-value secrets — the protected tier (cryptographic enforcement, not caller-auth).

**Ingest without Python reading plaintext:** for the CLI `set` path, pass stdin's **file descriptor** straight to the `avault` subprocess (Python never `read()`s the bytes). For the web path, the browser uses the blind box (§7.1).

---

## 13. Cross-platform key stores

`avault-store` selects the strongest local store available. Order (strongest first):

- **Hardware / OS / cloud (strongest roots):** macOS **Keychain** is implemented as the default `auto` backend. Secure Enclave wrapping, Linux **TPM 2.0** (seal/unseal, optional PCR/auth binding), and cloud **KMS** KEK remain backend extensions. Hardware wrapping keys can be non-extractable and still avoid per-use human authentication, which is what standard-tier auto-restart needs.
- **`file + passphrase` (P2 — the cloud/no-hardware sweet spot):** wrap the master key under a KEK derived from an operator passphrase (`scrypt` today, matching `key export`); store only `wrapped_master`, so **the plaintext master never touches disk**. Select it explicitly with `--store file-passphrase` (or `AVAULT_STORE=file-passphrase`). One-shot CLI commands read the store unlock passphrase from the **first stdin line**, then read the command's existing stdin payload from the remaining bytes. The resident agent uses `avault agent --store file-passphrase --unlock`, reads the passphrase once at startup, unlocks into `mlock`'d memory, and holds that master for the agent lifetime. Same "wrap the root under a factor-KEK" idea as the protected-tier VMK, applied to the standard master. *Honest limits:* it defends **at-rest** (stolen disk / leaked backup / same-uid file read are useless without the passphrase) but **not the running machine** (after unlock the master is in memory); and it needs a human passphrase **per restart**, trading fully-unattended auto-restart for at-rest safety.
- **File store + memory lock — P1 baseline / floor:** works headless on Linux, macOS, and Windows. Unix uses a 0700 parent directory, 0600 key file, `mlock`, and no-coredump hardening. Windows uses a protected owner-only DACL on the key directory/key file plus best-effort `VirtualLock` and crash-dump hardening. Existing broad modes/ACLs are rejected rather than silently tightened. At-rest the key file is **plaintext** (protected only by the OS account + page-lock/no-coredump hardening), so it is the floor, not a strong at-rest guarantee.

This is an internal store selection inside `avault`, not an Avibe-level plugin layer.

---

## 14. Project shape

- **Repo:** `avibe-bot/avault` (name settled — see §16).
- **Cargo workspace:**

  ```
  avault/
  ├─ crates/
  │  ├─ avault-core/    # pure crypto: AEAD+AAD, derive/wrap DEK, envelope, Zeroizing. No I/O, no platform deps. Unit-tested, auditable.
  │  ├─ avault-store/   # cross-platform master/VMK store: file+mlock / Windows DACL (P1) → keychain/SE/TPM/KMS
  │  └─ avault-cli/     # the `avault` binary: one-shot ops + the resident agent
  └─ ...
  ```

- `avault-core` is the auditable heart; it borrows `vt`'s proven crypto shapes and has no platform or I/O dependencies.

---

## 15. Roadmap

| Phase | Scope | State |
|---|---|---|
| **P0** | Python standard tier: DB + envelope + delivery + `$<NAME>` (#631) | superseded by P1 |
| **P1 / P1.1** | `avault-core` + CLI + cross-platform file store; Rust takes standard-tier seal/open + `deliver run`/`fetch`/`inject`; `vibe runtime prepare` ensure + Dependencies card. Closes the memory-hygiene gap. | done |
| **P2 — the final trust model, in one shot (no P3)** | Delivered as one reviewed avault re-submission after the unreviewed Phase A/B merges were reverted; nothing ships as a half-released transition state. | in review |
| · **Phase A** | HPKE blind-box `open` / `open_with_dek`, `pubkey`, `seal --blind-box`, standard Ed25519/Solana keypair generation/import and exact-message signing, secp256k1 digest signing (`ecdsa-secp256k1-recoverable` = ETH, `ecdsa-secp256k1-der` = BTC legacy/SegWit, `schnorr-secp256k1-bip340` = raw BIP340 compatibility, `schnorr-secp256k1-bip341-keypath` = BIP86 empty-tree key path), `SignerProvider` seam, pinned JSON contracts (Appendix C). | in review |
| · **Phase B** | Resident agent: unix socket + `SO_PEERCRED` / `LOCAL_PEERCRED`, fresh in-memory receiver keypair, grant-id DEK-cache (strict TTL + idle-zeroize), signing oracle; protected-tier `deliver` (browser-released DEK blind box). | in review |
| · **Phase C** | `file + passphrase` master store (passphrase-wrapped master, unlock once at startup). | in review |
| · **avibe + browser** | Same one-shot P2, separate tracks. Python: protected create/resolve, blind-box create relay, grant-id approvals, approval / secure-input cards, signing relay. Browser: HPKE seal, VMK/DEK with passkey-PRF + password, browser ETH/BTC signing. | in progress |
| **Plugin seams** (not a phase) | Additional hardware stores (Secure Enclave / TPM / KMS), external signers (hardware wallet / WalletConnect), MPC, and curves other than the now-supported secp256k1/Ed25519 families — drop in behind the `KeyStore` / `SignerProvider` traits when the need or hardware is real. Adding one is a plugin, never a migration or a released transition. | as needed |

**P2 is the entire final Vaults trust model, built in one shot — there is no separate P3
and no half-released transition state.** It lands as reviewable sub-phases (avault A/B/C
plus the avibe Python and browser tracks) that compose into the final design. The
standard-create transient-plaintext-in-Python residual (§11.3) is eliminated by the
blind-box create path (Phase A). Curves this round are **secp256k1** (ETH + BTC) and **Ed25519**
(Solana standard tier); protected Solana creation/signing remains out until a trusted
transaction context exists. The one-shot CLI derives its blind-box receiver key from the
master (HKDF, domain-separated); the resident agent uses a fresh in-memory receiver keypair
that the browser pins/attests (§11.4).

---

## 16. Decisions (settled 2026-06-25)

1. **Name → `avault`.** Short, ownable; already the repo / binary / crate prefix. Not published to crates.io, so no registry-name collision concern.
2. **Envelope → wrapped_dek (Scheme A).** Random per-record DEK, wrapped under the root (master / VMK); store `wrapped_dek`. Cheap rotation (re-wrap, never re-encrypt), no DB break, and it unifies the standard + protected envelopes. The protected tier extends it with **N `wrapped_vmk` factor-copies** (password via `scrypt`, passkey via WebAuthn-PRF, second device, recovery code) — **any one factor unlocks the same random VMK**, and add / remove / change-password is a re-wrap of the VMK, not a re-encrypt of data. The only "derive" is *factor → KEK*; the DEK and VMK are random and wrapped. (Rejected: `vt`'s pure-derive — forces full re-encrypt on rotation and a second envelope format.)
3. **Distribution → a real manifest-pinned release pipeline**, version-locked to the avibe release (Show-Runtime model); build the full path **stub-first**; current required targets are `macos-arm64`, `macos-x64`, `linux-x64`, `linux-arm64`, and `windows-x64`, with `windows-arm64` best-effort. macOS signing/notarization is an explicit sub-task. (Rejected: `curl | sh` and any throwaway dev installer.)
4. **P1 scope → standard-tier CLI core.** In: `avault-core` seal/open (AES-256-GCM + wrapped_dek + AAD), `avault-store` cross-platform file store, `avault-cli` (`seal` via stdin, `deliver run`, `key export/import`), the stub-first delivery pipeline, and the avibe-side wiring (route `vault_crypto.py`'s standard value path through avault; `vault_secrets` stays the metadata source of truth). P1.1 pulls the remaining standard-tier delivery modes (`deliver fetch`, `deliver inject`) forward so Avibe can remove the Python open path all at once. Out → P2: resident agent, grant-id approvals + approval-card UX, signing, the protected tier, hardware/passphrase stores. The standard-create transient-plaintext-in-Python residual stays in P1 (§11.3); the blind box eliminates it in P2.
5. **Protected-tier pubkey trust → deferred to P2** (the protected tier itself is P2). Lean **attest** (sign the ephemeral X25519 pubkey with an identity key the browser already trusts) — it pairs with the ephemeral-keypair choice and defeats first-use MITM; interim **pin** (TOFU) is acceptable. Not on the P1 path.
6. **Transport safety → CLI is the conservative default (P1); the resident agent (P2) is a deliberate, hardened tradeoff.** CLI has no listening surface and a tiny key-in-memory window. The agent (for grant-cache + signing only) is more exposed → idle-timeout zeroize, cache DEKs not the master 24/7, `mlock` + no-coredump, peer-cred auth. See §12.
7. **Master-key store on no-hardware hosts → add `file + passphrase`** (passphrase-wrapped master, unlock once at startup; plaintext never on disk). The cloud/no-TPM sweet spot; defends at-rest, not the running machine; P2, pairs with the agent or the Linux kernel keyring. See §13.

---

## 17. Honest residuals (collected)

- **External sources share the Standard trust root.** A same-UID caller with the exact envelope can cause a delivery; local forget is not server revocation. The executable check is a fence against substitution, not a lock against a same-user attacker. Go and WebAssembly cannot guarantee wiping: process exit is the wipe. While it lives the client contains the token and residual bytes may remain even after a reply. What it read may remain in its memory for up to 60 minutes after last use, bounded by 12 hours from start (finish the current request only). This includes metadata-only uses. avault drops each cached field after 15 idle minutes. Values already delivered to a command or allowed host cannot be recalled. As for Standard, the consumer can disclose them. Server proofs cover changes received by 1Password, not a save still in transit.
- **Standard-create transient plaintext** in Python if not using the blind box — bounded, acceptable, or eliminated by blind-box create (§11.3).
- **`avault` pubkey distribution integrity** — in-boundary for standard; needs pin/attest for protected (§11.4).
- **Standard tier ≠ machine-compromise resistance** — it is at-rest + use-gating + no-LLM-exposure, not "safe if the box is owned" (§4.1).
- **Browser JS hygiene** is best-effort (wipeable typed arrays, non-extractable WebCrypto keys), not a secure enclave; exposure is one operation while the user is present (§8.3).
- **secp256k1 is not hardware-backed** on Apple SE / passkeys — software key + hardware unlock factor; true hardware custody needs an external wallet (§8.3).
- **`file + passphrase` defends at-rest, not the running machine** — after the startup unlock the master is in memory; and it needs a passphrase per restart (trades unattended auto-restart for at-rest safety). For fully-unattended servers use TPM/KMS (§13).
- **The resident agent (P2) widens exposure** vs the one-shot CLI (long-lived key in memory + a socket); mitigated by idle-timeout zeroize, idle-bounded master residency, mlock/no-dump, peer-cred auth (§12). The operator-unlocked `file + passphrase` master stays resident for the agent lifetime because it has no re-unlock path (§13).
- **The Developer ID signing key is custody-critical.** Whoever holds it can sign a binary that reads the standard-tier master key without a prompt on every machine that approved avault's code identity (Appendix C · macOS code identity).
- **`verify` proves a signature, not trust.** It says only that a signature matches a public key and a digest. A caller that takes the key or the digest from the publisher, or whose pinned key's private half leaks, is not protected by it (Appendix C · Public signature verification).
- **Keychain authorization is mostly verified against a fake Keychain backend.** The gate, cooldown, coalescing, and non-interactive policy are unit-tested; CI checks only the authorization-required contract against a real temporary keychain. The rest of the real application-access flow (how "Always Allow" persists across re-signed binaries, whether `key import --force` can modify an item without UI, and the no-desktop-session error) is a manual macOS check.

---

## Appendix A — relationship to `vt`

**Borrow (the ≈1.1k-LOC pure core ideas):** `AesGcmCrypto`, `derive_dek` (HKDF), the AEAD-with-AAD discipline, the v2 envelope + **DEK-release** protocol, `AuthCache`'s rigor (as our grant cache), and the zeroize discipline throughout.

**Don't inherit (the ≈3.6k-LOC macOS shell):** the Keychain-only store, the SSH-agent user surface, FIDO2 enrollment, TOTP, the remote-sudo PAM path, the `VT_AUTH` shared-token channel, and the legacy `vt://mac` format.

**Build fresh for us:** cross-platform store (file-store floor → keychain/SE/TPM/KMS), per-record standard/protected policy, `SO_PEERCRED` daemon authorization, grant-id DEK caches fed by UI/IM approval, the `name+scheme+version` AAD aligned to our columns, a secp256k1 signer, and the `SignerProvider` seam for later external signers.

Net: `vt` proves the model and donates the crypto shapes; `avault` is the clean, cross-platform, agent-shaped custody core those shapes belong in.

---

## Appendix B — cryptographic primitives (review reference)

Concrete, implementation-ready values for every step.

| Step | Primitive / parameters |
|---|---|
| Symmetric AEAD | AES-256-GCM · 96-bit nonce · 128-bit tag |
| DEK / master / VMK | 256-bit, CSPRNG |
| DEK wrap | AES-256-GCM key-wrap (under master key or VMK) |
| AAD binding | `name ‖ scheme ‖ version` |
| Blind-box sealing | HPKE (RFC 9180) · DHKEM-X25519-HKDF-SHA256 · AES-256-GCM → `{enc, ct‖tag}` |
| Password KDF | scrypt `N=2^15, r=8, p=1` → 256-bit KEK |
| Passkey factor | WebAuthn PRF extension (CTAP2 `hmac-secret`) → 32 B → KEK |
| Signing | ECDSA / secp256k1 · EIP-155 / EIP-1559 · keccak256 digest |
| Public signature verification | ECDSA / secp256k1 · DER · low-S only · caller-computed 32-byte digest · no key material |
| Browser libs | `@noble/curves`, `@noble/hashes`, WebCrypto |
| Rust libs | `aes-gcm`, `hkdf`, `hpke`, `x25519-dalek`, `k256`, `zeroize`, `subtle` |
| Resident-agent auth | `SO_PEERCRED` (Linux) / `LOCAL_PEERCRED` (macOS) on the unix socket |
| Memory hardening | `mlock(2)` · `prctl(PR_SET_DUMPABLE, 0)` · `madvise(MADV_DONTDUMP)` |
| At-rest storage | SQLite, base64 text columns (`ciphertext` / `nonce` / `wrap_meta`) |

These are starting recommendations, not frozen choices — items #2 (envelope) and #5 (pubkey trust) in §16 may still move them.

---

## Appendix C — avault interface & transport

### Minimal interface

For **User Vault** there is no `decrypt → plaintext` verb. A user value may be delivered or used to sign, never returned by avault to its caller. The separate runtime-credential (§10.1) and mail (§10.3) contracts are below.

| Verb | Input | Output | Purpose |
|---|---|---|---|
| `pubkey` | — | X25519 public key + fingerprint | one-shot `pubkey` supports blind-box create; protected DEK release uses the resident agent's ephemeral `pubkey` frame |
| `seal` | blind box (the value) + name/scheme | envelope `{ciphertext, nonce, wrap_meta}` | standard-tier create: open box → wrap DEK under master → return ciphertext (never plaintext). The CLI plaintext-stdin path remains for local `set` / fd passthrough. |
| `generate-secret` | name + password/hex/base64 recipe | envelope `{ciphertext, nonce, wrap_meta}` | generate a static Standard value inside avault with `rand 0.8::rngs::OsRng`, seal it immediately, and return no plaintext |
| `deliver` | envelope + mode (`run` / `fetch` / `inject`) | exit code / response body / written file | one-shot standard-tier delivery uses the master key; protected delivery uses resident-agent grants, never inline DEK boxes |
| `keypair generate` / `keypair import` | curve + name; import bytes or blind box | sealed key envelope + public metadata | standard-tier generation for `ed25519` / Solana and chain-neutral `secp256k1`; import remains Ed25519-only, with no private-key export or protected-tier creation |
| `sign` | key envelope + name + digest or exact message + scheme | signature (public) | one-shot standard-tier signing; protected signing uses resident-agent grants for supported secp256k1 schemes. The private key never leaves `avault` |
| `verify` | public key + 32-byte digest + DER signature + scheme, all public | `{"valid": true}` / `{"valid": false}` | keyless check of a signature someone else produced (Avibe's signed Model Hub engine index). Touches no store and no key |
| `key export` / `key import` | passphrase (stdin; if `--store file-passphrase`, first stdin line unlocks the store) | encrypted backup / ok | back up, migrate, restore the master key |
| `key authorize` | — (if `--store file-passphrase`, first stdin line unlocks the store) | ok | the only verb that may show macOS Keychain UI: lets the user grant this binary access to the existing master key. Never creates a key; on other stores it only verifies the key loads |

Phase A implements the core blind-box opener, standard Ed25519/Solana keypair generation/import, and one-shot CLI verbs. Phase B adds the resident agent transport plus `grant` / `release`: cache a grant's DEK-set for a TTL so repeated uses in-window skip re-unlock. Signing is chain-agnostic: callers provide the exact 32-byte digest/sighash for secp256k1, or exact serialized message bytes for Ed25519; protected Ed25519/Solana signing is rejected until a trusted transaction context exists.

`verify` and `source helper` are keyless. For `verify`, its inputs and its output are public,
and it never reaches a store (Public signature verification, below).

### Phase A blind-box and signing schemas

Byte strings in this section are encoded as standard base64 unless explicitly
marked hex. The HPKE blind-box ciphersuite is RFC 9180 Base mode with
DHKEM-X25519-HKDF-SHA256, HKDF-SHA256, and AES-256-GCM. The JSON scheme identifier
is `hpke-x25519-hkdfsha256-aes256gcm-v1`. HPKE `info` is the UTF-8 bytes
`avault:blind-box:v1`.

Every blind box is authenticated with operation-bound HPKE AAD; a box approved
for one operation must not open for another name, scope, or signing digest. The
AAD is:

```text
"avault:blind-box:aad:v1"
  || field(purpose)
  || field(name)
  || field("machine-aesgcm-v1")
  || field(0x01)
  || field(grant_id or "")
  || field("")  // reserved v1 field
  || field(sign_scheme or "")
  || field(digest or "")
  || field(approval_nonce or "")
  || field(approval_expires_at_unix_be or "")
  || field(operation_hash or "")
```

`field(x)` is `uint32_be(len(x)) || x`. Strings are UTF-8 bytes; `digest` is the
raw 32-byte signing digest, not hex text. `approval_expires_at_unix_be` is an
8-byte unsigned big-endian Unix timestamp. `operation_hash` is the 32-byte
SHA-256 digest of the approved operation fields encoded the same way:
`SHA256(field(part0) || field(part1) || ...)`.

Protected agent-grant DEK blind boxes require approval metadata:

```json
{ "nonce": "<base64 16..128 random bytes>", "expires_at_unix": 4102444800 }
```

The approval nonce/expiry are authenticated in the HPKE AAD. The resident agent
rejects expired approvals and replayed grant nonces until their approval expiry.
Protected DEK blind boxes are accepted only by the resident agent, whose receiver
keypair is fresh in memory for that agent lifetime. The one-shot CLI rejects
`dek_blindbox` / `approval` fields because its `pubkey` compatibility path is
master-derived and therefore not ephemeral. Current `purpose` and
`operation_hash` values:

| Operation | `purpose` | Required AAD context | `operation_hash` fields |
|---|---|---|---|
| `seal --blind-box` | `seal` | `name` | empty |
| keypair import | `keypair-import` | `name`, `curve`, `format` | empty |
| agent `source.connect` | `external-source-connect` | `name` = source id, `sign_scheme` = `onepassword`, approval | empty |
| agent delivery grant | `agent-deliver` | `grant_id`, `name`, approval, `ttl_secs` | `"agent-deliver"`, name, `ttl_secs_u64_be` |
| agent signing grant | `agent-sign` | `grant_id`, `name`, `sign_scheme`, `digest`, approval, `ttl_secs` | `"agent-sign"`, scheme, raw 32-byte digest, `ttl_secs_u64_be` |
| `rebox` | `standard-reveal` | `request_id` (in `grant_id` slot), `name`, `operation_hash` | `"standard-reveal"`, `request_id`, `name`, raw 32-byte `recipient_public_key` |
| `rebox-key` (local keypair) | `standard-upgrade-keypair` | `request_id` (in `grant_id` slot), `name`, `curve` (in `sign_scheme` slot), `operation_hash` | `"standard-upgrade-keypair"`, `request_id`, `name`, `curve`, raw `expected_public_key` (33B secp256k1 or 32B ed25519), raw 32-byte `recipient_public_key` |
| `rebox-key` (HD seed) | `standard-upgrade-hd-seed` | `request_id` (in `grant_id` slot), `name`, `"hd-seed"` (in `sign_scheme` slot), `operation_hash` | `"standard-upgrade-hd-seed"`, `request_id`, `name`, `"hd-seed"`, raw 33B `account0.evm`, raw 33B `account0.bitcoin`, raw 32B `account0.solana`, raw 32-byte `recipient_public_key` |

For `keypair-import`, `curve` and `format` occupy the existing `sign_scheme`
field as the UTF-8 string `ed25519:solana-cli-json` or `ed25519:base58-secret`;
no new AAD fields are appended. `grant_id`, the reserved field, `digest`,
approval fields, and `operation_hash` are empty. These values and example AAD
bytes are pinned in `tests/vectors/p2_core_crypto.json`.

`pubkey` emits:

```json
{
  "public_key": "<base64 raw 32-byte X25519 public key>",
  "fingerprint": "<lowercase hex SHA-256 of the raw public key>"
}
```

The resident agent uses a fresh in-memory X25519 receiver keypair for its process
lifetime and never writes the private key to disk. The one-shot CLI cannot keep a
random private key across separate `pubkey` and `seal` processes, so its
compatibility path derives the receiver keypair from the local master key with
HKDF and drops it after each operation. The derived private key is still never
written or returned; the public key is stable for that master key and is only for
the blind-box create path. Protected-tier DEK releases must use the resident
agent's ephemeral `pubkey` frame.

`keypair generate --name NAME --curve ed25519` creates a standard-tier Solana
keypair, seals the 32-byte seed under the machine master, and returns only:

```json
{
  "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." },
  "curve": "ed25519",
  "chain": "solana",
  "public_key": "<64 lowercase hex characters>",
  "address": "<base58 Solana address>"
}
```

`keypair generate --name NAME --curve secp256k1` creates a chain-neutral
standard-tier signing key inside avault using the existing k256 scalar generator
and OS CSPRNG. It seals the raw 32-byte big-endian scalar under the same machine
master/envelope contract and returns exactly:

```json
{
  "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." },
  "curve": "secp256k1",
  "public_key": "<66 lowercase hex characters: compressed SEC1, 33 bytes>"
}
```

The SEC1 prefix is `02` or `03`. `chain` and `address` are **absent**, not null:
this key need not be a wallet. Ed25519 generate/import retain all five of their
existing response fields. No chain selector, address derivation, mnemonic,
derivation path, caller-supplied seed, or test RNG option is added.

The scalar and its serialized copy are zeroized inside Rust, including on sealing
errors, before output serialization. Only the envelope and public metadata leave
the generation path. Its value ciphertext uses the existing AAD
`name || "machine-aesgcm-v1" || 0x01`, so the envelope is directly consumable by
existing `sign` and cannot be signed under a different record name. With
`ecdsa-secp256k1-der`, the returned public key verifies that signature through the
unchanged keyless `verify` contract below; callers still compute their own
domain-separated digest. `keypair import --curve secp256k1` and private-key export
remain unsupported. There is no new protected-tier or resident-agent operation.
Generation requires a binary containing this additive feature on the signer;
verification clients can continue using v0.1.10. Release/install authorization is
separate from this interface change.

`keypair import --name NAME --curve ed25519 --format solana-cli-json|base58-secret`
accepts exactly 64 bytes in Solana CLI JSON or a base58 string decoding to the
same 64-byte seed+public-key secret. The JSON input is bounded to 4096 bytes;
the trimmed base58 input is bounded to 88 characters before decoding. Both
decoders write directly to a fixed-size zeroizing buffer, including on partial
parse failure. The trailing public key must match the seed-derived public key.
With `--blind-box`, the input is HPKE-sealed and the
AAD binds the name, curve, and format; plaintext secret bytes never leave
`avault`. Mnemonics, derivation paths, raw 32-byte user imports, other curves,
and export are rejected. Protected Solana key creation is not supported.

`seal --name NAME --blind-box` reads a blind box from stdin:

```json
{
  "scheme": "hpke-x25519-hkdfsha256-aes256gcm-v1",
  "enc": "<base64 HPKE encapsulated key>",
  "ct": "<base64 HPKE ciphertext || tag>"
}
```

It opens the blind box inside `avault`, then writes the normal persisted envelope:

```json
{
  "ciphertext": "<base64 AES-GCM ciphertext || tag>",
  "nonce": "<base64 12-byte value nonce>",
  "wrap_meta": "{\"v\":1,\"scheme\":\"machine-aesgcm-v1\",\"wrapped_dek\":\"...\",\"dek_nonce\":\"...\"}"
}
```

The legacy/local CLI path `seal --name NAME < value` remains available for direct
file-descriptor passthrough from Avibe's local `set` path. In both paths, new
envelopes authenticate value ciphertext with AAD
`name || "machine-aesgcm-v1" || 0x01`.

`generate-secret` was introduced in avault 0.1.13. The password range below
requires avault `>=0.1.14`; 0.1.13 rejects lengths below 12. It takes no value from stdin for the
normal file/keychain stores and emits exactly the same `Sealed` JSON envelope as
`seal`:

```sh
avault generate-secret --name NAME --type password --length N \
  [--no-digits] [--no-symbols] [--no-lookalikes]
avault generate-secret --name NAME --type hex --bytes N
avault generate-secret --name NAME --type base64 --bytes N
```

Password length is 8..=128. Letters are always enabled; digits and the exact
symbol set `!#$%&*+-.:=?@^_~` are enabled by default. `--no-lookalikes` removes
`0 O 1 l I` from every enabled class. Every enabled class must occur at least
once; a failed candidate causes whole-string regeneration. Hex and Base64 accept
16..=64 random bytes. Hex is lowercase; Base64 is standard padded Base64 with
no line wrapping and no trailing CLI newline (the body of `openssl rand
-base64 N` after its line terminator is removed).

The password sampler draws one byte from the OS CSPRNG and rejects values at or
above the largest multiple of the alphabet size below 256 before modulo
reduction, preventing modulo bias. Generated plaintext and encoded bytes remain
in zeroizing memory until `seal` completes. Invalid recipes, unknown types, and
flags belonging to another type fail before the master store is opened; stdout
is empty on failure and stderr never contains a generated value. Binaries before
0.1.13 reject the unknown `generate-secret` command, and 0.1.13 rejects passwords
of 8–11 characters. Avibe must gate this contract on avault `>=0.1.14` rather than
fall back.

`sign` reads one JSON object from stdin:

```json
{
  "name": "SOLANA_SIGNING_KEY",
  "key_envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." },
  "message_hex": "<lowercase or uppercase hex serialized Solana message>",
  "scheme": "ed25519"
}
```

For existing secp256k1 schemes the request instead contains `digest` with an
exactly 32-byte hex digest. `ed25519` requires `message_hex` and rejects
`digest` with a hint to use `message_hex`; the bytes are signed directly and
are never hashed or truncated. The message is bounded to 1 MiB at the CLI/core
boundary. `name` is required because it is the AAD name for `key_envelope`; omitting it would
remove the envelope transplant protection. One-shot `sign` is standard-tier only:
it unwraps the key envelope with the machine master key and rejects
`dek_blindbox` / `approval` fields. Protected signing uses the resident agent's
`grant` + `sign` frames for supported secp256k1 schemes; protected Ed25519/Solana
signing is rejected before a request is opened until a trusted transaction context
exists. Protected DEK opens require the browser's protected-record v2 JSON AAD
reconstructed from `wrap_meta.record_meta`, `scheme`, and `v` (with a
legacy `name || "machine-aesgcm-v1" || 0x01` fallback for pre-v2 envelopes) and
never take the P0 empty-AAD read-compatibility fallback.

Supported `scheme` values:

| Scheme | Digest input | Signature output | `recovery_id` |
|---|---|---|---|
| `ecdsa-secp256k1-recoverable` | exactly 32 bytes, caller-computed | hex 64-byte `r || s`, low-S normalized | integer `0..3` |
| `ecdsa-secp256k1-der` | exactly 32 bytes, caller-computed | hex DER-encoded ECDSA signature | `null` |
| `schnorr-secp256k1-bip340` | exactly 32 bytes, caller-computed | hex 64-byte raw BIP340 Schnorr signature | `null` |
| `schnorr-secp256k1-bip341-keypath` | exactly 32 bytes, caller-computed | hex 64-byte BIP86 key-path Schnorr signature for the empty script tree | `null` |
| `ed25519` | exact serialized message bytes in `message_hex`, maximum 1 MiB | hex 64-byte pure Ed25519 signature | `null` |

Output:

```json
{
  "signature": "<hex signature bytes>",
  "recovery_id": 0
}
```

Known-answer fixtures for HPKE open, the legacy signing schemes, the additive BIP86
key-path scheme, and the official BIP341/BIP86 parity coverage live in
`tests/vectors/` and `tests/vectors/p2_core_crypto.json`; browser
`@noble/curves` tests should assert the same scheme identifiers and vectors.
Production Schnorr signing uses fresh auxiliary randomness; deterministic fixtures use
an explicit all-zero auxiliary value only for test-vector comparison.

### Standard-tier HD seed wallets

This is an additive **one-shot** import/public-derivation/sign contract. Existing keypair generation,
Solana imports, signing requests, envelope bytes/AAD, and resident protected signing
are unchanged. No release, version bump, or Avibe binary pin is implied by this
interface change; the consumer must enable it only after an approved release.

The browser handles BIP39 words, checksum, optional passphrase, and PBKDF2. avault
receives exactly **64 seed bytes**, not mnemonic entropy and not a Solana seed+public
key. It contains no word list, mnemonic parser, BIP39 KDF, or mnemonic reveal/export.
A single standard-tier envelope stores this seed and supplies 20 accounts, #0–#19.
The same index selects the following fixed paths. Bitcoin's optional
`derivation.address_type` selects the script type; omission preserves shipped Taproot:

| `derivation.chain` | `address_type` | Path for index `i` | Required signing scheme |
|---|---|---|---|
| `evm` | absent | `m/44'/60'/0'/0/i` (BIP32) | `ecdsa-secp256k1-recoverable` |
| `bitcoin` | absent or `p2tr` | `m/86'/0'/0'/0/i` (BIP32/BIP86) | `schnorr-secp256k1-bip341-keypath` |
| `bitcoin` | `p2pkh` | `m/44'/0'/0'/0/i` (BIP32/BIP44) | `ecdsa-secp256k1-der` |
| `bitcoin` | `p2wpkh` | `m/84'/0'/0'/0/i` (BIP32/BIP84) | `ecdsa-secp256k1-der` |
| `solana` | absent | `m/44'/501'/i'/0'` (SLIP-0010 Ed25519) | `ed25519` |

Here “account” is the product's shared index, not necessarily the BIP44 account
component: EVM/Bitcoin increment the receiving-address index. All three Bitcoin
purposes keep hardened account 0 and external chain 0; #1–#19 are **not** hardened
account-i, and this is not a claim of Phantom account-i parity. Legacy/SegWit keys
are independently derived at purpose 44/84, never a re-encoding of the BIP86 key.
Only these exact chain
names and integer indices 0–19 are accepted; there is no arbitrary-path, change-chain,
xprv/xpub, chain-code, or more-accounts operation. BIP32 rejects an invalid master
scalar, an out-of-range child tweak, or a zero child scalar. For the vanishingly rare
undefined child at an exact requested path it fails instead of silently advancing an
index and returning a different path under the requested label. A zero tweak is valid.
SLIP-0010 Ed25519 derivation is hardened-only.

#### Import and authenticated type separation

```sh
avault keypair import --name WALLET --type hd-seed --format raw-seed --blind-box
```

`--type` and `--curve` are mutually exclusive. `--type hd-seed` is import-only;
`--format raw-seed` is the only seed format. Without `--blind-box`, stdin is exactly
64 binary bytes (no newline trimming). That mode is for a direct file descriptor,
not an invitation for Python or an Agent to handle the plaintext. With `--blind-box`,
stdin is the existing HPKE JSON. Its existing length-prefixed blind-box AAD binds
purpose `keypair-import`, record name, and scheme `hd-seed:raw-seed` (the import
context's curve/type and format). A generic `seal` box or an Ed25519 import box cannot
be substituted. Import returns only ciphertext and public metadata:

```json
{
  "type": "hd-seed",
  "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." },
  "accounts": [
    { "account": 0, "evm": "<33-byte compressed SEC1 hex>", "bitcoin": "<33-byte compressed SEC1 hex>", "solana": "<32-byte Ed25519 hex>" }
  ]
}
```

The real array always has **20** entries in ascending order. Hex is lowercase with
no prefix; Bitcoin's key is the **untweaked internal key**, so existing address
formatting and the BIP341 signer each apply TapTweak at their established boundary.
No private key, chain code, or address is returned by the HD import API.

HD `wrap_meta` has the existing fields `v`, `scheme`, `wrapped_dek`, `dek_nonce`,
with `v=1` and a **distinct scheme** `machine-hd-seed-aesgcm-v1`. This scheme is the
type tag, not an unauthenticated optional hint. Value AES-GCM AAD is exactly
`UTF8(name) || UTF8("machine-hd-seed-aesgcm-v1") || 0x01`. DEK wrapping and nonce
sizes are unchanged. The plaintext must be 64 bytes; ciphertext including its tag
is 80 bytes. HD opening rejects protected `record_meta` and has **no empty-AAD
fallback**. Generic value and protected-DEK opens accept only the legacy scheme,
so run/fetch/inject cannot deliver a seed, including through the resident agent.
Changing the scheme in either direction fails value authentication even if length
checks would otherwise accept the plaintext. Existing records retain the legacy
scheme and its original read-compatibility behavior.

#### Versioned public metadata and existing-seed derivation

The no-profile import above retains **exactly** its original root/account fields;
strict old consumers reject extra fields. Opt in with
`--profile bitcoin-address-types-v1` to add root `profile` and two account fields,
`bitcoin_p2pkh` and `bitcoin_p2wpkh`. They contain lowercase 33-byte compressed SEC1
public-key hex from the respective paths above. Existing `bitcoin` remains the
untweaked BIP86 internal key, not a renamed field or a tweaked output key. The
profile changes only public response shape: it is not a path selector and is not
part of the seed envelope, AAD, or HPKE import context. Unknown/duplicate profiles
and profiles on ordinary imports or key generation are rejected.

Existing wallets need no words or seed resubmission. The new one-shot command
`avault keypair derive-public` accepts no argv options and reads this exact JSON
from stdin (maximum 64 KiB, after the store-passphrase line when applicable):

```json
{
  "name": "WALLET",
  "key_envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." },
  "profile": "bitcoin-address-types-v1"
}
```

Only this required profile is supported. Missing/null/unknown profiles, unknown
request fields, and non-HD envelopes fail closed. It opens the **existing** envelope
only inside avault using the existing master; it never generates a master or seed,
seals/re-encrypts an envelope, or writes public metadata. The existing store policy
is unchanged: `auto` may migrate the same existing file master into Keychain/TPM,
as other existing-key operations do; it never generates a replacement key on read.
Explicit file/passphrase-store reads leave their store unchanged. The master and
unlock are dropped before derivation; the seed is dropped before serialization.
The response has exactly `type`, `profile`, and all 20 `accounts`, **no envelope**:

```json
{
  "type": "hd-seed",
  "profile": "bitcoin-address-types-v1",
  "accounts": [
    { "account": 0, "evm": "...", "bitcoin": "...", "solana": "...", "bitcoin_p2pkh": "...", "bitcoin_p2wpkh": "..." }
  ]
}
```

Extended import returns this same public shape **plus** `envelope`. Neither API
returns addresses, private/extended keys, chain codes, or seed material. Avibe must
validate all old identities before attaching new public metadata, then compare-and-swap
against the exact row id and envelope it supplied. A same-name replacement must not
receive stale metadata; account enablement/policy/names/history remain caller-owned
and unchanged. avault knows the name/envelope, not the Avibe row id or database.

#### Signing and compatibility

The existing JSON `sign` request adds optional `derivation`:

```json
{
  "name": "WALLET",
  "key_envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." },
  "derivation": { "chain": "evm", "account": 1 },
  "digest": "<32-byte hex digest>"
}
```

`chain` is required with derivation; omitted `account` means 0. The optional
`address_type` accepts exactly `p2pkh`, `p2wpkh`, or `p2tr` and **only** with
`chain:"bitcoin"`. Explicit null/non-string/unknown values are errors, not default
selection. `scheme` may be omitted **only** with derivation; if supplied, it must
equal the selected chain/script-type scheme in the table. For example,
`{"chain":"bitcoin","account":1,"address_type":"p2wpkh"}` selects BIP84 and DER
ECDSA; omitting `address_type` still selects BIP86/BIP341, even if a different
scheme was supplied (that mismatch is rejected, never used as a selector).
EVM/Bitcoin require `digest`, Solana requires exact `message_hex` under the
existing 1 MiB cap. Chain, index, address type, scheme and payload mismatches fail before loading
the master or opening any envelope. A seed requires derivation; an ordinary keypair
rejects it. One-shot protected `dek_blindbox`/`approval` fields remain rejected.
The result is the unchanged `{signature,recovery_id}` object. For P2PKH/P2WPKH it
contains low-S DER ECDSA, with no recovery id and **no** transaction sighash byte.
Legacy/BIP143 transaction assembly, digest validation, sighash-byte appending, and
broadcast are caller-owned. P2TR still uses the existing tweaked empty-script-tree
BIP341 signer, never raw BIP340 under the internal key.

After opening, the master is dropped before deriving. The seed is dropped before
signing, and the derived key is dropped after the existing signer returns, including
error paths. Owned seeds, node keys, chain codes, HMAC output, derivation payloads,
and scalar/serialized intermediates use zeroizing storage. This is deterministic
cleanup of owned buffers, **not** a proof that compiler/register copies or upstream
HMAC/SHA-512 internal states are scrubbed: the pinned `hmac`/`sha2` implementations
do not promise that cleanup. Derived buffers are not individually mlocked; the
existing store owns the locked master-key pages. There is no resident seed cache.

Avibe owns “enabled account” authorization and public metadata persistence; avault
only enforces the 20-account bound. Avibe must verify each returned signature against
the selected stored public key. The consumer keeps `kind=keypair` and introduces
`signer_kind=hd-seed`: old Avibe refuses value delivery for keypairs and refuses
non-local signing. New Avibe must check the approved minimum avault version before
creating or signing HD records. Independently of that gate, old avault rejects
`--type`, unknown `derivation`, and the new wrap scheme; removing derivation or
retagging cannot turn the seed into a legacy signing key or deliverable value.
Protected HD creation/signing and the sandbox protocol are outside this change.

The address-type/public-profile extension needs a release newer than v0.1.11.
v0.1.11 understands the original HD contract, but rejects `address_type` (including
explicit `p2tr`) as an unknown field, rejects `--profile`, and has no `derive-public`
verb. Consumers must version-gate this extension and surface upgrade-required;
never strip a selector/profile or retry a different path/scheme after refusal.
Omitted-selector Taproot and old-shape import remain interoperable with v0.1.11.

The standard-tier threat model is unchanged, but the loss scope is larger: same-UID
machine compromise can expose the **entire seed**, including unenabled accounts and
other chains derived from it. This is a hot-wallet facility, not protection for a
user's primary recovery phrase. Words cannot be recovered from the stored seed.

`tests/vectors/hd_wallets.json` contains all BIP32 derivation vectors 1–4 (including
leading zeros), SLIP-0010 Ed25519 vectors 1–2, the BIP86 root/account/receiving/change
vectors, the public test mnemonic's first two multichain accounts, and an independent
Python AES-GCM HD envelope. Source URLs and content hashes identify the official
vector inputs. Tests verify BIP86 signatures against published **output keys**, not
only the returned internal keys. Invalid extended-key import vectors are irrelevant:
there is no extended-key input API. All fixture seed/key material is public test data.
The additive `tests/vectors/hd_bitcoin_address_types.json` covers two fixed public
12/24-word mnemonics with empty, ASCII, and NFKD-sensitive passphrases plus the
published BIP84/BIP86 mnemonic, all 20 indices, and independent Python/OpenSSL and
scure/noble public-key/address checks. BIP84 and SLIP-0132's BIP44 reference anchor
the new purpose paths (BIP44 itself supplies the hierarchy, not numeric vectors).
CLI tests verify low-S canonical DER and signatures under the selected independent
keys, reject cross-path/account verification, and pin the published BIP143 native
P2WPKH digest/signature interface. These are never funded wallets and do not replace
consumer backfill/concurrency or disposable-testnet receive/spend acceptance.

### Public signature verification (`verify`)

`verify` answers one question about public data: does this signature match this public
key and this digest? It exists for Avibe's signed Model Hub engine index: Avibe pins the
index's public key, hashes the index payload it downloaded, and asks avault whether the
publisher's signature matches, so Avibe needs no crypto stack of its own. The Avibe side
of this contract is `avibe/docs/plans/model-hub-engine-channel.md`.

This verb is keyless. Every input is public and the output is one boolean, so the
custody invariant is untouched: nothing secret goes in, and nothing secret can come out.

- **No store.** `verify` never selects, unlocks, creates, or reads a master-key store: no
  Keychain, TPM, key file, or passphrase, and no private-key operation. It gives the same
  answer on a machine that has no master key, and never creates one. The global `--store`
  option and `AVAULT_STORE` are parsed as for every command, so an unknown backend name
  is still an error, and then not used. With `file-passphrase` selected, `verify` still
  reads no passphrase line: the request is the whole of stdin.
- **Noninteractive.** It never prompts, so it never reports
  `keychain_authorization_required`.
- **One-shot CLI only.** The resident agent has no `verify` frame; verification needs
  none of its state.

`avault verify` takes no options and reads one JSON object from stdin, at most 4096 bytes:

```json
{
  "scheme": "ecdsa-secp256k1-der",
  "public_key": "<hex SEC1 public key>",
  "digest": "<hex 32-byte digest>",
  "signature": "<hex DER signature>"
}
```

All four fields are required strings; unknown and repeated fields are rejected. Hex is
lowercase or uppercase, with no `0x` prefix and no whitespace.

| Field | Accepted |
|---|---|
| `scheme` | exactly `ecdsa-secp256k1-der`. Every other value is an error, including the other signing schemes: `verify` never infers an algorithm from the input |
| `public_key` | a SEC1 point on the secp256k1 curve: 33 bytes compressed (tag `02` / `03`) or 65 bytes uncompressed (tag `04`). The identity, compact (`05`), hybrid (`06` / `07`), x-only, and untagged forms are errors |
| `digest` | exactly 32 bytes, computed by the caller. avault uses it as given and never hashes it again |
| `signature` | a strict DER `SEQUENCE { INTEGER r, INTEGER s }` of at most 72 bytes, with `r` and `s` in `1..n-1`. Trailing bytes, non-minimal lengths or integers, and raw 64-byte `r \|\| s` are errors |

Result:

| Outcome | stdout | Exit status |
|---|---|---|
| The signature verifies | `{"valid":true}` | `0` |
| The request is well formed, but the signature does not verify | `{"valid":false}` | `1` |
| The request is malformed | nothing; stderr says what failed | `70` |

- **Exit status `0` always means verified**, so a caller that checks only the status
  fails closed. `1` with `{"valid":false}` follows `deliver fetch`, which also reports a
  completed request with a negative result as `1`; `70` is the ordinary avault failure.
- **Low-S only.** A signature whose `s` is above `n/2` is well formed but gets
  `{"valid":false}`. Each signature therefore has one accepted form and cannot be
  rewritten into a second valid one. avault's `ecdsa-secp256k1-der` signer always emits
  low-S; any other signer must normalize `s`.
- **Errors carry no request bytes.** A failure names the field, or the kind of JSON error
  and its position, never the content. Input sent by mistake, such as a store passphrase
  line, cannot reach stderr.

`verify` checks the mathematics only. These decisions stay with the caller:

- **Which key to trust.** The caller pins the public key and supplies it itself. A key
  fetched from the same place as the signature proves nothing.
- **What the digest covers.** The caller hashes the exact bytes it is about to rely on,
  under its own fixed domain prefix. A digest supplied by the publisher proves nothing
  about any content: for any public key, anyone can construct a digest and a signature
  that verify together without the private key, as long as they need not name the bytes
  behind the digest.
- **Freshness.** Replay, rollback, and expiry belong to the signed content and the
  caller's policy.

Known-answer cases live in `tests/vectors/verify_ecdsa_secp256k1_der.json`, and the avault
core and CLI tests both run every case. They cover the shared signing vector under both
key encodings, an RFC 6979 vector, a digest built from a domain prefix and a payload,
modified digests and signatures, the high-S form, and each malformed key and signature
above. Avibe's tests should assert the same cases.

### P1.1 CLI delivery schemas

All P1.1 delivery inputs are JSON on stdin. The `envelope` object is the persisted
`{ciphertext, nonce, wrap_meta}` shape. The `name` field is the record name used for
AAD: the bare secret name, or `<secret>.<field>` for a multi-field secret's extra
field (§10). Values never appear in argv. One-shot delivery is standard-tier only and
rejects `dek_blindbox` / `approval` fields. Protected delivery uses the resident
agent's `grant` + `deliver` frames; the protected DEK path is AAD-only using the
protected-record v2 JSON AAD, and the P0 empty-AAD fallback is only for old
standard-tier master-key rows.

`deliver run` accepts a JSON array and spawns exactly one child:

```json
[
  {
    "name": "OPENAI_API_KEY",
    "env": "OPENAI_API_KEY",
    "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." }
  }
]
```

The legacy single-secret form remains available:
`avault deliver run --name NAME --env VAR [--envelope-file PATH] -- COMMAND`.

`deliver fetch` accepts one secret plus a request spec:

```json
{
  "name": "GITHUB_TOKEN",
  "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." },
  "request": {
    "method": "GET",
    "url": "https://api.github.com/user",
    "allowed_hosts": ["api.github.com"],
    "headers": { "Accept": "application/json" },
    "body": null,
    "inject": { "type": "bearer" }
  }
}
```

`inject` defaults to `{"type":"bearer"}` and sets `Authorization: Bearer <secret>`.
Custom header and query forms are `{"type":"header","name":"X-Api-Key"}` and
`{"type":"query","name":"api_key"}`. `allowed_hosts` is required and must contain
the URL host (case-insensitive); loopback hosts are only allowed when explicitly
listed. The URL is validated before decrypting: `https` is required except for
loopback `http`, and `TRACE` / `TRACK` / `CONNECT` are rejected because they can
echo credentials. Conflicting injected headers/query parameters are rejected
before the secret is opened. Header credentials trim one trailing CR or LF, then
reject remaining HTTP control bytes before ureq receives a header copy. Output is
JSON: `{"status":200,"headers":{...},"body":"..."}`. Fetch uses bounded connect,
read, write, and overall timeouts; transport errors are sanitized so injected
credentials cannot appear in stderr, and the response body is capped. Before
returning the body, avault performs a best-effort verbatim byte redaction of the
credential. This only covers direct substring echoes; encoded/transformed echoes
are intentionally left to the `allowed_hosts` policy boundary.

`deliver inject` accepts a target file, a format, and a secret array:

```json
{
  "path": "/path/to/secrets.env",
  "format": "dotenv",
  "secrets": [
    {
      "name": "OPENAI_API_KEY",
      "key": "OPENAI_API_KEY",
      "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." }
    }
  ]
}
```

`key` names the rendered entry, and `env` is accepted as an alias. Without either,
the key defaults to `name`, so callers delivering a field record (`<secret>.<field>`)
must pass `key`; a dotted name is not a valid key. P1.1 implements
`dotenv` and `json`; `yaml` and `toml` remain deferred. Files are written
atomically through an owner-only temporary file, fsync, rename, and
parent-directory fsync. Unix uses 0600; Windows uses a protected owner-only DACL.
Protected inject uses the agent grant path and rejects inline one-shot DEK boxes.

`deliver inject` also accepts optional `"totp": true` and `"min_ttl_secs": N`
(`0 <= N < period`, `N <= 60`) on any entry (as does `deliver run`). When `totp`
is set, `avault` parses the opened plaintext as a Base32 seed or
`otpauth://totp/...` URI (`SHA1`/`SHA256`/`SHA512`, `6`/`8` digits, period
`1..=300` s), waits into the next time window if `remaining_seconds < min_ttl_secs`,
delivers only the computed live decimal OTP code, and zeroizes the seed immediately.
No seed ever reaches the child environment or injected file.

One-shot `avault totp` computes a live code for a Standard-tier envelope without
ever returning the seed:

```json
{
  "name": "GITHUB.totp",
  "tier": "standard",
  "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." },
  "min_ttl_secs": 5
}
```

Response:

```json
{
  "code": "482917",
  "period": 30,
  "remaining_seconds": 19,
  "expires_at_unix": 1796800020
}
```

### Standard-tier viewer re-boxing (`avault rebox`)

One-shot `avault rebox` lets an authenticated human viewer inspect or copy a Standard-tier
static secret in their own browser without ever returning plaintext to Avibe (Python).
`avault` validates the JSON request (aggregate stdin limit **2 MiB**, `1..=128` items, no
duplicate names, object-only JSON with no unknown envelope or `wrap_meta` fields, no CLI
options, never creates a master key on read), unwraps each Standard-tier envelope with
**strict name-bound AAD** (`UTF-8(name) || UTF-8("machine-aesgcm-v1") || 0x01`, matching
§7; no P0 empty-AAD fallback), immediately HPKE-seals the plaintext
to the viewer's ephemeral X25519 public key (`hpke-x25519-hkdfsha256-aes256gcm-v1`),
zeroizes intermediates, and writes only the HPKE ciphertext boxes to stdout atomically once
every item succeeds (on any failure, stdout is empty and exit status is non-zero).

**Custody boundary:** `avault rebox` cryptographically rejects `sys.*` runtime credentials
(`SystemSecret`), HD wallet seeds (`HD_SEED_WRAP_SCHEME`), Protected records
(`wrap_meta.record_meta` or non-machine wrap schemes), and P0 unauthenticated-name
envelopes. Because legacy Standard static secrets, Standard single-keypair (`ed25519` /
`secp256k1`) secrets, and Standard TOTP seeds all share the `machine-aesgcm-v1`
envelope format (`EnvelopeKind::Legacy`), excluding single-keypair secrets and TOTP seeds
from Standard-tier reveal stays enforced at Avibe's database metadata boundary
(`protection == "standard"`, `kind == "static"`, `field_type != "totp"`), matching the
existing boundary for `avault deliver run`. `rebox` is called only by Avibe's
standard-reveal endpoint after a verified Passkey assertion; no `vibe` CLI verb, Skill, or
Agent tool exposes it; at the helper's own level it adds nothing a same-user process could
not already do through `deliver run`.

**Exact HPKE AAD slot layout (`avault:blind-box:aad:v1`):**
- Slot 1 (`purpose`): `"standard-reveal"`
- Slot 2 (`name`): exact record name (e.g. `"PROXY_LOGIN.password"`)
- Slot 3 (`wrap_scheme`): `"machine-aesgcm-v1"`
- Slot 4 (`wrap_version`): single byte `0x01`
- Slot 5 (`grant_id` slot): `request_id` (UTF-8)
- Slots 6–10 (reserved, `sign_scheme`, `digest`, `approval_nonce`, `approval_expires_at_unix`): empty (`0x00000000`)
- Slot 11 (`operation_hash`): `SHA-256(field("standard-reveal") || field(request_id) || field(name) || field(recipient_public_key_32_bytes))`

This exact AAD encoding, `operation_hash`, and known-answer HPKE box are pinned in
`tests/vectors/rebox_standard_reveal.json`.

```json
{
  "request_id": "vop_01...",
  "recipient_public_key": "<32-byte X25519 pubkey, base64>",
  "items": [
    { "name": "PROXY_LOGIN.password", "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." } }
  ]
}
```

Response:

```json
{
  "items": [
    { "name": "PROXY_LOGIN.password", "blind_box": { "scheme": "hpke-x25519-hkdfsha256-aes256gcm-v1", "enc": "...", "ct": "..." } }
  ]
}
```

### Standard-to-Protected signing key & HD wallet re-boxing (`avault rebox-key`)

One-shot `avault rebox-key` transfers a single Standard-tier signing key (`keypair-secp256k1`
or `keypair-ed25519`, `machine-aesgcm-v1`) or 64-byte HD wallet seed (`hd-seed`,
`machine-hd-seed-aesgcm-v1`) to an ephemeral browser sandbox X25519 public key during the
Owner-authorized Standard-to-Protected conversion flow, without returning plaintext key or
seed bytes to Avibe (Python).

`avault rebox-key` takes no CLI options, reads a single strict map-only JSON request from
stdin (never creating a master key on read, rejecting `sys.*`, `.`-suffixed field names,
positional JSON arrays, unknown/duplicate fields, P0 empty-AAD envelopes, and mismatched
`wrap_meta` schemes), derives the public key(s) inside `avault` from the opened secret
material, and verifies constant-time equality against caller-supplied `expected_public_key`
(or `expected_account0.{evm, bitcoin, solana}` for `hd-seed`) **before** HPKE sealing. On
any mismatch or error, stdout is empty and exit status is non-zero (`70`, or `77` for
`keychain_authorization_required`). All opened key/seed buffers are wrapped in `Zeroizing`
and dropped before returning.

**Custody boundary (honest Standard-tier scope):** `avault rebox-key` operates within the
existing Standard-tier OS-account trust boundary — **it does NOT add a new same-UID
isolation boundary**. On every master-key backend (`keychain`, `tpm`, `file`), a same-UID
process already has access to Standard key material via `avault key export` (which exports
the standard master key without a prompt), direct `machine.key` read on the `file` store,
and `rebox` / `deliver run` / `inject` on `machine-aesgcm-v1` local keypairs. `rebox-key`
exists for two specific engineering reasons:
1. `avault rebox` strictly rejects `machine-hd-seed-aesgcm-v1`, so Standard HD wallets
   require an explicit verb that opens `HD_SEED_WRAP_SCHEME` strictly.
2. Separate blind-box purposes (`standard-upgrade-keypair` and `standard-upgrade-hd-seed`)
   and pre-rebox public-key checks provide **Avibe/browser-layer domain separation** so a
   `standard-reveal` flow can never decrypt a signing-key blind box and a mis-addressed
   envelope fails before leaving `avault`.

**Exact HPKE AAD slot layout (`avault:blind-box:aad:v1`):**
- **Local keypair (`keypair-secp256k1` / `keypair-ed25519`):**
  - Slot 1 (`purpose`): `"standard-upgrade-keypair"`
  - Slot 2 (`name`): exact top-level signing key name (e.g. `"ETH_HOT_KEY"`)
  - Slot 3 (`wrap_scheme`): `"machine-aesgcm-v1"`
  - Slot 4 (`wrap_version`): single byte `0x01`
  - Slot 5 (`grant_id` slot): `request_id` (UTF-8)
  - Slot 6 (`reserved`): empty
  - Slot 7 (`sign_scheme` slot): `"secp256k1"` or `"ed25519"`
  - Slots 8–10 (`digest`, `approval_nonce`, `approval_expires_at_unix`): empty
  - Slot 11 (`operation_hash`): `SHA-256(field("standard-upgrade-keypair") || field(request_id) || field(name) || field(curve) || field(expected_public_key_bytes) || field(recipient_public_key_32_bytes))`
- **HD wallet (`hd-seed`):**
  - Slot 1 (`purpose`): `"standard-upgrade-hd-seed"`
  - Slot 2 (`name`): exact top-level wallet name (e.g. `"MAIN_WALLET"`)
  - Slot 3 (`wrap_scheme`): `"machine-aesgcm-v1"` (wire-stable v1 AAD layout slot)
  - Slot 4 (`wrap_version`): single byte `0x01`
  - Slot 5 (`grant_id` slot): `request_id` (UTF-8)
  - Slot 6 (`reserved`): empty
  - Slot 7 (`sign_scheme` slot): `"hd-seed"`
  - Slots 8–10 (`digest`, `approval_nonce`, `approval_expires_at_unix`): empty
  - Slot 11 (`operation_hash`): `SHA-256(field("standard-upgrade-hd-seed") || field(request_id) || field(name) || field("hd-seed") || field(account0_evm_33_bytes) || field(account0_bitcoin_33_bytes) || field(account0_solana_32_bytes) || field(recipient_public_key_32_bytes))`

Known-answer vectors for all three modes are pinned in
`tests/vectors/rebox_standard_upgrade_key.json`.

Request (`keypair-secp256k1` / `keypair-ed25519` supply `expected_public_key`; `hd-seed` supplies `expected_account0`):

```json
{
  "request_id": "vop_01...",
  "recipient_public_key": "<32-byte X25519 pubkey, base64>",
  "mode": "hd-seed",
  "name": "MAIN_WALLET",
  "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." },
  "expected_account0": {
    "evm": "<66-hex compressed secp256k1>",
    "bitcoin": "<66-hex compressed secp256k1 untweaked BIP86 internal key>",
    "solana": "<64-hex ed25519>"
  }
}
```

Response:

```json
{
  "name": "MAIN_WALLET",
  "mode": "hd-seed",
  "blind_box": { "scheme": "hpke-x25519-hkdfsha256-aes256gcm-v1", "enc": "...", "ct": "..." }
}
```

### External source transport (resident agent, macOS and Linux)

`avault source helper` is a **keyless** release check, not a source operation.
It prints `{"file":"avault-op-0123456789ab","sha256":"…"}` and exits 0,
without opening any store, reading stdin or starting the helper. The full
64 lowercase hex characters come from `AVAULT_OP_HELPER_SHA256` at compile
time **only**. Without a valid pin both fields are null and source operations
fail with `helper_unavailable`.

On the authenticated agent socket, use the normal success/error frame plus a
**top-level** `requests` and `requests_by_source` on every source operation
and delivery with a source input, including failures. The latter maps source
id to count (empty on early rejection); `requests` is its sum. Count the
helper-reported HTTP attempts across
open, proof, retries and reads (0 for a cache hit). A killed or broken exchange
without a usable answer counts as **one** of unknown size, not a measured
count. Exception: a closed pipe before any answer byte (including a helper
that has reached its own limit) permits one new start per use. Charge the new
open and repeated work. A second end is `failed`. Never replay a partial
answer, timeout or provider error as a pipe end. Avibe owns rate budgeting. In the January 2027 trial before reusing
proofs, `open` cost 8 requests (6 with one named vault), `version` 1 with
either one or two vaults, and `list`, `item` and `read` 2 each. These are observations, not constants: use the
counts returned by the helper. Source replies fit 1 MiB including wrapper;
otherwise `too_large`. Example frames (replace placeholders with §10.1a's
envelope, the normal blind box and actual metadata):

```json
{"type":"source.connect","source_id":"…","blind_box":{},"approval":{"nonce":"…","expires_at_unix":1800000300}}
{"ok":true,"requests":8,"requests_by_source":{"…":8},"result":{"source_id":"…","envelope":{},"may_write":null,"vaults":[{"id":"…","title":"Example","content_version":14,"active_items":3}]}}
{"type":"source.list","envelope":{},"vault_id":"…"}
{"ok":true,"requests":2,"requests_by_source":{"…":2},"result":{"content_version":14,"title":"Example","entries":[{"id":"…","title":"Example","category":"Login","hosts":["example.org"],"updated":"2027-01-02T05:16:15Z"}]}}
{"type":"source.item","envelope":{},"vault_id":"…","item_id":"…"}
{"ok":true,"requests":1,"requests_by_source":{"…":1},"result":{"fields":[{"id":"password","title":"Password","section":"Credentials","type":"Concealed","empty":false}]}}
{"type":"source.status","envelope":{},"probe":false}
{"ok":true,"requests":0,"requests_by_source":{"…":0},"result":{"last_code":null,"vaults":[{"id":"…","gone":false,"proof_age_secs":18,"content_version":14,"held_values":1}]}}
{"type":"source.forget","source_id":"…"}
{"ok":true,"requests":0,"requests_by_source":{"…":0},"result":{"forgotten":true}}
```

- Connect accepts no vault selection and returns no entries. No vault means
  `vault_gone`; more than 64 means `too_many_vaults`. All later opens are bound
  to the exact envelope list. An unbound id in an `open` or `version` answer
  fails closed (`failed`, end the helper, drop proofs and held values). A
  `vault_id` outside the list fails `wrong_kind` before contacting the helper.
  Approval nonce is 16–128 bytes,
  standard base64. Require `now < expires_at_unix <= now + 300` and consume
  on success. `may_write` may be unknown (null); no write is attempted.
- Lists read no fields, only active entries (at most 5,000). Only validated
  hosts, never URLs. `item` projects just one entry's field metadata; section
  is optional. Its whole item necessarily passes through the helper.
- `probe:false` is local; unknown age/version/code are null. `true` requests
  one version now. Both return every bound id in envelope order. An id missing
  at the last proof has `gone:true`, null version and age, and zero held
  values. An unprobed id is not known gone (`gone:false`). If no vault remains,
  status still returns those rows with `last_code:"vault_gone"`.
  Forget cancels pending work and drops the source. Restore
  requires the full authentic envelope, never just the source id.
- Fixed error codes: `unreachable`, `token_refused` (connect), `revoked`
  (including refusal of a stored token), `vault_gone`, `limit` (optional
  `retry_after_secs`), `not_found`, `too_large`, `too_many_vaults`, `failed`,
  `helper_unavailable`, `cannot_open` (including a different machine),
  `wrong_kind`, `busy`, `memory_limit` (cannot allocate or lock a cache key
  page) and the existing Keychain authorization code. A source
  error uses the code itself as `error`, never free text. Optional `statuses`
  carries the helper's last failing exchange's HTTP status numbers (up to
  eight), not SDK text. `token_refused` and `revoked` mean 1Password no longer
  accepts this access, **not** proof that the owner withdrew it. An unsupported
  SDK or a frozen account could have the same effect. End the helper and drop
  held values, never request deletion of the envelope or the entry list.
- An ordinary delivery error on a request with source inputs keeps its normal
  `error` text and uses `code:"delivery_failed"` unless it already has a code.
  For example, a supplied grant that has expired gets `grant is missing or expired`;
  omitting the required grant gets `grant_id is required`. No provider diagnostics
  accompany these errors. Frames without sources are unchanged.

`deliver.inject` refuses the entire request with `not_to_file` if any input
is a source. Do this before contacting a helper, opening local secrets or
writing a file. The same rule applies to one-shot `deliver inject`.

On `deliver.run` replace any `secrets` element, on
`deliver.fetch` its `auth`, or on `totp` the equivalent top-level fields, with:

```json
{"name":"LOGIN.password","tier":"source","source_envelope":{},"vault_id":"abcdefghijklmnopqrstuvwxyz","item_id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","field_id":"password"}
```

Keep `env`, request spec or `min_ttl_secs` as appropriate. No local
`envelope`, inline release or extra selector. Item ids have the vault id
alphabet/length; field ids are opaque UTF-8, 1–128 bytes, no control characters.
A delivery can mix accounts. Group by source id, rejecting two different
envelopes for one id before I/O. Fetch each account through its own helper;
only sealed values and references survive across account lookups. Recheck all
proofs together before opening local keys and at handover. Avibe owns naming,
grants and host policy as for Standard. Only `totp` accepts type `Totp`; the helper gives only
the code and period. Bound the window from **before** the read, measure the
remaining TTL again at return and ask once more on a crossing or insufficient
TTL, waiting for the next window if needed. Never cache codes. One-shot
source delivery fails `agent_required` (stderr, exit 70); no fallback.

`grant_id` is required if any input is Protected; when supplied it must be live. Resolve sources **before**
taking a grant snapshot or local delivery keys. A separate per-source flight
coalesces misses without holding state, grant or master locks over network I/O.
Waiters share that flight's account-wide failure (including limits, revocation,
transport failures and helper loss), not another item's error or the loss of
just one vault. Only the worker counts the HTTP attempts. A later use may ask
again. At most 16 of the 64 connections can be asking or waiting for sources;
excess work gets `busy` immediately. A complete cache hit under fresh proofs,
local status and forget need no source place. Release the place before running
a command or doing a fetch. Check the peer while waiting,
before asking, and at handover on both paths. A caller disappearing after
`open` cancels the pending read, not the successful session: do not record a
provider failure. An action already handed off cannot be recalled.

Hold each value sealed under its own random key. Pack up to 128 independent
32-byte keys per strictly locked page, allocating pages on demand within one
account only. Wipe each slot before reuse; the last key's drop wipes the whole
page and unlocks it. A lock refusal fails closed with `memory_limit`, never
an unlocked fallback. This is a local resource error, not a provider failure.
Use only under a proof younger than 300 seconds from the time **asked** on
`BootInstant`, including sleep. Recheck at handover. Prove on demand when
stale, never in the background. Retry a transient `unreachable` proof once,
not a limit or a pipe timeout. The helper also reports its deadlines as
`unreachable`, so do not retry after 20 seconds (its shortest deadline).
If a proof expires during a read, discard that reply, reprove and read again
once. If an earlier account's proof expires while gathering others, make one
more pass over the same slots before taking local keys. Handover still fails
closed without network I/O. A fresh
`open` or one `version` proves all bound vaults at one instant. A `list`
proves just its named vault. Supply the proven number on `read` and `item`
only while fresh. A matching `proof:false` echo **never renews the time**.
If the number differs, discard only that vault's values; with `proof:true`
take its new number and the time the request began. With `proof:false`
discard the payload and proof too, ask `version` once and try the read again.
Never compare entry timestamps. A missing bound vault loses its values and
returns `vault_gone`; the others remain usable.

Each account's values are keyed by `(vault, item, field)` and expire after
900 seconds idle. Its helper stays available, even after metadata-only use,
until 60 minutes idle or 12 hours from start. Check both limits on the clock
that includes sleep, at maintenance and before reuse. No new request after
expiry; an in-flight one may finish. No timer asks the provider or extends
these limits. The agent idle option expires grants and the store master, not
this cache. Refusal, revocation, loss of all vaults, forget and shutdown clear
all held values of the source and end the helper.

### External source transport (Windows contract, one-shot avault)

This section specifies the Windows boundary; it does not enable a target. The
agent socket, grant cache and five-minute proof rule above are Unix-only.
Windows keeps **only the SDK session** between uses, never a usable field
cache. `op-helper/PROTOCOL.md` specifies the bootstrap, pipe name, mutual proof,
record bytes and teardown; `tests/vectors/windows_source_pipe.json` covers both
initial discovery and reuse. The same-user residual in §17 still applies.

**Connection and custody.** Only the instance owner may connect, replace or
disconnect. Do **not** use the ordinary one-shot `pubkey`: it derives from
`machine.key`, so a recorded blind box plus a later copy of the home could
reveal the token without opening the DPAPI-protected source envelope.

For each `source.challenge` avault generates a fresh X25519 pair. Return its
public key and fingerprint, plus the private half protected by user-scope
DPAPI as below, with additional entropy
`ASCII("avault:source:connect-key:v1:") || ASCII(source) || decoded_nonce`.
This domain is distinct from the token's. Only the public half and challenge
go to the browser. The service keeps the
protected private half **only in memory** with the challenge, bound to the
owner session, source and replacement. It atomically takes and forgets that
state before dispatching `source.connect` with the protected half, approval
and blind box. Never persist either box. An expired, failed or lost attempt
needs a fresh challenge. A replacement uses a fresh source id.

At both steps avault validates the canonical source id, approval nonce
(standard base64, 16–128 decoded bytes) and `now < expires_at_unix <= now + 300`.
At connect it unprotects the private half, opens the box only with that key
and the `external-source-connect` AAD including nonce and expiry, wipes the
key and checks expiry again before commitment. A recorded box alone is not
reusable. DPAPI does not consume a blob; the service enforces single dispatch.

Before sealing as in §10.1a, protect the source token with Windows
user-scope DPAPI. Use `CryptProtectData` / `CryptUnprotectData` with
`CRYPTPROTECT_UI_FORBIDDEN`, no machine flag, no prompt, and the 32 ASCII
source characters as additional entropy. Put the resulting blob inside the
machine envelope. Replace `machine-aesgcm-v1` by `machine-dpapi-aesgcm-v1` in
the envelope, `wrap_meta` and the AAD of **both** layers. Reject the other
platform's scheme in both directions, without retry or implicit migration.
Authenticate and unwrap the entire envelope and unprotect before using even a
warm helper. On failure return `cannot_open` without contacting it. Distinguish
an unavailable user DPAPI context in this logon session (`session_unavailable`)
from a token that cannot be opened; do not infer the cause from an SSH
environment variable. Preserve the envelope and references in either case.
A copied home including the file key is insufficient. No change to the owner's other
secrets, store, export or recovery rules. Wipe temporary plaintext, including
DPAPI output before freeing it. Neither token nor field goes through Python,
argv, diagnostics, a backup or a staging file.

**Service and client.** `avault.exe source exchange` takes a single JSON
object on stdin and returns a single result frame as above (1 MiB each).
Use `source.connect`, `source.list`, `source.item`, `source.status` and
`source.forget`, plus `deliver.run`, `deliver.fetch` and `totp` with the same
source inputs and delivery policy. Refuse `deliver.inject` with `not_to_file`.
No raw `read` verb. No grant substitution: reject Protected inputs and grant
ids here. Existing local-only paths do not change.

The JSON stream is delimited by EOF. For `deliver.run` the caller passes the
write end of a separate, concurrently drained anonymous pipe in its explicit
handle list (`AVAULT_SOURCE_RESULT`, decimal handle); only the control result
goes there. The child inherits the command's normal stdout and stderr, not the
control handle or stdin. Other exchanges return JSON on stdout. A private use
wraps the ordinary request as `{"once":{"<source>":"<suffix>"},"request":{}}`.
Only the service passes a lifetime handle (`AVAULT_OP_LIFETIME`); it cannot be
used with `deliver.run`. Launch returns the new child's `pid` for exit tracking.
An ensure result has `started:false` for an authenticated existing helper,
otherwise `started:true`, `pid` and `once` (null for a shared launch).
`source.forget` optionally takes the private `once` suffix with `source_id`.
`source.challenge` takes `source_id` and `approval`, returning `public_key`,
`fingerprint` and `protected_receiver` (standard base64); `source.connect`
requires that last field in addition to the Unix inputs.

`probe:false` authenticates locally, reports unknown
observations and zero held values; `probe:true` reads a fresh version. Always
read each selected item afresh, grouping fields of one item for one use only.
Keep the vault binding, active-item, typed projection and TOTP checks above.
No timer contacts 1Password. Use measured counts, since even a read can cost
an extra list after a change.

A successful `totp` read too near the boundary returns **only**
`{"next_period":<Unix seconds>}` as its result, never the expiring code.
That client has disconnected. Retire any private helper. The command waits
cancellably until that instant (zero if passed; reject waits over 60 seconds,
allow 25 ms boundary margin), holding no connection or service lock. Cancellation
ends the use without another start. Recheck the same authorized source, ask
the service to ensure it again under the ordinary rules, then read once with
`after_wait:true` and the original minimum. No third attempt, no replay on
error. A shared helper needs no new open. If private twice, there are two
separate launches and two reads: meter every frame exactly once and retain
both starts in the aggregate `one_shot_sources`, not a union across exchanges.

- Only the service invokes a launch-capable exchange. In addition to connect,
  `{"type":"source.ensure","envelope":{}}` prepares a current source for use;
  the result identifies the ordinary pipe or returns the private `once` suffix.
  The service checks the current envelope and serializes starts with retirement.
  It owns a separate lifetime signal per helper, not tied to the launching
  avault's output. A command unable to reach a helper asks the service; it
  cannot start one as a last resort. The service never accepts a command to
  run on its behalf. The command and its one-shot client stay in their job.
- Check the SID on the actual pipe handle **before** any bytes. A foreign or
  unverifiable owner is `pipe_untrusted`: no request, no new name, no private
  fallback. Access denied alone proves nothing. For a write denial, a fresh
  `READ_CONTROL` owner check can establish same-user ownership but cannot
  authorize I/O on another handle. Resolve first-start contention by waiting
  for the winner, not by opening two sessions. The pipe has one place: wait
  at most 5 seconds for it, then return `busy` only before admission or any
  handoff. Avibe retries after 2 and 4 seconds, as on Unix. A missing name
  permits a service start. Only verified same-user unavailability before dispatch
  (elevation or exit) permits a private helper for this use. It must pass
  the identical owner and token checks. A failed proof or corrupt record is
  `failed`, never a downgrade or an automatic replay.
- Report `requests` and `requests_by_source` on successes **and failures**,
  including startup and private use. Charge each exchange once; add a top-level
  `one_shot_sources` array of the affected source ids (unique and sorted per
  frame; empty otherwise). The service accounts for its own opens; clients account for
  their own replies. Do not replay a possibly dispatched delivery.
- `source.forget` needs only the id, not an openable token. Fence new starts
  and cancel pending work before retirement; end the old helper on disconnect,
  replacement, Quit, Stop, reset and binary update. A private use also ends
  at completion or cancellation. Close the service's lifetime signal even if
  the pipe is occupied. Confirm exit, not merely an attempted end. Use
  separate verified generations; defer removal of a busy old executable rather
  than replacing it in place or failing the update. No reuse across pins.

**Executable boundary.** The keyless `source helper` reports the pinned sibling
`avault-op-<first 12 hex>.exe` and full hash, or nulls as above. Do not expose
Windows support from a version number alone. Sign the helper first, embed its
finished SHA-256 in avault, then sign avault. Publish only the checked pair.
Launch from a private verified directory, pin the image against substitution
through process creation, and pass an explicit handle list.

**Crash-dump boundary.** Terminate on a fault rather than hand it to Windows
Error Reporting. Start the helper with a protected user-only process DACL,
no `GOTRACEBACK` setting (in particular not `wer`), no `SetTraceback` call,
null stderr and no dump writer. Leave reporting disabled and let Go terminate
on a fatal fault (exit 2). In `avault.exe` install a last-chance fault handler
that terminates immediately, without diagnostics, before handling source
secrets. Do not refuse a machine merely because a `LocalDumps` key exists.
A fault no application can catch on a machine with administrator-enabled
dumps is a residual risk. An administrator, a debugger, the paging file and
the sleep image remain outside this guarantee. SDK, Go and WebAssembly copies
can remain until process exit, even for `item`.

**Windows acceptance checks (not claims of coverage).** With Defender on,
check a second user's first-instance claim (no byte, no delivery), simultaneous
starts (one SDK open), immediate caller EOF with the helper alive, ten uses
and their measured requests, and expiry across sleep. Check elevated start
then ordinary use **and stop**, including actual process exit, stop during
work, update and reset. Check `cannot_open` under another account with a
copied home and after an administrative reset and fresh logon of a local
account; distinguish that from a normal password change or managed recovery.
Start Avibe over key-authenticated SSH: check whether user DPAPI is unavailable,
verify no deletion and reopen the unchanged source on a normal local start
without replacing the token.

On an isolated Windows host, enable full `LocalDumps` first machine-wide,
then separately by image name. For each configuration first prove a crashing
control program produces a dump. With a synthetic marker in place of a token,
exercise an access violation, fail-fast, Go panic, WebAssembly fault and a
fault in `avault.exe`. Require **no dump file** in `CrashDumps` for each;
a dump is a failed check, not a reason to search it for the marker.

### System credential transport

With the normal `--store` options, `system seal --key KEY` reads 1 byte–1 MiB of raw stdin
and writes the JSON below. `system unseal --key KEY` reads that JSON (max 2 MiB), verifies
the requested key, domain, version, scheme and both authentication tags, and writes exact
raw bytes to stdout, **without a newline**. The first stdin line still unlocks an explicit
`file-passphrase` store. Status: `0` success, `77` Keychain approval needed, `70` other
failure. Do not place secrets in argv, logs, environment-based RPC payloads or diagnostics.

```json
{"v":1,"domain":"system","key":"sys.im.slack.default.bot_token","scheme":"machine-aesgcm-v1","ciphertext":"<base64>","nonce":"<base64>","wrap_meta":"<JSON string containing v, scheme, wrapped_dek and dek_nonce>"}
```

On the same peer-UID-authorized socket, `system.seal` takes `key` and `plaintext_b64`
(standard padded base64); `result` contains `key` and `envelope`. `system.unseal` takes an
`items` array of `{key,envelope}`. An empty batch succeeds without store access. Otherwise
one existing master handle is acquired for the entire batch; **only sealing** may create
a master on first use. At most 128 items; request and response frames at most 2 MiB.

The ordered `result.items` array has `{key,ok:true,plaintext_b64}` or
`{key,ok:false,code,error}` per input, preserving duplicate keys and isolating malformed
items. Codes: `invalid_key` (key missing/invalid; the result uses `""` rather than
reflecting unvalidated input), `key_mismatch`, `invalid_domain`, `corrupt_envelope`
(including malformed metadata and AEAD authentication failure). A missing store or
Keychain denial is instead a **frame** failure, with no partial plaintext; in particular
`keychain_authorization_required` retains its existing code and authorize hint. No grant,
shared token, or interactive unlock is added to either system RPC.

### Mail transport

`mail provision|attest|seal|open` is one-shot only, with the closed request and result schemas below. `open` returns content only to the local mail consumer. For `open`, exit 0 requires inspecting `status`; the other verbs return exactly their listed result or fail, never `rejected`. An `open` result of `rejected` has no payload. Exit 77 means Keychain authorization required, 70 other helper failure. A failed, incomplete or unrecognized response is never evidence against a letter.

One UTF-8 JSON object each way over private pipes, exact fields, compact output without
newline. Caps include framing, per pipe. No payload in argv, environment or files. Strings
unless shown otherwise. `Slot = {backend_origin,instance_id,seal_key,sign_key,key_id,sealed_slot}`;
`Recipient = {instance_id,seal_key,sign_key,key_id}`. Binary fields including `content` use
§10.3 encoding. No socket, grant, generic opener or plaintext fallback.

| Verb | stdin | stdout on completion | Cap (bytes) |
|---|---|---|---:|
| `provision` | `{backend_origin,instance_id}` | fresh `Slot` without proof | 4,096 |
| `attest` | `{slot:Slot}` | `{proof}` | 4,096 |
| `seal` | `{slot:Slot,recipient:Recipient,letter_id,content}` | `{sealed}` | 98,304 |
| `open` | `{slot:Slot,letter:{letter_id,sealed}}` or `{slot:Slot,letter:null}` | one result below | 1,572,864 |

```json
{"status":"opened","kind":1,"sender_id":"<J>","sender_seal_key":"<X_s>","sender_sign_key":"<A_s>","sender_key_id":"<K_s>","content":"<content>"}
{"status":"opened","kind":2,"sender_id":"smtp.avibe.email","sender_seal_key":null,"sender_sign_key":"<A_s>","sender_key_id":"<K_s>","content":"<content>"}
{"status":"rejected"}
```

Reject `file-passphrase` before reading stdin. Only `provision` may create a master.
Authenticate the local request and slot before interpreting `letter`. Missing, extra,
duplicate or trailing local values, invalid slot, cap or helper failures give no result:
empty stdout and no input-derived diagnostics. Only after slot success, **all** letter
errors, including null, malformed or duplicate inner fields, give 0 and `rejected` with
no stderr. Wipe owned private material, transient plaintext and encoded buffers.

Before calling `open`, Avibe must match the complete pulled row and lease to the requested
and active key ID; uncertainty means no call, ACK or refusal. For a matched row send only
an exact UUID and a single string `sealed` of 1–1,485,547 ASCII base64url characters,
otherwise `letter:null`; never forward raw relay JSON. Recheck pairing, owner, slot,
addressing and lease before release or disposition. Keep sealed on helper failure; discard
partial output, reap even after a broken pipe, and preserve an observed exit 77.

**Binary piece pipes.** `mail seal-piece` and `mail open-piece` are also one-shot,
headless and require an existing master. No path arguments or payload files. Each
pipe contains `u32be(header_json_len) || header_json || raw_bytes` ending at EOF.
The header is one closed UTF-8 JSON object, 2–4,096 bytes inclusive. Use the same
`Slot`, `Recipient` and canonical binary strings above; only the body is raw.
Use integer JSON numbers for kind, index, count and length. Let `Piece` denote
`{letter_id,file_sha256,piece_index,piece_count,file_len}`.

- `seal-piece`: `{slot:Slot,kind:3,recipient:Recipient,...Piece}` or
  `{slot:Slot,kind:4,gateway:{seal_key,key_id},...Piece}` (all five fields at top
  level; the unused destination must be absent), then exactly the expected piece,
  at most 16,777,216 bytes. Reply `{"status":"sealed"}` then the sealed bytes.
- `open-piece`: `{slot:Slot,piece:Piece}` then the sealed bytes (max 16,842,800).
  Authenticate the slot before interpreting `piece`. As for letters, malformed
  outer framing or local failure is not a refusal (77 for Keychain authorization,
  70 otherwise). After authentication, invalid nested metadata, short, oversized,
  extra or unverifiable wire bytes give exit 0 and `{"status":"rejected"}` with
  no body. Success gives exit 0 and the kind-3 header below followed only by
  the verified bytes. An opened empty file and a rejection differ by status.

```json
{"status":"opened","kind":3,"sender_id":"<J>","sender_seal_key":"<X_s>","sender_sign_key":"<A_s>","sender_key_id":"<K_s>"}
```

Avibe bounds the calls to one piece per process, 30 seconds and at most two
concurrent processes. As for `open`, discard partial output on helper failure.

### Transport

Two modes, the same integration touchpoints as `askill`. **Neither channel returns User Vault plaintext or custody keys.**

- **P1 — CLI subprocess (askill-shaped).** Avibe spawns the `avault` binary. Control args via argv/JSON; **bulk blobs (blind boxes, ciphertext) via stdin** (kept out of argv so they don't show in `ps`); results via **stdout JSON** (length-prefixed header and raw body for mail pieces). The `run` child inherits stdio. One-shot: use the key, zeroize, exit.
- **P2 — resident agent (unix socket).** `avault agent` listens on `~/.avibe/run/avault.sock` (0600) and exchanges **length-prefixed JSON frames**. Authorization is **`SO_PEERCRED` (Linux) / `LOCAL_PEERCRED` (macOS)**: `avault` reads the connecting peer's uid/pid to confirm it is the same-user Avibe daemon — **no shared token**, so no decrypt-authorizing secret is re-introduced into Python. The agent is resident so it can hold the grant DEK-cache and act as the signing oracle (keys held across calls).
- **Protected `deliver_run` child lifetime:** each resident-agent `deliver_run` helper runs in its own Unix process group (`setpgid(0, 0)`). While waiting for the child, the agent monitors for full client socket close (callers must close the `avault.sock` descriptor to cancel; a write-half-closed caller that calls `shutdown(Write)` while still waiting to read its reply is preserved) and for agent shutdown. When the caller closes its socket (Ctrl-C, `SIGINT`/`SIGTERM`, timeout, terminal close, or crash) or the agent shuts down, the agent cancels the entire child process group with `SIGINT`, then `SIGTERM` (1 s grace), then `SIGKILL` (1 s grace) while holding the leader unreaped so the PGID cannot be recycled and stubborn descendants are also terminated, then reaps the leader and frees the worker slot. A long-running child whose caller or terminal closes is therefore ended too — a protected run's delivered secret lives only as long as its caller.

Each agent frame is a 4-byte unsigned big-endian JSON byte length followed by
that many UTF-8 JSON bytes. Frames are processed sequentially on a connection;
there is no request-id multiplexing in Phase B. Separate connections are served
concurrently (see Concurrency and key lifetimes). Every response is one frame:

```json
{ "ok": true, "result": { "...": "..." } }
```

or:

```json
{ "ok": false, "error": "what failed, never secret bytes" }
```

An error frame may also carry a stable `code` that callers act on. Outside
requests with source inputs and source verbs, the only code is
`keychain_authorization_required` (Keychain authorization below).

`pubkey` publishes the agent's fresh in-memory receiver keypair:

```json
{ "type": "pubkey" }
```

Response `result` is the same object as the CLI `pubkey` output:

```json
{
  "public_key": "<base64 raw 32-byte X25519 public key>",
  "fingerprint": "<lowercase hex SHA-256 of the raw public key>"
}
```

This key is generated at agent start, never written to disk, and changes on
restart. Protected-tier callers must re-pin / re-attest it per agent lifetime
(§11.4).

`grant` opens browser-sealed DEKs to the agent's current pubkey and caches them by
`grant_id` until the fixed TTL expires. The TTL is strict and does not slide; idle
timeout or process restart also clears the cache. DEKs are stored in the same
dedicated locked 32-byte pages as master keys. Delivery DEKs are keyed by
`{grant_id, name}`. Signing DEKs are keyed by
`{grant_id, name, scheme, digest}` so one approved signing blind box cannot be
replayed for a new digest.

```json
{
  "type": "grant",
  "grant_id": "gr_123",
  "purpose": "deliver",
  "ttl_secs": 300,
  "deks": [
    {
      "name": "OPENAI_API_KEY",
      "dek_blindbox": {
        "scheme": "hpke-x25519-hkdfsha256-aes256gcm-v1",
        "enc": "...",
        "ct": "..."
      },
      "approval": {
        "nonce": "<base64 16..128 random bytes>",
        "expires_at_unix": 4102444800
      }
    }
  ]
}
```

Response:

```json
{ "ok": true, "result": { "granted": 1, "ttl_secs": 300 } }
```

`purpose` defaults to `deliver` for delivery grants. A delivery grant must not
include `scheme` or `digest`; a signing grant must include both. `digest` is hex
on the JSON wire, but the blind-box AAD authenticates the decoded 32-byte digest.
`grant_id` must be non-empty. `ttl_secs` defaults to 300, must
be positive, and is capped at 86400. The same normalized `ttl_secs` value is
authenticated in each grant DEK blind box as an 8-byte unsigned big-endian field
inside `operation_hash`. It is the original approved operation duration, not
the binding's remaining wall-clock lifetime, and must stay identical across the
sealer and the resident agent. The effective grant expiry is independently
bounded to the earlier of `now + ttl_secs` and the approval's absolute
`expires_at_unix`, so relaying the original operation duration cannot extend a
resident DEK cache past its binding deadline. TTLs never slide.

`release` and `revoke` are aliases. They drop and zeroize the grant if present:

```json
{ "type": "release", "grant_id": "gr_123" }
```

Response:

```json
{ "ok": true, "result": { "released": true } }
```

#### Concurrency and key lifetimes

- **Concurrency.** Each connection gets its own worker, up to 64 at once, so a
  long `deliver.run` child or a slow fetch never blocks other callers. A
  connection beyond the limit, or one whose worker cannot start, receives an
  error frame ending in `retry later` (for example
  `{"ok":false,"error":"agent is busy; retry later"}`) and is closed; the agent
  keeps serving. There is no global operation lock.
- **Key handles live only for the crypto.** A request validates its grant,
  takes reference-counted handles to the DEKs (and, for standard entries, the
  master), opens its envelopes, and drops the handles before it runs a child,
  performs a fetch, or writes an inject file. Only the opened values it is
  delivering stay alive during that external I/O.
- **Revocation.** `release` / `revoke` removes the grant under the state lock.
  Each request takes its grant snapshot under the same lock, and that snapshot
  is its linearization point. A request whose snapshot comes after the removal
  fails with `grant is missing or expired`. A request that took its snapshot
  first may still open its envelopes and finish its current delivery. It never
  holds a DEK across external I/O, so the DEK pages are zeroized no later than
  when that request's in-memory crypto finishes.
- **Expiry.** The listener thread purges expired grants, consumed approval
  nonces, idle grants, and an idle master every poll interval (200 ms), and
  every use re-checks TTL and idle age, so expiry never depends on a request
  arriving and never revives an idle grant. All of these lifetimes run on a
  clock that counts the time the computer sleeps (`BootInstant`; `Instant`
  stands still then on macOS and Linux). A `grant` is published atomically
  with consuming its approval nonces and resetting the idle clock, so
  maintenance cannot purge a grant whose nonces were already spent. A grant
  whose TTL or approval deadline passed while its DEKs were being opened is
  rejected without consuming its nonces or touching the idle clock. The idle
  clock moves only on a published grant, a successful key open, or a `release`
  that removed a grant; `pubkey`, invalid requests, replays, and failed opens
  never extend it.
- **Standard master cache.** With a machine store (`auto`, `keychain`, `tpm`,
  `file`), the master is loaded on the first standard-tier use. Concurrent cold
  loads share one store access, and only requests that need the master wait
  for it: maintenance, `pubkey`, `grant`, `revoke`, protected-only delivery,
  and signing never do. Each use refreshes the cache's idle clock, which is
  read and written inside the cache lock, so concurrent uses refresh it in
  order. The cached master is dropped after `--idle-timeout-secs`
  without a standard-tier use; the next use reloads it from the store without
  UI (§13). A `file-passphrase --unlock` agent holds its operator-unlocked
  master for the agent lifetime, as before, because it has no re-unlock path.

Agent delivery uses cached protected DEKs selected by `{grant_id, name}`. It never
accepts a `dek_blindbox` on delivery frames; protected DEKs must enter through
`grant`. Standard entries in a mixed run are opened with the standard
machine-rooted store inside the same resident-agent frame.

`deliver` run:

```json
{
  "type": "deliver.run",
  "grant_id": "gr_123",
  "command": ["/usr/bin/env", "python3", "sync.py"],
  "secrets": [
    {
      "name": "OPENAI_API_KEY",
      "env": "OPENAI_API_KEY",
      "tier": "standard",
      "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." }
    },
    {
      "name": "PROD_DB_URL",
      "env": "DATABASE_URL",
      "tier": "protected",
      "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." }
    }
  ]
}
```

Response:

```json
{ "ok": true, "result": { "exit_code": 0 } }
```

`deliver` fetch:

```json
{
  "type": "deliver.fetch",
  "grant_id": "gr_123",
  "auth": {
    "name": "GITHUB_TOKEN",
    "tier": "protected",
    "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." }
  },
  "request": {
    "method": "GET",
    "url": "https://api.github.com/user",
    "allowed_hosts": ["api.github.com"],
    "inject": { "type": "bearer" }
  }
}
```

Response `result` is the normal fetch output:

```json
{ "status": 200, "headers": { "...": "..." }, "body": "..." }
```

`deliver` inject:

```json
{
  "type": "deliver.inject",
  "grant_id": "gr_123",
  "path": "/path/to/secrets.env",
  "format": "dotenv",
  "secrets": [
    {
      "name": "OPENAI_API_KEY",
      "key": "OPENAI_API_KEY",
      "tier": "protected",
      "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." }
    }
  ]
}
```

Response:

```json
{ "ok": true, "result": { "ok": true } }
```

Agent `sign` uses the cached signing DEK selected by
`{grant_id, name, scheme, digest}` to open the signing-key envelope, signs the
caller-provided digest, and wipes the private key immediately.

```json
{
  "type": "sign",
  "grant_id": "gr_123",
  "name": "ETH_SIGNING_KEY",
  "key_envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." },
  "digest": "<hex 32-byte digest>",
  "scheme": "ecdsa-secp256k1-recoverable"
}
```

Response `result` is the normal signature output:

```json
{ "signature": "<hex signature bytes>", "recovery_id": 0 }
```

Agent `totp` computes a live RFC 6238 code for a Standard-tier envelope or a
Protected-tier envelope covered by a `deliver` grant DEK, never releasing the
seed and dropping the grant/master handle before any `min_ttl_secs` window wait:

```json
{
  "type": "totp",
  "grant_id": "gr_123",
  "name": "GITHUB.totp",
  "tier": "protected",
  "envelope": { "ciphertext": "...", "nonce": "...", "wrap_meta": "..." },
  "min_ttl_secs": 5
}
```

Response `result` has `{ "code", "period", "remaining_seconds", "expires_at_unix" }`.

### Where avault's own keys live (esp. Linux without a Keychain)

- **The resident blind-box X25519 receiver is ephemeral and in-memory.** Generated at agent start, it is never written to disk. The protected tier pins/attests the current public key (re-pin on agent restart). Browser and mail identities (§§10.2–10.3) instead persist as separate opaque, machine-rooted records; only the master needs durable secure key storage.
- **Master-key store on macOS:** default `auto` uses Keychain generic-password storage for the standard-tier master key when available, but preserves existing file-store keys and only uses the file-store floor when that file key already exists. It deliberately does not attach Touch ID / user-presence access-control flags because standard-tier secrets must be usable by unattended agents. Background access never shows Keychain UI; see Keychain authorization below.
- **Master-key store on Linux (strongest available wins, once implemented):**
  - **TPM 2.0** (present on most Linux hosts) — seal the master key to the TPM; the wrapping key never leaves the chip, optionally bound to PCRs/policy. This is the Linux analog of Keychain/Secure Enclave.
  - **systemd-creds / kernel keyring** — unseal at service start (via TPM or a host key) into non-swappable kernel memory; good for headless services.
  - **`file (0600) + mlock` / Windows protected DACL + `VirtualLock`** (the no-hardware floor) — owned by the service user, kept out of swap and coredumps where the OS allows it.
- **Honest floor:** with no hardware root and no operator factor, the master key's at-rest protection reduces to the **OS user account** (the fundamental law again). The file store is plaintext-at-rest: it resists other users / remote / a stolen disk (with full-disk encryption), but not an attacker already running as your uid. Optional hardening: wrap the master key under a **boot-time passphrase KEK** or a **cloud KMS KEK** (stronger at rest, at the cost of headless start or a network + bootstrap credential). And note: the **protected tier stores nothing decryptable on the box at all** — for high-value secrets, that side-steps the Linux at-rest question entirely.

### Keychain authorization

macOS asks the user once to let a newly installed or re-signed binary read an
existing Keychain item. A background process that triggers that dialog, or many
processes triggering it at once, produces a storm of prompts the user did not
ask for. So avault separates the two cases:

- **Background (every verb, and the resident agent).** Keychain calls run with
  user interaction disabled. If macOS needs approval (or the keychain is
  locked), the call fails with `errSecInteractionNotAllowed` or, as macOS 26
  reports a binary it has not approved, `errSecAuthFailed`. No prompt was
  shown, so neither is the user's answer: both mean authorization is required.
  The error carries the hint `run avault key authorize in a logged-in session`
  and the authorization-required code below. The one-shot CLI prints the full
  cause chain, and the resident agent returns it in the error frame. The typed
  Keychain status is preserved, so store policy does not change: `auto` falls
  back to an existing file key on `errSecInteractionNotAllowed` exactly as for
  any unavailable Keychain, and never on `errSecAuthFailed`. A file/Keychain
  key mismatch is never downgraded, and no error ever selects another backend
  or creates a replacement key.
- **Explicit (`avault key authorize`).** The only verb that lets macOS show
  its prompt. It reads the existing key (for `auto`, the same policy as a
  background load, including file-key migration) and never generates a key.
  Callers must invoke it only in response to a user action. Here
  `errSecAuthFailed` follows a prompt, so it is a refusal or a failed
  authentication and starts the cooldown below.

**Authorization-required contract.** Callers recognize the condition by its
code, never by message text:

| Transport | Signal |
| --- | --- |
| One-shot CLI | exit status `77`; stderr still carries the cause chain and hint |
| Resident agent | error frame `{"ok": false, "error": "...", "code": "keychain_authorization_required"}` |

Outside the external source transport, only this condition exits `77` or sets `code`. Every other avault failure
exits `70` and omits `code`, so callers ignore codes they do not know. The
expected response is a one-time "Authorize avault" action that runs
`avault key authorize`, then a retry. One-shot `deliver run` otherwise exits
with the child's status, so there a `77` is ambiguous with a child that exits
`77` itself; the agent's `code` is not. CI checks the contract against a real
temporary keychain (`tests/macos-keychain-authorization.sh`): a binary with a
different code identity fails without a prompt and exits `77` with the hint.

Explicit authorizations are serialized through a per-user gate: an advisory
`flock` on `keychain-authorization.lock` in `bot.avibe.avault/` under the
Darwin per-user temporary directory (`confstr(_CS_DARWIN_USER_TEMP_DIR)`), so
every process of the user shares it regardless of `HOME`, `AVAULT_HOME`, or the
agent socket path. The directory must be an owner-only directory owned by the
user, and the lock file is opened with `O_NOFOLLOW` and must be a private
single-link regular file; anything else is rejected, never repaired. The kernel
releases the lock when the holder exits or crashes.

- The first caller shows the prompt. A caller that finds the gate held prints
  that it is waiting, waits at most 120 s, and then reuses the outcome with a
  background read instead of queueing a second dialog.
- A denied or cancelled prompt (`errSecUserCanceled`, `errSecAuthFailed`)
  records a 120 s cooldown in the lock file. The window starts when the user
  answers, not when the prompt opened. Until it passes, every caller fails fast
  with the remaining time and no prompt. Other failures record nothing, and
  success clears the record. A record that is unreadable, or ends more than
  one window from now, is rewritten to exactly one window from now. Bad
  metadata can therefore suppress prompts for at most one window, and never
  re-enables them early.

### macOS code identity

Keychain decides which programs may read the master-key item by code identity.
The item's access list records the designated requirement (DR) of every binary
the user approved, and its partition list records the signer: `teamid:<TEAM>`
for an Apple-issued certificate, `cdhash:<hash>` for an ad-hoc signature. An
ad-hoc DR is the binary's own cdhash, so every ad-hoc release was a new program
to Keychain and needed approval again.

macOS releases are therefore Developer ID signed with hardened runtime,
notarized, and carry exactly this DR (`docs/RELEASING.md` describes how the
release workflow enforces it):

```text
designated => identifier "bot.avibe.avault" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = <TEAM_ID>
```

The DR names the code identifier and the Team, not a hash or a certificate, so
every later release, including one signed by a renewed certificate of the same
Team, satisfies an approval the user already gave. The identifier and the Team
are permanent: changing either makes every approval stale.

- **One-time migration from ad-hoc releases.** On a machine that ran ad-hoc
  releases, the existing item does not yet trust the Developer ID DR. The first
  Developer ID release meets it like any re-signed binary: background calls
  fail without a prompt and report `keychain_authorization_required`, and the
  user approves once through `avault key authorize` (Keychain authorization,
  above). Later releases read
  the key without UI. The item and the key do not change; only the item's
  access gains the new identity. A first install creates the item from a
  Developer ID binary and needs no migration.
- **The signing key is custody-critical.** Any binary with this identifier,
  signed by a Developer ID certificate of this Team, satisfies the DR;
  notarization is not part of it. Whoever holds the Developer ID private key
  can therefore sign a binary that reads the standard-tier master key without a
  prompt on every machine that approved the DR. This does not move the
  standard tier's boundary, which is already the OS account (§4.1): it still
  needs code running as the user. It does hand Keychain's application gate to
  the key holder, so no policy the genuine binary enforces binds them. In CI
  the `.p12` and its password exist only in the tag-restricted `apple-signing`
  environment. Treat every copy as custody material, and a leak as a custody
  incident, not only a release incident. Protected-tier secrets are
  unaffected: avault holds no key that opens them.
- **Hardened runtime.** It needs no entitlements: Keychain access, `mlock`,
  crash-dump hardening, child processes, HTTPS, and the agent socket behave as
  before. dyld drops `DYLD_*` variables from avault's own environment, so
  `deliver run` children on macOS never inherit them. Keeping them would take
  the `allow-dyld-environment-variables` entitlement, which weakens the custody
  process's own protection against code injection; avault does not request
  it.

### Authentication — who may call avault

- **Other users / remote: refused.** The socket is `0600`, owned by the service user; `avault` checks the kernel-supplied peer **uid** (`SO_PEERCRED`/`LOCAL_PEERCRED`, unforgeable) and accepts only its own uid. There is no network listener. The P1 CLI is `fork`/`exec`-ed directly by the daemon, so there is no "someone else connects" surface at all.
- **Another program running as the *same* user: can call avault — by design.** The standard tier's boundary *is* the OS account: an attacker already running as your uid can read the file-store master key, `ptrace` the daemon, etc. — so refusing same-uid callers would be security theater.
- **Why same-uid is still acceptable — three backstops + one root answer:**
  1. **Narrow User Vault interface** — neither `system unseal` nor the mail openers accept User Vault ciphertext. They return only their own domain's runtime credential or verified mail, respectively.
  2. **Full audit** — every call is recorded.
  3. **Hardware non-extractability** — with TPM/SE the key can't be exfiltrated; an attacker can at most *coerce a use* (which is audited), not steal the key.
  4. **Root answer = the protected tier** — `avault` has no VMK and cannot decrypt without a browser-released DEK, so for high-value secrets "who can call avault" stops mattering; the cryptography enforces it.
