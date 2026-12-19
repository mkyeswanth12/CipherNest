# CipherNest — Key Architecture

**Status:** Audit of the implemented system (as of the P0/P1 hardening commits)
plus the *proposed* VMK design for P2. Sections marked **[implemented]** describe
code that exists today; sections marked **[proposed]** do not exist yet and must
not be relied on. Source references are `path:line` in `ciphernest-core/` (core)
and `ciphernest/` (app).

## A. Current key hierarchy [implemented]

```mermaid
flowchart TD
    PW["Passphrase<br/>(prompt / stdin / TUI)"] -->|PBKDF2-HMAC-SHA256, 600k iter<br/>AES-256-CBC, PKCS#8 PBES2| PRIV["RSA private key<br/>(~/.ssh/ciphernest/keys/ciphernest_rsa_key)"]
    PRIV -->|PKCS#8 DER bytes| HKDF1["HKDF-SHA256<br/>IKM=DER, salt=None<br/>info=ciphernest/sqlcipher/v1"]
    HKDF1 -->|32-byte raw key| SQLC["SQLCipher DB key<br/>PRAGMA key = x'...'"]
    SQLC --> DB[("ciphernest_rsa_key.db<br/>vaults · nodes · encrypted_files<br/>plain_sha256, key/operation metadata")]
    PRIV -->|RSA-OAEP-SHA256 unwrap| DEK["Per-file AES key (random, per file)"]
    DEK -->|AES-256-GCM, 64 KiB chunks,<br/>counter nonces| FILES["*.ciphernest files"]
    PUB["RSA public key"] -->|RSA-OAEP-SHA256 wrap| DEK
```

File format (`ciphernest-core/src/crypto/formats.rs:7-11`, `hybrid.rs:54-107`):
`XYRIS01` magic (7 B) + version (1 B) + wrapped-key length (2 B, BE) +
RSA-OAEP-SHA256-wrapped AES key (512 B at RSA-4096) + 12-byte random base
nonce + AES-256-GCM ciphertext. Chunk *i* uses the base nonce with the
little-endian counter in bytes 8–12 (`hash_rel_path`/chunk loop in
`hybrid.rs`); each 64 KiB plaintext chunk yields +16 B GCM tag. The header and
wrapped key length are **not** bound as GCM AAD, and there is no
authenticated final-chunk marker — truncation at a chunk boundary is detected
only by the DB-stored plaintext SHA-256 (corruption detection, not
authentication; see `db/schema.rs` `plain_sha256` comment).

## B. Current cryptographic responsibilities [implemented]

| Component | Responsibility | Evidence |
|---|---|---|
| RSA-4096 keypair | Wraps per-file AES keys (OAEP-SHA256, `keys.rs:95-101`); CLI keygen always requests 4096 (`ciphernest/src/cli.rs` `run_keygen`) | Library accepts any ≥2048 bits (`keys.rs:115-123`, `MIN_RSA_BITS`); FFI passes an unchecked `c_uint` (`ffi.rs:283`) |
| Passphrase protection | PBKDF2-HMAC-SHA256 **600,000** iterations + AES-256-CBC over PKCS#8 (`keys.rs:143-154`); 16-byte random salt + IV; empty passphrase rejected (`keys.rs:132-139`); loader reads parameters embedded in the file, so 100k-iteration legacy keys still open | `save_private_key_pem`/`PrivateKey::load` (`keys.rs:36-52,125-175`); file written `0600` |
| Per-file DEKs | Fresh random 32-byte AES key + 12-byte base nonce per file, generated in `encrypt_file_streaming` | `hybrid.rs:67-69` |
| AES-256-GCM | Streaming content encryption, per-chunk authentication tags | `hybrid.rs:80-103` (encrypt), decrypt verifies per chunk |
| RSA-OAEP | Key wrapping only — never encrypts file content | `keys.rs:60-65,95-101` |
| SQLCipher | Whole-DB AES-256 at rest; page_size 4096, HMAC-SHA512, PBKDF2-HMAC-SHA512 KDF settings, `secure_delete=ON`, `journal_mode=DELETE` | `db/metadata.rs:83-95`; `rusqlite` with `bundled-sqlcipher` (`ciphernest-core/Cargo.toml:38`) |
| HKDF | **Current (legacy):** `HKDF-SHA256(IKM=RSA DER, salt=None, info="ciphernest/sqlcipher/v1")` → 32-byte raw SQLCipher key (`db/metadata.rs:50-83`) | Raw-key mode `PRAGMA key = "x'...'"`; DER copy and hex string are not zeroized (only the 32-byte OKM array is) |
| DB fingerprint | Truncated SHA-256 (first 16 bytes) of private-key DER, hex — stored in `schema_meta`/`key_metadata` | `compute_fingerprint` (`db/metadata.rs`) |
| Session | Holds private key, public key, fingerprint, `Arc<Database>`, unlock time; idle 15 min / absolute 8 h enforced in getters (`private_key`/`public_key`/`database` return locked/expired errors) | `session.rs:83-175`; `lock()` drops fields (no wipe of RSA primes — see §C) |

Zeroization today: the derived SQLCipher OKM array is zeroized after hex
encoding (`metadata.rs:70`). `PrivateKey` derives `ZeroizeOnDrop` but marks its
only field `#[zeroize(skip)]` (`keys.rs:29-33`) because `RsaPrivateKey` does not
implement `Zeroize` — dropping a key does **not** wipe the primes. Passphrases
are plain `String`s (TUI clears its buffer after each login attempt; CLI caches
stdin lines for the process lifetime). No `mlock`/core-dump protection exists.

## C. Current limitations [implemented, verified in source]

1. **DB key is coupled to RSA DER serialization.** The SQLCipher key is
   `HKDF(RSA private-key DER)`. Any change in DER encoding (crate upgrade,
   re-encoded key file) silently changes the DB key and orphans the DB.
2. **RSA rotation orphans everything.** Rotating the RSA keypair changes the
   derived DB key (database inaccessible) *and* invalidates every per-file
   wrapped DEK. There is no rotation operation.
3. **No independent DB recovery.** If the RSA key file is lost/corrupted, the
   DB is unrecoverable even though file DEKs might be recoverable by other means.
4. **No master key.** There is no random VMK; DB key, file wrapping, and identity are all the one RSA key.
5. **Envelope/metadata authentication gaps (file format):** header fields and
   total length are not authenticated; trailing truncation at a chunk
   boundary is detected only via the DB plaintext SHA-256 (unauthenticated if
   the DB is modified — but the DB is SQLCipher-encrypted, so this is
   corruption detection in practice).
6. **Deterministic DB key:** same RSA key ⇒ same DB key forever, across all
   clones/backups of the DB. No per-database randomness to rotate.
7. **Memory exposure:** key clones into worker tasks (*.private_key() clones*),
   no wiping of RSA primes on lock, passphrase copies in `String`s.

## D. Proposed VMK architecture [proposed — envelope, derivation, and session integration implemented in P2 Phases 2–4; migration not yet implemented]

```mermaid
flowchart TD
    PW["Passphrase"] -->|PBKDF2 600k + AES-CBC (unchanged)| PRIV["RSA private key"]
    PRIV -->|RSA-OAEP-SHA256 unwrap<br/>(label binds envelope metadata)| VMK["VMK<br/>32 random bytes, RAM only"]
    VMK -->|HKDF-SHA256<br/>salt=per-DB random, info=ciphernest/sqlcipher/v2| DBK["SQLCipher key (derived, never stored)"]
    DBK --> DB[("SQLCipher DB<br/>db_scheme = vmk-v2")]
    PUB["RSA public key"] -->|OAEP wrap DEK| DEK["Per-file AES keys (unchanged)"]
    DEK -->|AES-256-GCM| FILES["*.ciphernest files (format v1 unchanged)"]
```

Requirements (from the P2 spec, §D):
- VMK is 32 bytes from `rand::rngs::OsRng`; never derived from RSA DER, passphrase, username, or machine ID; never persisted in plaintext; exists only in an unlocked session (`zeroize::Zeroizing<[u8;32]>` — the crate provides `Zeroizing<T: Zeroize>`, verified in `zeroize-1.9` sources).
- VMK is **never** used directly as the SQLCipher key; derivation is
  `HKDF-SHA256(IKM=VMK, salt=db_salt, info="ciphernest/sqlcipher/v2")` with a
  per-database random 32-byte salt.
- Per-file DEKs and the file format are unchanged in this phase.

**Implemented in P2 Phase 2** (`crypto/vmk.rs`): VMK/salt generation, envelope
wrap/parse/serialize, OAEP-label binding, and verified atomic sidecar storage.

**Implemented in P2 Phase 3** (`crypto/vmk.rs`, `derive_vmk_db_key`): the
isolated HKDF-SHA256 derivation primitive above
(`IKM=VMK, salt=db_salt, info="ciphernest/sqlcipher/v2", L=32` → `Zeroizing`
32-byte key), with known-answer and isolated SQLCipher raw-key tests.

**Implemented in P2.5 Phase 1** (`db/migration.rs`): migration *foundation
only* — versioned migration journal (`<db>.migration-journal`, atomic,
advisory), typed state machine, read-only artifact reconciliation, recovery
classification, `db_scheme` inspection helpers, and rusqlite `backup`
feature availability.

**Implemented in P2.5 Phases 2A–2B** (`db/migration.rs`): shadow executor
(Backup API copy v1→v2, streaming verification, journal to
`migration_verified`), then the database switch itself — envelope
installation, WAL checkpoint, hard-linked legacy backup, atomic rename,
post-switch verification, journal to `vmk_v2`, conservative rollback, and
the production additive `schema_meta.db_scheme` marker (`vmk-v2`, stamped
pre-verification, preserved across opens, unknown markers fail closed).
**Implemented in P2.5 Phase 2C**: orchestrated `ciphernest migrate`
(fresh/resume/rollback dispatch via the recovery classifier, never on
normal unlock) and explicit, confirmed backup cleanup
(`--cleanup-backup`, journal-recorded via `backup_cleaned_at`, idempotent).
**Not implemented:** automatic backup deletion or migration, power-loss
durability proof (logical fault injection + subprocess kill tests only).

**Implemented in P2 Phase 4** (`session.rs`, `Database::open_encrypted_vmk`):
session integration. On unlock, presence of any `<key>.vmk` entry selects
the v2 path (validate envelope → unwrap VMK → derive v2 key → open DB with
the existing hex raw-key interface, hex held in `Zeroizing<String>` →
verified read) and retains the VMK in session state; a genuinely absent
envelope selects the unchanged legacy v1 path. A malformed/unreadable
envelope fails closed — there is **no v1 fallback**. Unlock clears prior
session state at entry (timeouts preserved), and lock/expiry follow the
existing session guarantees. **Not implemented:** migration, keygen wiring,
VMK/RSA rotation — existing legacy databases are *not* migrated and remain
v1 until a future migration phase.

## E. VMK envelope design [implemented in P2 Phase 2 — `crypto/vmk.rs`; session/SQLCipher wiring implemented in Phase 4]

Binary sidecar at `<key>.vmk` (next to the private key, mode `0600`), written
atomically (random temp sibling + fsync + read-back verification, then a
`hard_link` install for create-new or a `rename` for explicit replace):

| Field | Size | Notes |
|---|---|---|
| Magic | 6 B | `CNVMK1` |
| Version | 1 B | `1` |
| Algorithm | 1 B | `1` = RSA-OAEP-SHA256 wrap + HKDF-SHA256 DB derivation |
| Key ID | 16 B | public-key identifier: truncated SHA-256 of the public SPKI DER (not the private-DER DB fingerprint — see Implementation notes below) |
| DB salt | 32 B | random per database; stored in envelope, not in DB |
| Wrapped length | 2 B BE | length of wrapped VMK |
| Wrapped VMK | 512 B @ RSA-4096 | RSA-OAEP-SHA256 encryption of the 32-byte VMK |

**Authentication — OAEP label binding, no extra HMAC (implemented as proposed).**
RSA-OAEP is IND-CCA2-secure; padding verification already authenticates the
*label*. The RustCrypto `rsa` crate supports labels
(`Oaep::new_with_label::<Sha256,_>(label: &str)`, verified in `rsa-0.9.10`
sources — label is a UTF-8 string; our hex fields are ASCII so this is fine).
Use label = `ciphernest/vmk/v1/<key-id hex>/<salt hex>`: the envelope header
fields are inputs to label reconstruction, so tampering with version/key-id/salt
makes OAEP decoding fail. Adding an HKDF-derived HMAC-SHA256 over the header
would be redundant cryptography (the OAEP hash already binds the label) and
adds custom-composition risk; OAEP label binding is the standard, reviewed
mechanism. Verification order: bounds-check lengths → check magic/version/alg →
check key-id against the loaded private key's fingerprint → reconstruct label →
OAEP-decrypt → VMK must be exactly 32 bytes → derive DB key → open DB and do a
verified read. Any failure is fatal (fail closed); a missing/invalid envelope
**never** triggers VMK regeneration when a DB exists.

**Permissions:** envelope `0600` (enforced at creation); DB/key files already `0600` (P0).

**Implementation notes (Phase 2):** the envelope key identifier is the
truncated SHA-256 of the *public* key's SPKI DER (`PublicKey::fingerprint`,
`keys.rs:125-132`). It is a separate public-key identifier, chosen because
wrapping only has the public key; it is deliberately **not** the existing DB
fingerprint (`compute_fingerprint`, `db/metadata.rs:714-719`), which hashes
the *private*-key PKCS#8 DER — do not conflate the two. Unwrap recomputes
the identifier from the private key's public half and compares in constant
time before decrypting. `write_envelope_atomic` verifies the replacement
(read back with a bounded read, parsed, unwrapped, constant-time compared)
before installing it: with `replace=false` installation uses `hard_link()`,
which fails atomically if the destination exists (and fails closed where
hard links are unsupported — there is no rename fallback, which would be a
check-then-rename overwrite race); with `replace=true` a `rename()` is the
only overwrite step. After installation the parent directory is fsynced and
a failure there is propagated as `VmkError::ParentFsyncFailed` — in that
case the envelope may already be in place (and a previous one replaced), so
callers must not assume the old envelope remains. Envelope reads are bounded
at the maximum envelope size before parsing.

## F. Lifecycle [proposed]

- **Setup (`keygen`):** generate RSA pair → generate VMK + salt → write
  envelope atomically → verify unwrap → create fresh DB under `vmk-v2` →
  mark scheme. Incomplete setup is detected by artifact probing (see
  `KEY_MIGRATION_PLAN.md` state machine).
- **Unlock [implemented, Phase 4]:** load private key → if any envelope entry
  exists (`symlink_metadata`, so broken/unreadable counts): validate + unwrap
  VMK → derive DB key → open DB → verified read → retain VMK in session.
  If genuinely absent: legacy v1 path, unchanged. Fail closed otherwise —
  never fall back to v1 when an envelope is present but invalid.
- **Lock [implemented, Phase 4]:** drop `Zeroizing` VMK, database handle, and
  key material; getters already refuse expired/locked access (there is no
  VMK getter). Unlock also clears prior state at entry (timeouts preserved),
  so a failed re-unlock retains no previous VMK.
- **VMK rotation:** new VMK + new salt → derive new DB key → rekey/rebuild DB →
  verify reopen → replace envelope atomically. Old envelope kept until verified.
- **RSA rotation (design only in P2):** rewrap VMK with the new public key
  (DB key unchanged — the point of the VMK), **plus** rewrap every per-file DEK
  (rewrite each file's wrapped-key header: unwrap with old private, wrap with
  new public). Treat as a separate verified operation with rollback; never
  overwrite the old keypair before the new one unwraps the VMK successfully.

## G. Unresolved decisions

1. Auto-migrate on unlock vs explicit `ciphernest migrate` — P2 plan: explicit command first.
2. Rekey vs shadow-copy — see `KEY_MIGRATION_PLAN.md` §D (source evidence gathered; interruption experiment still required before relying on rekey).
3. RSA rotation per-file DEK rewrapping in this phase or follow-up.
4. DB backup consistency while open: rusqlite backup API availability under the
   current feature set is unverified — shadow-copy must use either the backup
   API or a quiesced connection (no concurrent writers; the app mutex serializes).
