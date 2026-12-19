# CipherNest — VMK Migration Plan

**Status:** Migration execution remains design-only. The recovery
*foundation* (journal, state machine, artifact inspection, recovery
classification, scheme-inspection helpers, Backup API availability) is
**[implemented]** in `ciphernest-core/src/db/migration.rs` (P2.5 Phase 1);
nothing in this document describes implemented behavior unless marked
**[implemented]**. Companion: `KEY_ARCHITECTURE.md` (current hierarchy, VMK
envelope design).

## P2.5 Phase 1 foundation [implemented]

- **Dependency**: rusqlite `backup` feature enabled (same crate/version
  0.31.0, vendored SQLCipher unchanged); a production-crate test proves the
  Backup API copies a keyed DB to a differently-keyed destination.
- **Journal** (`<database-path>.migration-journal`, `0600`): JSON,
  `{"format":"ciphernest-migration-journal","version":1,"migration_id":"<32 hex>",
  "state":"migration_started|envelope_verified|database_rebuilt|migration_verified|vmk_v2|legacy",
  "source_database":"<basename>","source_fingerprint":"<32 hex>|null",
  "envelope_key_id":"<32 hex>|null","shadow_file":"<basename>|null",
  "backup_file":"<basename>|null","created_at":<unix>,"updated_at":<unix>}`.
  No secrets (no passphrase/VMK/keys/contents). Strict parsing
  (`deny_unknown_fields`, format/version/state validation, basename and hex
  checks, ≤16 KiB bounded read). Creation refuses any existing entry and
  installs via verified temp sibling + `hard_link`; updates require the same
  `migration_id` and install via verified temp + atomic rename; parent
  fsync failures propagate as `ParentFsyncFailed` (journal may already be
  installed). The journal is **advisory only** — recovery must cross-check
  probed artifacts, never delete on journal say-so.
- **State machine** (`MigrationState` + `validate_transition`): forward
  `legacy → migration_started → envelope_verified → database_rebuilt →
  migration_verified → vmk_v2`, exactly one step; backward moves only as
  `TransitionKind::RecoveryAbort` to `legacy` (never from `vmk_v2`); skipped,
  self, and other transitions rejected.
- **Artifact inspection** (`inspect_artifacts`, `symlink_metadata` only):
  classifies database/envelope/shadow/backup/journal as missing/regular/
  symlink/directory/other, parses envelope (valid⇒key-id, else invalid) and
  journal, never modifies anything. Database *scheme* is separately probed
  read-only via `inspect_db_scheme` on a caller-keyed connection
  (marker values `rsa-v1`/`vmk-v2`; absent column ⇒ unmarked; `classify_scheme`
  flags marker/envelope mismatches). The production `db_scheme` column does
  not exist yet — inspection is schema-independent.
- **Recovery classification** (`classify_recovery`, pure): non-regular
  artifacts ⇒ `ManualRecoveryRequired`; invalid journal/envelope ⇒
  `InconsistentState`; detected steady states ⇒ `NoMigrationNeeded`;
  `envelope_verified` ⇒ `ResumeCopy`; `database_rebuilt`+shadow ⇒
  `VerifyShadow`; clean legacy ⇒ `MigrationCanStart`; plus
  `legacy_restore_recommendation` helper for the narrow rollback case.
  Recommendations only — no switching/cleanup is performed.
- **Remaining work**: backup hard-link + atomic switch, cleanup policy
  execution, production `db_scheme` column, `ciphernest migrate` command.

## P2.5 Phase 2A shadow executor [implemented]

`db::migration::build_shadow_database` builds a **verified v2 shadow** from
a v1 source without touching the source (opened read-only; source SHA-256
asserted identical after the build). Interface is narrow:
`ShadowBuildRequest { paths, private_key, vmk, db_salt, free_space_override,
fault_hook }` — key material is supplied by the caller (no new session
getter; the executor re-derives v1 via shared `Database::derive_v1_db_key`
and v2 via `crypto::vmk::derive_vmk_db_key`, and verifies the on-disk
envelope unwraps to exactly the supplied VMK/salt).

- **Locking**: `flock(LOCK_EX|LOCK_NB)` on `<db>.migration-lock` (`0600`,
  created if absent); contention ⇒ `Locked`. The lock file is **never
  deleted** (deletion would break flock exclusion); the guard releases on
  drop. Non-regular lock paths fail closed.
- **Disk preflight**: required = `2 × source_size + 16 MiB + journal cap`
  (shadow ≈ source + reserved headroom for the future switch; backup will
  be a hard link needing no blocks), compared against `statvfs` free space;
  unknown free space or insufficient space aborts before any artifact.
- **Shadow lifecycle**: random per-attempt name
  (`<db>.v2-shadow-<16B hex>`, same directory/filesystem), `O_EXCL` + `0600`,
  parent fsync; the basename is journaled before copying. The v2 key is
  applied to the fresh destination **before** `Backup::new`; copying uses
  bounded 64-page steps with bounded `Busy`/`Locked` retries (200 × 10 ms).
  On any failure the attempt's shadow + sidecars are removed; the journal
  and source are preserved, and a retry never reuses an unverified shadow
  (a journal-recorded shadow is reused only after full re-verification).
- **Durability**: after backup completion the destination is closed, stray
  `-journal`/`-wal`/`-shm` sidecars are an error, then shadow file fsync +
  parent-directory fsync — failures propagate, never ignored.
- **Verification** (streaming, bounded memory): `integrity_check` on both
  sides, schema-SQL equality, per-table type-aware SHA-256 content hashes
  (`ORDER BY rowid`), grouped aggregates (vault/file relationships,
  `plain_sha256` counts, status/kind counts), metadata equality,
  `foreign_key_check`, fresh read-only reopen of the shadow with the v2
  key, and rejection under both the v1 key and an unrelated key.
  `cipher_integrity_check` is not used (returns no rows in this build).
- **Journal integration (pre-switch only)**: `migration_started` →
  (envelope independently verified) `envelope_verified` → (copy durably
  complete) `database_rebuilt` → (full verification + source-hash equality)
  `migration_verified`. `vmk_v2` is never written by the executor.
  Fault-injection tests cover every transition point: source byte-identical,
  recovery classification correct, retry succeeds.
- **Not implemented**: database switching, backup creation/deletion,
  cleanup, production `db_scheme` column, the `migrate` CLI command.

## P2.5 Phase 2B switch, recovery & rollback [implemented]

`execute_database_switch` (same lock, journal, and key-material rules as
the executor) performs, in order: artifact/journal verification →
already-switched detection by probing (never by journal alone) → WAL
checkpoint if a `-wal` sidecar exists (logical preservation; byte identity
explicitly **not** guaranteed for WAL sources) → envelope installation
(verified atomic, never overwriting; envelope **before** rename because it
is durable key material that would be lost on process death — a crash in
that window leaves v1 main + verified shadow, recoverable either way) →
shadow re-verification → legacy backup via same-filesystem `hard_link`
(never overwrites; same-inode verified; file+parent fsync propagated) →
main sidecar check (hot journal/non-empty WAL refuse; empty WAL and
reconstructible `-shm` removed) → atomic `rename(shadow, main)` → parent
fsync → post-switch verification (integrity, `vmk-v2` marker, app read,
backup still v1-readable, v1 key rejected) → journal advance to `vmk_v2`
only after all of the above. Retry is idempotent from every interruption
point (fault-injection matrix tested; already-switched state finalizes
from probed artifacts).

**Scheme marker**: additive `schema_meta.db_scheme TEXT` (`rsa-v1` is
implied by absence/NULL on legacy DBs; `vmk-v2` stamped into the shadow
before its final verification and ensured on every v2 open). The
`schema_meta` upsert preserves the marker (a plain `INSERT OR REPLACE`
would have wiped it); unknown markers fail v2 opens closed. Marker
disagreement never falls back to v1.

**Rollback** (`rollback_migration`) is conservative: it independently
probes which scheme occupies the main path, verifies the backup with the
v1 key, and verifies the envelope unwraps to the supplied VMK/salt for the
supplied RSA identity before touching anything. Pre-switch: proven-v1
main ⇒ envelope + recorded shadow + journal removed (backup retained).
Post-switch: the v2 inode is first preserved via hard link, main is
atomically replaced by a backup link (backup pathname never deleted),
main re-probed as v1, only then envelope/journal removed. Ambiguity
(corrupt backup, unopenable main/envelope) ⇒ error with all artifacts
preserved. Classifier gains `ResumeSwitch` for verified-but-unswitched
states and treats switched-without-backup as manual/inconsistent.

**Verified hazard**: a pre-switch session handle writes fail closed after
the rename (SQLite dev/ino validation; `file is not a database`) rather
than corrupting the backup — stale reads may still succeed, so the future
orchestrator must lock the session before switching.

**Phase 2C orchestration + CLI [implemented]**: `ciphernest migrate`, `--resume`,
`--rollback`, `--cleanup-backup` (core: `db::migration::{migrate_vault,
resume_migration, rollback_vault, cleanup_legacy_backup}`). Normal unlock never
migrates. Ordering: probe/classify → journal created *before* fresh envelope
installation → build shadow → switch → fresh normal v2 `Session` unlock is the
success criterion. Resume never regenerates a VMK for an existing migration
(envelope unwrap is re-proven); rollback dispatch requires classifier-safe
state and preserves all artifacts on ambiguity. **Cleanup** is a separate,
explicitly confirmed operation (interactive `delete` prompt; no `--yes`
convention exists): it re-proves v2 main + marker + integrity + envelope
ownership/unwrap + normal session unlock/read + backup-is-journal-recorded-v1,
then deletes the backup, fsyncs the parent, and records
`backup_cleaned_at` in the journal (state stays `vmk_v2`). Interruption
between delete and journal update is finalized idempotently by re-running
cleanup; repeated cleanup is a no-op. Exit codes: 0 ok, 2 cancelled,
3 invalid input, 4 auth, 5 migration failure, 6 recovery required, 7 cleanup
refused. WAL-without-anchor and subprocess SIGKILL lock-release/resume are
tested. Stale pre-switch session handles fail closed on write after the
rename (SQLite inode validation); orchestrator sessions are locked+dropped
before switching regardless. **Still not implemented**: automatic backup
deletion, automatic migration, power-loss proof (logical fault injection
only), RSA rotation.

## A. Trigger

Migration is **explicit only**: `ciphernest migrate [--key <PATH>]`.
Normal unlock never migrates implicitly, never creates a VMK when a DB exists
without one, and never overwrites an existing envelope.

## B. Migration sequence [proposed]

1. Unlock the RSA private key (PBKDF2, existing flow).
2. Detect scheme: probe-open the DB with the legacy derivation
   (`HKDF(DER, salt=None, info="ciphernest/sqlcipher/v1")` — current
   implementation, `db/metadata.rs:47-95` **[implemented]**). A successful
   verified read (`SELECT` from `schema_meta`) confirms the legacy key.
3. Generate VMK (32 B, `OsRng`) + DB salt (32 B, `OsRng`).
4. Build envelope (see `KEY_ARCHITECTURE.md` §E), write to `<key>.vmk.tmp`
   (`0600`, fsync file + directory).
5. Verify envelope: parse + OAEP-unwrap with the same private key; VMK length
   and key-id must match. Failure here aborts with the legacy DB untouched.
6. Derive new DB key: `HKDF-SHA256(IKM=VMK, salt=db_salt, info="ciphernest/sqlcipher/v2")`.
7. Rebuild/rekey the database (§D) under the new key.
8. Verify: reopen the migrated DB with *only* the new key; compare record
   counts and spot metadata (`vaults`, `nodes`, `encrypted_files` counts,
   `plain_sha256` values) against the legacy DB captured in step 2.
9. Atomically install envelope (`rename` temp → `<key>.vmk`, fsync dir) and
   set `db_scheme='vmk-v2'` in the migrated DB's `schema_meta` (additive
   column, following the `plain_sha256` migration pattern in `metadata.rs`).
10. Keep `<key>.db.legacy.bak` until the first successful post-migration
    unlock, then delete it (documented backup policy; user may also keep it).

## C. Migration state machine [proposed]

Persisted state: `schema_meta.db_scheme` / `migration_state` columns inside
whichever DB is current, **plus** artifact probing (envelope/shadow/backup
presence). Never infer success from a `.vmk` file's existence alone.

| State | Persisted in | Detected on restart as | Files/keys present | Unlock | Safe recovery |
|---|---|---|---|---|---|
| `legacy` | DB `db_scheme` absent/`legacy-rsa` **[implemented today]** | No `.vmk`; legacy open succeeds | DB (legacy key) | Legacy path | — (start migration) |
| `migration_started` | temp envelope `<key>.vmk.tmp` exists | Temp envelope present, no final `.vmk` | Legacy DB + temp envelope | Legacy path | Discard temp; restart migration |
| `envelope_verified` | final `<key>.vmk` renamed in, DB still legacy | Envelope unwraps OK **and** DB opens legacy but not new | Legacy DB + valid envelope | Legacy path (envelope ignored until DB rebuilt) | Reuse envelope VMK/salt, rebuild DB; or delete envelope to abort |
| `database_rebuilt` | shadow/new DB opens with new key; main DB still legacy | Shadow file present and verifiable, or main DB opens with new key | Legacy DB + new DB (shadow or swapped) | Either, by probe order (new first, then legacy) | Re-verify, then complete swap; or discard new DB and stay legacy |
| `migration_verified` | `db_scheme='vmk-v2'` set in migrated DB | DB opens with new key; counts match legacy backup | New DB + `.db.legacy.bak` + envelope | VMK path | Delete backup after first successful unlock |
| `vmk_v2` | steady state | Envelope + `db_scheme='vmk-v2'` | Envelope + DB (new key) | VMK path only | — |

Detection algorithm on unlock: if envelope exists and unwraps → try new key →
verified read → if that fails, try legacy → if legacy succeeds, we are in
`envelope_verified`/`database_rebuilt` limbo: allow operations on the legacy
DB but surface "migration incomplete" state; `ciphernest migrate` resumes
from the detected state. Rollback is possible in every state before
`migration_verified` by discarding envelope/shadow and keeping the legacy DB;
after `migration_verified`, rollback only via `.db.legacy.bak` + deleting the
envelope.

## D. Rekey vs shadow-copy

**SQLCipher rekey (evidence from vendored source):**
`sqlite3_rekey_v2` in `libsqlite3-sys-0.28.0/sqlcipher/sqlite3.c` runs a
**single write transaction**: it sets the new key for the write context,
rewrites every page, commits, then copies rekey→current key; on any error it
rolls back. Journal pages are written with the *original* key specifically to
allow transactional rollback (codec constants at `sqlite3.c` journal-op
comment). With `journal_mode=DELETE` (current setting,
`metadata.rs:91`), a process crash mid-rekey leaves a hot journal that the
next open rolls back to the pre-rekey (legacy-key) state. rusqlite exposes
this via `PRAGMA rekey = "x'...'"` when bundled with SQLCipher (current
feature set, `ciphernest-core/Cargo.toml:38`).

Caveats: `PRAGMA rekey_cipher`/`rekey_kdf_iter` are explicitly unsupported in
this SQLCipher version (same source). Transactional guarantees still depend
on the filesystem honoring journal syncs; and no interruption experiment has
been run yet on this codebase.

**Shadow-copy:** build a brand-new DB under the new key (copy all tables via
an attached legacy connection or the backup API), verify counts/metadata,
then atomically swap files. Crash at any point leaves either the complete
legacy DB or the complete new DB as `main`, never a torn file. Costs: full
DB copy (DBs are small metadata stores) and a consistent-read mechanism
while the legacy DB is open (single-connection app mutex makes this easy:
no concurrent writers during migration).

**Recommendation: shadow-copy**, per the P2 spec's preference. Rekey is the
fallback only if an interruption experiment (kill -9 mid-rekey on a large
test DB, reopen with old and new keys across many trials) demonstrates
reliable recovery. Do not claim rekey atomicity in user-facing docs until
that experiment exists.

## E. Recovery scenarios [proposed behavior]

| Scenario | Detection | Recovery |
|---|---|---|
| Crash during VMK generation | No artifacts changed | Restart migration; fresh VMK |
| Crash during envelope write | `.vmk.tmp` partial/absent, no final | Discard temp; legacy unlock unaffected |
| Invalid/corrupt envelope | Parse/OAEP failure at unlock | **Fail closed.** Never regenerate VMK over an existing DB state that may already be `vmk-v2`; if DB is still legacy, envelope may be deleted by `migrate` and rebuilt |
| Crash during DB rebuild | Shadow incomplete or absent; legacy DB intact | Discard shadow; resume from `envelope_verified` |
| Crash during DB swap | `main` is either old or new complete file; `.legacy.bak` present in the window between renames | Probe-open both candidates; complete or roll back swap |
| Missing legacy RSA key | Unlock fails | **Unrecoverable** for DB and all files; no VMK exists yet to save anything. Do not create a new keypair silently |
| Wrong passphrase | PBKDF2 decrypt fails at RSA load | Fail closed, generic error (existing behavior) |
| DB verification failure post-rekey/rebuild | Count/metadata mismatch in step 8 | Abort: keep legacy DB + backup, delete/shadow-quarantine new DB, remove envelope only if DB proven legacy |
| Missing migration backup | `migration_verified` without `.legacy.bak` | Warn: rollback no longer possible; VMK path is the only way in — do not delete envelope |
| Interrupted migration resumed | State machine §C probing | Resume at detected state; monotonic forward only |

## F. Lifecycle operations [proposed]

- **Initial setup (`keygen`)**: generate RSA pair → generate VMK+salt →
  envelope (temp→rename, verify unwrap) → create fresh DB opened with the
  derived v2 key → set `db_scheme='vmk-v2'`. A pre-existing key without
  envelope = legacy setup; `keygen` must refuse to overwrite (existing
  confirm prompt stays).
- **Unlock**: envelope present → unwrap → derive → open → verified read.
  Envelope absent → legacy derivation (pre-migration DBs only). Any failure
  fails closed; no silent VMK creation when a DB file exists.
- **Lock**: drop `Zeroizing` VMK + DB handle; getters already refuse access
  when locked/expired (P0). Documented limitation: cloned key material in
  in-flight operations may outlive lock until those operations finish.
- **VMK rotation** (`ciphernest rotate-vmk`, proposed): new VMK + new salt →
  derive new DB key → shadow-copy/rekey → verify reopen + counts → swap
  envelope atomically → keep old envelope as `.vmk.bak` until first
  successful unlock with the new VMK. Old VMK never deleted before verification.
- **DB-key rotation**: same mechanism as VMK rotation when only the salt
  changes (new salt, same VMK → new derived key → rekey/shadow). Kept as a
  separate documented operation so it is not conflated with VMK rotation.
- **RSA rotation (design only; not implemented in this phase):** rewrap VMK
  with the new public key (DB key unchanged — the purpose of the VMK), **and**
  rewrap every per-file DEK: for each encrypted file, unwrap with old private
  key, rewrap with new public key, rewrite only the wrapped-key header fields.
  Separate verified operation with rollback (keep old keypair until every
  header rewraps and samples decrypt). Until this exists, RSA rotation
  destroys file access — documented limitation.

## G. Open technical questions

1. **OAEP labels:** supported — `rsa` 0.9.10 `Oaep::new_with_label` takes a
   `&str` label (`rsa-0.9.10/src/oaep.rs:78`). Envelope metadata encoded as
   hex in the label string is viable. ✔ resolved
2. **SQLCipher rekey exposure:** `PRAGMA rekey` exists in the vendored
   SQLCipher and is transactional (see §D), but interruption behavior on
   *this* build is untested — experiment required before reliance. ⚠ open
3. **Consistent copy while open:** rusqlite backup API depends on the
   `backup` feature flag, not currently enabled in `ciphernest-core/Cargo.toml`.
   Shadow-copy can instead quiesce via the existing connection mutex (the
   app is single-connection) — decide during implementation. ⚠ open
4. **Migration-state storage:** `schema_meta` columns (additive migration,
   same pattern as `plain_sha256`) vs sidecar state file — schema preferred,
   but pre-verification states also need the temp/shadow artifacts as evidence. ⚠ open
5. **Zeroization:** `zeroize` 1.9 provides `Zeroizing<T>` (verified in crate
   sources). `[u8;32]` implements `Zeroize`, so a `Zeroizing<[u8;32]>` VMK
   field works. The RSA private key itself cannot be wiped this way today
   (`#[zeroize(skip)]`, `keys.rs:31`) — pre-existing limitation, unchanged. ⚠ documented
6. **Envelope in DB vs sidecar:** sidecar (proposed) keeps the chicken-and-egg
   problem away (salt must be readable before DB unlock). Sidecar theft alone
   yields nothing without the RSA private key. ✔ resolved by design

## H. Security assumptions

- The RSA private key + passphrase remain the root of trust for VMK unwrap;
  VMK independence buys *rotation decoupling*, not a second factor.
- SQLCipher at-rest encryption is the boundary for DB contents; the envelope
  additionally binds its metadata (key-id, salt) via the OAEP label.
- Migration backup (`.db.legacy.bak`, `0600`) is as sensitive as the live DB
  (legacy-derived key): keep it only until first successful post-migration unlock.
- Plaintext SHA-256 in the DB is corruption detection only — an attacker who
  can rewrite the DB *and* knows the key can recompute it. File-format v2
  (authenticated final chunk + header AAD) remains future work.
