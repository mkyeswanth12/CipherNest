# CipherNest — Hybrid Encryption CLI/TUI

A Linux-first secure file and folder encryption tool written in Rust, using
**RSA-4096 + AES-256-GCM hybrid encryption** with streaming support for large
files and an encrypted metadata database.

## Features

- 🔐 Hybrid encryption: RSA-OAEP-SHA256 wraps a fresh per-file AES-256-GCM key
- ⚡ Streaming encryption in 64 KiB chunks with a unique nonce per chunk —
  constant memory usage, files of any size (tested to 3.4 GB)
- 📁 Recursive folder encryption that preserves the directory tree while
  replacing every folder and file name on disk with a hash-based stored name —
  including empty folders, which are mirrored as hashed empty dirs
- 🏷️ Custom encrypted-file extension via `--extension` (default `.ciphernest`)
- 🗄️ **SQLCipher-encrypted database** tracks vaults, the file tree, and
  original-name mappings — original filenames exist only inside the encrypted DB
- 🖥️ Interactive TUI (ratatui) with file browser, original-name display,
  one-key encrypt/decrypt, and video playback via `mpv`
- ⌨️ Scriptable CLI with secure passphrase handling (never a CLI argument)
- 🔒 Session-based unlocking with idle (15 min) and absolute (8 h) timeouts, key zeroization

## 🔐 Encryption Method

CipherNest uses **hybrid (envelope) encryption**: a fresh random AES key per
file, wrapped with RSA. Files are streamed in 64 KiB chunks, so memory usage
stays constant regardless of file size.

| Layer | Algorithm |
|---|---|
| Key wrapping | **RSA-4096 with OAEP-SHA256** |
| File encryption | **AES-256-GCM**, authenticated — any tampering fails decryption |
| Private key at rest | PKCS#8 encrypted with **PBKDF2-HMAC-SHA256 (100,000 iterations) + AES-256-CBC** (OpenSSL-compatible) |
| Metadata database | **SQLCipher (AES-256)**; key derived via HKDF-SHA256 from the private key (`ciphernest/sqlcipher/v1`) |
| Filenames | Replaced on disk with hash-based stored names (files *and* folders); originals are kept only inside the encrypted DB |

**Encrypted file format** (`.ciphernest` extension; internal magic `XYRIS01`):

```
┌────────────────┬─────────────────────────────────────────────────────┐
│ Magic          │ 7 bytes   "XYRIS01"                                 │
│ Version        │ 1 byte    0x01                                      │
│ Wrapped key len│ 2 bytes   big-endian (512 for RSA-4096)             │
│ Wrapped AES key│ RSA-OAEP-SHA256-encrypted per-file AES key          │
│ Base nonce     │ 12 bytes, random per file                           │
│ Ciphertext     │ AES-256-GCM chunks: 64 KiB plaintext → +16 B tag    │
└────────────────┴─────────────────────────────────────────────────────┘
```

**Per-chunk nonces:** reusing one AES-GCM nonce across chunks would be
catastrophic, so chunk *i* derives its nonce from the base nonce by writing
the chunk counter (little-endian) into bytes 8–12. Every chunk is
independently authenticated; a single flipped bit anywhere fails decryption.

**Passphrase handling:** passphrases are never accepted as CLI arguments and
never stored. They are read from an interactive no-echo prompt or
`--passphrase-stdin`, used to decrypt the private key in memory, and wiped
(`zeroize`) when the session locks.

## Requirements

- A stable Rust toolchain (`rustup`)
- Linux (TUI requires a real terminal/TTY)
- Optional: `mpv` for video playback from the TUI

## Build

```bash
git clone <this-repository>
cd CipherNest

# Build the application (pulls in ciphernest-core automatically)
cargo build --release --manifest-path ciphernest/Cargo.toml

# Binary: ciphernest/target/release/ciphernest
# Or with make:
make build && make install   # installs to ~/.local/bin
```

## Quick Start

### 1. Generate a key pair

```bash
ciphernest keygen
```

This creates `~/.ssh/ciphernest/keys/ciphernest_rsa_key` (passphrase-encrypted)
and `~/.ssh/ciphernest/keys/ciphernest_rsa_key.pub` and asks you to set
(and confirm) a passphrase interactively.

### 2. Encrypt a folder

Folder encryption is **in-place**: every file and folder name is replaced
with a hash-based stored name, and the originals are deleted after successful
encryption. Original names are recoverable from the encrypted database.

```bash
ciphernest encrypt /path/to/folder
ciphernest ls            # list what's in the vault
ciphernest ls -l         # with sizes, states and stored names
```

### 3. Decrypt

```bash
# Decrypt a whole folder in place (restores original names/structure)
ciphernest decrypt /path/to/folder

# Decrypt a single file to a specific destination (e.g. for playback)
ciphernest decrypt /path/to/file.ciphernest /tmp/file.mp4
mpv /tmp/file.mp4
```

### 4. Launch the TUI

```bash
ciphernest               # no arguments = TUI
```

## CLI Reference

```
ciphernest                                  Launch TUI (default)
ciphernest encrypt <SRC> [DST] [--extension EXT]  Encrypt file or folder
ciphernest decrypt <SRC> [DST] [--extension EXT]  Decrypt file or folder
ciphernest keygen                           Generate/reset RSA key pair (keys/)
ciphernest status                           Show session status
ciphernest ls [PATH] [-l/--long]            List encrypted files from the vault DB
ciphernest list                             Alias for ls

Global options:
  -k, --key <PATH>        Path to RSA private key [default: ~/.ssh/ciphernest/keys/ciphernest_rsa_key]
  --passphrase-stdin      Read passphrase from stdin (for scripts/pipes)
  -h, --help              Print help
  -V, --version           Print version
```

Notes:

- Folder encryption defaults to **in-place** (`DST` = same folder). Single-file
  encryption defaults to replacing the extension with `.ciphernest`
  (`video.mp4` → `video.ciphernest`).
- `--extension <EXT>` chooses the encrypted-file extension (default
  `ciphernest`): `--extension vault` stores files as `*.vault`. Decryption
  detects files by magic bytes and resolves folder names from the database,
  so mixed extensions in one folder work — and decrypting with a different
  `--extension` than encrypting still restores the exact original tree.
- Empty folders are encrypted/decrypted like files: they become hashed empty
  directories on disk and are recreated under their original names on decrypt.
- If an encrypted file is **moved to a different folder**, decrypting still
  recovers its original filename in its current location. Single-file decrypt
  with no destination defaults to the original filename next to the encrypted
  file (from the database, falling back to extension-stripping).
- `ls` reads the SQLCipher database (`<key>.db` next to your private key), so
  it only lists files recorded by folder operations and single-file
  encrypt/decrypt. It shows each file once, in its latest state, and skips
  records whose stored file was deleted from disk.
- Legacy folders encrypted by older versions (`.xyris` files / plaintext
  `.xyris_map`) remain decryptable; no new plaintext map files are written.

## TUI Controls

| Key | Action |
|-----|--------|
| `↑` / `↓` or `k` / `j` | Navigate |
| `Enter` | Open directory / play video* |
| `e` | Encrypt selected file |
| `d` | Decrypt selected file in place |
| `r` | Refresh |
| `b` / `Backspace` | Parent directory |
| `K` | Key manager screen |
| `s` | Settings screen |
| `l` | Lock session (return to login) |
| `q` | Quit |

\* Playing an encrypted video decrypts it to a temporary file
(`$TMPDIR/ciphernest_<original name>`), plays it with `mpv`, and deletes the
temporary file afterwards. The browser shows **original filenames** for
encrypted files and folders, resolved from the encrypted database — hashed
stored names are never displayed. Files encrypted with any custom
`--extension` are detected the same way (database + magic bytes) and can be
played/decrypted from the TUI. On the login screen, `Tab`/`↑`/`↓` switch
fields, pasting is supported, and `Ctrl+U` clears the current field.

**Icons:** every entry shows a base icon by type, plus a second 🔒 icon when
encrypted:

| Entry | Icon |
|---|---|
| Folder | 📁 |
| Encrypted folder | 📁🔒 |
| Video | 🎬 |
| Encrypted video | 🎬🔒 |
| File | 📄 |
| Encrypted file | 📄🔒 |

## Security Considerations

- Lose the private key or its passphrase and the data is unrecoverable — there is no escrow or recovery backdoor.
- Keep the `.db` file next to your key safe: it is SQLCipher-encrypted, but it is the only record mapping stored names back to original names for folder vaults.
- AES-GCM provides authenticated encryption: tampered ciphertext is rejected, never silently decrypted.
- Memory holding keys is zeroized on lock/drop where the `zeroize` crate is used.
- Session timeouts are enforced in the core library (15 min idle / 8 h absolute by default).
- This software is provided as-is; review the code before trusting it with data you cannot afford to lose.

## Project Structure

```
CipherNest/
├── ciphernest-core/          # Rust library (FFI-ready)
│   ├── src/
│   │   ├── crypto/           # RSA keys, hybrid streaming encryption, formats
│   │   ├── fs/               # Directory scanner + folder encrypt/decrypt operations
│   │   ├── db/               # SQLCipher metadata: schema, vaults, nodes, files
│   │   ├── session.rs        # Unlock/lock, timeouts, database handle
│   │   ├── ffi.rs            # C-compatible API exports
│   │   └── lib.rs
│   └── Cargo.toml
├── ciphernest/               # Rust application
│   ├── src/
│   │   ├── main.rs           # CLI definition (clap), TUI entry point
│   │   ├── cli.rs            # encrypt/decrypt/keygen/status/ls commands
│   │   ├── crypto.rs         # Session manager + async operation wrappers
│   │   └── tui/              # ratatui screens: login, browser, key manager, settings, status
│   └── Cargo.toml
├── keys/                     # Default key location (created by keygen)
├── Makefile
├── LICENSE-MIT / LICENSE-APACHE
└── README.md
```

## Development

```bash
# Run core tests (crypto round-trips, SQLCipher open/wrong-key/integrity)
cargo test --release --manifest-path ciphernest-core/Cargo.toml

# Build everything
make build

# Install to ~/.local/bin
make install
```

## License

Licensed under either of

- MIT license ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.
