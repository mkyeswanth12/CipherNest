# Xyris - Hybrid Encryption CLI/TUI

A Linux-first secure file and folder encryption tool using **RSA-4096 + AES-256-GCM** hybrid encryption.

## Architecture

- **Rust Core** (`xyris-core/`): Cryptographic operations, key management, file format, session handling
- **Go Application** (`xyris-app/`): CLI (Cobra) + TUI (Bubble Tea), filesystem operations, user interaction
- **FFI Boundary**: C-compatible API via cgo

## Features

- 🔐 Hybrid encryption: RSA-OAEP-SHA256 wraps per-file AES-256-GCM keys
- 📁 Recursive folder encryption/decryption with structure preservation
- 🖥️ Interactive TUI with file browser, multi-select, progress bars
- ⌨️ CLI for scripting and automation
- 🔑 SSH and PEM key format support
- 🔒 Session-based authentication with idle/absolute timeouts
- 📊 SQLite metadata tracking (optional)
- ⚡ Streaming encryption for large files (64KB chunks)

## Quick Start

### Prerequisites

- Rust 1.75+ (`rustup`)
- Go 1.23+
- `clang` or `gcc` for cgo

### Build

```bash
# Clone and build
git clone <repo>
cd xyris
make all

# Or manually:
cd xyris-core && cargo build --release
cd ../xyris-app && CGO_ENABLED=1 go build -o xyris .
```

### Generate Keys

```bash
# PEM format (default)
./xyris keygen --bits 4096 --format pem --out ./keys

# SSH format
./xyris keygen --bits 4096 --format ssh --out ./keys
```

### CLI Usage

```bash
# Encrypt a file
./xyris encrypt secret.txt secret.xyris --key ./keys/xyris_rsa_key --passphrase "your-pass"

# Decrypt a file
./xyris decrypt secret.xyris secret.txt --key ./keys/xyris_rsa_key --passphrase "your-pass"

# Encrypt a folder recursively
./xyris encrypt ./Documents ./Documents.xyris --key ./keys/xyris_rsa_key

# Decrypt a folder recursively
./xyris decrypt ./Documents.xyris ./Documents --key ./keys/xyris_rsa_key

# Check session status
./xyris status --key ./keys/xyris_rsa_key
```

### TUI Usage

```bash
# Launch interactive TUI
./xyris --key ./keys/xyris_rsa_key
```

**TUI Controls:**
| Key | Action |
|-----|--------|
| `↑`/`↓` / `j`/`k` | Navigate |
| `Enter` | Enter directory |
| `Backspace` / `h` | Parent directory |
| `Space` | Select file |
| `e` | Encrypt selected |
| `d` | Decrypt selected |
| `l` | Lock session |
| `q` / `Ctrl+C` | Quit |

## File Format (XYRIS01)

```
XYRIS01
├── Magic (7 bytes): "XYRIS01"
├── Version (1 byte): 0x01
├── Wrapped Key Length (2 bytes, big-endian)
├── Wrapped AES Key (RSA-OAEP-SHA256 encrypted)
├── Nonce (12 bytes)
└── AES-GCM Ciphertext + Auth Tag
```

## Project Structure

```
xyris/
├── xyris-core/           # Rust library
│   ├── src/
│   │   ├── crypto/       # Keys, hybrid, symmetric, formats
│   │   ├── fs/           # Scanner, operations
│   │   ├── db/           # SQLite metadata
│   │   ├── session.rs    # Session management
│   │   ├── ffi.rs        # C API exports
│   │   └── lib.rs
│   ├── Cargo.toml
│   └── build.rs
├── xyris-app/            # Go application
│   ├── main.go
│   ├── cli/              # Cobra commands
│   ├── tui/              # Bubble Tea TUI
│   │   ├── app.go
│   │   └── screens/
│   ├── core/             # Go-side session, crypto bindings, fs
│   └── go.mod
└── Makefile
```

## Security Considerations

- Private keys never written to disk unencrypted
- Passphrases never stored, only held in memory during session
- AES-GCM provides authenticated encryption (tamper detection)
- RSA-OAEP-SHA256 for key wrapping
- Memory zeroization via `zeroize` crate
- Configurable session timeouts (default: 15min idle, 8hr absolute)

## Development

```bash
# Run Rust tests
cd xyris-core && cargo test

# Run Go tests
cd xyris-app && go test ./...

# Development build with debug symbols
make dev

# Cross-compile for Linux musl
make cross-linux
```

## License

MIT OR Apache-2.0