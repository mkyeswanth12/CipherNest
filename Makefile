.PHONY: all build-rust build-go test clean install

# Build everything
all: build-rust build-go

# Build Rust core library
build-rust:
	cd xyris-core && cargo build --release

# Build Go application (requires Rust library built first)
build-go: build-rust
	cd xyris-app && CGO_ENABLED=1 go build -o xyris .

# Run tests
test: test-rust test-go

test-rust:
	cd xyris-core && cargo test

test-go:
	cd xyris-app && go test ./...

# Clean build artifacts
clean:
	cd xyris-core && cargo clean
	cd xyris-app && go clean
	rm -f xyris-app/xyris

# Install to /usr/local/bin (or $HOME/.local/bin)
install: all
	install -Dm755 xyris-app/xyris $(DESTDIR)/usr/local/bin/xyris

# Development: build with debug symbols
dev: build-rust-dev build-go-dev

build-rust-dev:
	cd xyris-core && cargo build

build-go-dev: build-rust-dev
	cd xyris-app && CGO_ENABLED=1 go build -tags=debug -o xyris .

# Generate C header from Rust
gen-header:
	cd xyris-core && cargo build --release
	cp xyris-core/target/release/include/xyris.h xyris-app/core/xyris.h

# Cross-compile for Linux (from any platform)
cross-linux:
	cd xyris-core && cross build --release --target x86_64-unknown-linux-musl
	cd xyris-app && CGO_ENABLED=1 GOOS=linux GOARCH=amd64 CC=x86_64-linux-musl-gcc go build -o xyris-linux .

# Help
help:
	@echo "Targets:"
	@echo "  all          - Build Rust core and Go app"
	@echo "  build-rust   - Build Rust library only"
	@echo "  build-go     - Build Go app (requires Rust)"
	@echo "  test         - Run all tests"
	@echo "  clean        - Clean build artifacts"
	@echo "  install      - Install to /usr/local/bin"
	@echo "  dev          - Development build with debug symbols"
	@echo "  gen-header   - Generate C header from Rust"
	@echo "  cross-linux  - Cross-compile for Linux musl"