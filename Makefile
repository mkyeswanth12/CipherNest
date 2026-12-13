PREFIX ?= $(HOME)/.local

.PHONY: all build test clean install help

# Build everything (application pulls in ciphernest-core via path dependency)
all: build

build:
	cd ciphernest && cargo build --release

# Run core tests (crypto round-trips, SQLCipher) and build the app
test:
	cd ciphernest-core && cargo test --release
	cd ciphernest && cargo build --release

# Clean build artifacts
clean:
	rm -rf ciphernest/target ciphernest-core/target

# Install binary to $(PREFIX)/bin (default ~/.local/bin)
install: build
	install -Dm755 ciphernest/target/release/ciphernest $(PREFIX)/bin/ciphernest

help:
	@echo "Targets:"
	@echo "  all      - Build the application (release)"
	@echo "  build    - Build ciphernest binary (release)"
	@echo "  test     - Run core tests and build the app"
	@echo "  clean    - Remove target directories"
	@echo "  install  - Install to \$$(PREFIX)/bin (default ~/.local/bin)"
