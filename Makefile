PREFIX ?= /usr
BINDIR ?= $(PREFIX)/bin
APPDIR ?= $(PREFIX)/share/applications
ICONDIR ?= $(PREFIX)/share/icons/hicolor/scalable/apps
POLKITDIR ?= $(PREFIX)/share/polkit-1/actions

.PHONY: all build release test install uninstall clean

all: release

build:
	cargo build --locked --workspace

release:
	cargo build --release --locked --workspace

test:
	cargo test --locked --workspace

install: release
	install -Dm755 target/release/omacleaner "$(DESTDIR)$(BINDIR)/omacleaner"
	install -Dm755 target/release/omacleaner-cli "$(DESTDIR)$(BINDIR)/omacleaner-cli"
	install -Dm644 packaging/org.omarchy.OmaCleaner.desktop "$(DESTDIR)$(APPDIR)/org.omarchy.OmaCleaner.desktop"
	install -Dm644 packaging/org.omarchy.OmaCleaner.svg "$(DESTDIR)$(ICONDIR)/org.omarchy.OmaCleaner.svg"
	install -Dm644 packaging/org.omarchy.omacleaner.policy "$(DESTDIR)$(POLKITDIR)/org.omarchy.omacleaner.policy"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/omacleaner"
	rm -f "$(DESTDIR)$(BINDIR)/omacleaner-cli"
	rm -f "$(DESTDIR)$(APPDIR)/org.omarchy.OmaCleaner.desktop"
	rm -f "$(DESTDIR)$(ICONDIR)/org.omarchy.OmaCleaner.svg"
	rm -f "$(DESTDIR)$(POLKITDIR)/org.omarchy.omacleaner.policy"

clean:
	cargo clean
