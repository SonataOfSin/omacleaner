PREFIX ?= /usr
BINDIR ?= $(PREFIX)/bin
APPDIR ?= $(PREFIX)/share/applications
ICONDIR ?= $(PREFIX)/share/icons/hicolor/scalable/apps
POLKITDIR ?= $(PREFIX)/share/polkit-1/actions
LICENSEDIR ?= $(PREFIX)/share/licenses/omacleaner
DOCDIR ?= $(PREFIX)/share/doc/omacleaner

.PHONY: all build release test install install-files uninstall clean

all: release

build:
	cargo build --locked --workspace

release:
	cargo build --release --locked --workspace

test:
	cargo test --locked --workspace

install-files:
	install -Dm755 target/release/omacleaner "$(DESTDIR)$(BINDIR)/omacleaner"
	install -Dm755 target/release/omacleaner-cli "$(DESTDIR)$(BINDIR)/omacleaner-cli"
	install -Dm644 packaging/org.omarchy.OmaCleaner.desktop "$(DESTDIR)$(APPDIR)/org.omarchy.OmaCleaner.desktop"
	install -Dm644 packaging/org.omarchy.OmaCleaner.svg "$(DESTDIR)$(ICONDIR)/org.omarchy.OmaCleaner.svg"
	install -Dm644 packaging/org.omarchy.omacleaner.policy "$(DESTDIR)$(POLKITDIR)/org.omarchy.omacleaner.policy"
	install -Dm644 LICENSE "$(DESTDIR)$(LICENSEDIR)/LICENSE"
	install -Dm644 README.md "$(DESTDIR)$(DOCDIR)/README.md"

install: release install-files

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/omacleaner"
	rm -f "$(DESTDIR)$(BINDIR)/omacleaner-cli"
	rm -f "$(DESTDIR)$(APPDIR)/org.omarchy.OmaCleaner.desktop"
	rm -f "$(DESTDIR)$(ICONDIR)/org.omarchy.OmaCleaner.svg"
	rm -f "$(DESTDIR)$(POLKITDIR)/org.omarchy.omacleaner.policy"
	rm -rf "$(DESTDIR)$(LICENSEDIR)"
	rm -rf "$(DESTDIR)$(DOCDIR)"

clean:
	cargo clean
