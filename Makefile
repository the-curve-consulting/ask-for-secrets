PREFIX ?= $(HOME)/.local
SKILLS ?= $(HOME)/.claude/skills
VERSION := $(shell cat VERSION)
LDFLAGS := -s -w -X main.version=v$(VERSION)
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

.PHONY: build test install uninstall image dist checksums

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o build/ ./cmd/...

test:
	go vet ./...
	go test ./...

# Installs the CLI built from this checkout and links the skill so Claude Code picks it up.
install: build
	install -Dm755 build/asksecret $(PREFIX)/bin/asksecret
	mkdir -p $(SKILLS)
	ln -sfn $(CURDIR)/skills/ask-for-secrets $(SKILLS)/ask-for-secrets

uninstall:
	rm -f $(PREFIX)/bin/asksecret $(SKILLS)/ask-for-secrets

image:
	docker build --build-arg VERSION=v$(VERSION) -t asksecret-relay .

# Every released binary, into dist/, with their checksums.
dist:
	mkdir -p dist
	for t in $(PLATFORMS); do \
		os=$${t%/*}; arch=$${t#*/}; ext=; [ $$os = windows ] && ext=.exe; \
		for b in asksecret asksecret-relay; do \
			CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" \
				-o dist/$$b-$$os-$$arch$$ext ./cmd/$$b || exit 1; \
		done; \
	done
	cd dist && sha256sum asksecret-* > SHA256SUMS

# Records the checksums that the plugin's scripts/asksecret launcher insists on.
# The release workflow runs this and commits the result before it tags.
checksums: dist
	grep -v relay dist/SHA256SUMS > SHA256SUMS
