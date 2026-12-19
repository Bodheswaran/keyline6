.PHONY: verify test test-orgonly test-race build-personal build-org build-admin build-all clean

GO ?= go
DIST_DIR ?= dist
ADMIN_PUB_HEX ?=
LDFLAGS := -s -w
ORG_LDFLAGS := $(LDFLAGS)
ifneq ($(strip $(ADMIN_PUB_HEX)),)
ORG_LDFLAGS := $(LDFLAGS) -X keyline6/internal/org.PinnedAdminPubHex=$(ADMIN_PUB_HEX)
endif

verify:
	$(GO) mod verify

test:
	CGO_ENABLED=0 $(GO) test -count=1 ./...

test-orgonly:
	CGO_ENABLED=0 $(GO) test -tags orgonly -count=1 ./...

test-race:
	$(GO) test -race ./...

build-personal:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/keyline6-personal-windows-amd64.exe ./cmd/keyline6
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/keyline6-personal-linux-amd64 ./cmd/keyline6
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -tags clionly -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/keyline6-personal-windows-amd64-clionly.exe ./cmd/keyline6
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -tags clionly -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/keyline6-personal-linux-amd64-clionly ./cmd/keyline6

build-org:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -tags orgonly -trimpath -buildvcs=false -ldflags "$(ORG_LDFLAGS)" -o $(DIST_DIR)/keyline6-org-windows-amd64.exe ./cmd/keyline6
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -tags orgonly -trimpath -buildvcs=false -ldflags "$(ORG_LDFLAGS)" -o $(DIST_DIR)/keyline6-org-linux-amd64 ./cmd/keyline6
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -tags "orgonly clionly" -trimpath -buildvcs=false -ldflags "$(ORG_LDFLAGS)" -o $(DIST_DIR)/keyline6-org-windows-amd64-clionly.exe ./cmd/keyline6
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -tags "orgonly clionly" -trimpath -buildvcs=false -ldflags "$(ORG_LDFLAGS)" -o $(DIST_DIR)/keyline6-org-linux-amd64-clionly ./cmd/keyline6

build-admin:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/keyline6-admin-windows-amd64.exe ./cmd/keyline6-admin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/keyline6-admin-linux-amd64 ./cmd/keyline6-admin

build-all: verify build-personal build-org build-admin

clean:
	rm -rf $(DIST_DIR)
