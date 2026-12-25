.PHONY: build test vet check install clean

BINARY := varco
PREFIX ?= $(HOME)/.local/bin

build:
	go build -trimpath -o $(BINARY) ./cmd/varco

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

check: vet test build

install: build
	mkdir -p $(PREFIX)
	install -m 0755 $(BINARY) $(PREFIX)/$(BINARY)

clean:
	rm -f $(BINARY)
