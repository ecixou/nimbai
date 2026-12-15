.PHONY: build install test vet release demo clean

# No release tags yet: a local build says which commit it is, e.g. 0.4.0-dev+5789ca8.
VERSION ?= 0.4.0-dev+$(shell git describe --always --dirty 2>/dev/null || echo unknown)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$(VERSION)" -o nimbai .

# Puts nimbai on PATH (Ubuntu's ~/.profile adds ~/.local/bin once it exists;
# open a new terminal the first time).
install: build
	mkdir -p $(HOME)/.local/bin
	install -m755 nimbai $(HOME)/.local/bin/nimbai

test:
	go vet ./...
	go test ./...

release:
	scripts/release.sh

demo: build
	./nimbai demo --out demo

clean:
	rm -rf dist demo nimbai
