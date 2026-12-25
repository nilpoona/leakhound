.PHONY: build test install clean

build:
	go build -o bin/leakhound ./cmd/leakhound

test:
	go test -race -cover -v ./...

install:
	go install

clean:
	rm -rf bin/

all: build plugin

# testdata/ is skipped by ./... patterns, so run inside the example module.
# Exit 3 (findings) is the expected outcome here.
example: build
	cd testdata/crosspkgflow && ../../bin/leakhound ./... || [ $$? -eq 3 ]