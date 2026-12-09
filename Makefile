BINARY_CLI   := bin/faultline
BINARY_AGENT := bin/faultline-agent-linux-arm64
BINARY_AGENT_AMD64 := bin/faultline-agent-linux-amd64
VERSION      ?= 0.1.0-dev
LDFLAGS      := -s -w -X main.version=$(VERSION)

.PHONY: all build cli agent agent-amd64 test clean

all: build

build: cli agent

cli:
	@mkdir -p bin
	go build -ldflags "$(LDFLAGS)" -o $(BINARY_CLI) ./cmd/faultline

agent:
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(BINARY_AGENT) ./cmd/faultline-agent

agent-amd64:
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(BINARY_AGENT_AMD64) ./cmd/faultline-agent

test:
	go test -v ./...

clean:
	rm -rf bin/
