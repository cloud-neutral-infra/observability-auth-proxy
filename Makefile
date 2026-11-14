BINARY=observability-auth-proxy
IMAGE=ghcr.io/ai-workspace-infra/observability-auth-proxy:latest

.PHONY: all build test lint clean docker

all: test build

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o $(BINARY) main.go

build-local:
	go build -o $(BINARY) main.go

test:
	go test -v -race ./...

lint:
	test -z "$$(gofmt -s -l . | tee /dev/stderr)"

docker:
	docker build -t $(IMAGE) .

clean:
	rm -f $(BINARY)
