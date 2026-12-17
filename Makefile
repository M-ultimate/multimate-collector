.PHONY: check build
check:
	test -z "$$(gofmt -l .)"
	go mod tidy
	go vet ./...
	go test ./...
build:
	go build -o multimate-collector ./cmd/multimate-collector
