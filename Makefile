APP := ip-guard
BIN := bin/$(APP)

build:
	@echo "==> Building $(APP)..."
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN) ./cmd/$(APP)
	chmod +x $(BIN)
	@echo "==> Build complete: $(BIN)"

build-linux:
	@echo "==> Building $(APP) (linux/amd64)..."
	mkdir -p bin
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN) ./cmd/$(APP)
	@echo "==> Build complete: $(BIN) (linux/amd64)"

clean:
	rm -rf bin/


run: build
	./$(BIN) -addr=:9000 -rules=configs/rules.yml -cache_ttl=60

run-native:
	go run ./cmd/$(APP) -addr=:9000 -rules=./configs/rules.yml -cache_ttl=60

reload:
	curl -s -XPOST http://127.0.0.1:9000/reload

list:
	curl -s http://127.0.0.1:9000/rules

logs:
	docker compose logs -f

ok:
	curl -is -H "X-Forwarded-For: 1.2.3.4" http://127.0.0.1:9000/check

deny:
	curl -is -H "X-Forwarded-For: 198.51.100.42" http://127.0.0.1:9000/check