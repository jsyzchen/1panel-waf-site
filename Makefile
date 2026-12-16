.PHONY: build test run demo demo-data docker docker-demo clean

build:
	go build -o bin/1panel-waf-site ./cmd/1panel-waf-site

test:
	go test -v ./...

run: build
	WAF_DB_DIR=$${WAF_DB_DIR:?set WAF_DB_DIR to 1pwaf/data/db} ./bin/1panel-waf-site -listen :8080

demo-data:
	python3 scripts/gen_demo_db.py

demo: demo-data build
	WAF_DB_DIR=$$PWD/demo/data/db ./bin/1panel-waf-site -listen :8080

docker:
	docker build -t 1panel-waf-site:latest .

docker-demo:
	docker compose -f docker-compose.demo.yml up -d --build

clean:
	rm -rf bin
