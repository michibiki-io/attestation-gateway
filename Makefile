.PHONY: test frontend-check compose-e2e-mock compose-e2e-down e2e-kind-mock e2e-kind-mock-pg e2e-kind-mock-mariadb

test:
	go test ./...

frontend-check:
	cd frontend && npm run check && npm run build

compose-e2e-mock:
	./dev/check.sh

compose-e2e-down:
	docker compose -f dev/docker-compose.yml down

e2e-kind-mock:
	./scripts/helm-e2e-kind.sh

e2e-kind-mock-pg:
	KIND_E2E_AUDIT_STORAGE=postgres ./scripts/helm-e2e-kind.sh

e2e-kind-mock-mariadb:
	KIND_E2E_AUDIT_STORAGE=mariadb ./scripts/helm-e2e-kind.sh
