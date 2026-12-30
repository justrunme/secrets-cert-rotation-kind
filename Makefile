CLUSTER_NAME ?= secrets-lab
PYTHON ?= python3

.PHONY: up verify audit test down clean

up:
	bash scripts/setup.sh

verify:
	bash scripts/verify-rotation.sh

audit:
	bash scripts/verify-audit.sh

test:
	$(PYTHON) -m pytest tests/

down:
	-kind delete cluster --name $(CLUSTER_NAME)

clean: down
	-docker image rm demo-app:local stale-tls-app:local k8s-secret-audit:local
	rm -rf .pytest_cache tests/__pycache__ app/__pycache__ dist build
