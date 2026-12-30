CLUSTER_NAME ?= secrets-lab
PYTHON ?= python3

.PHONY: up verify test down clean

up:
	bash scripts/setup.sh

verify:
	bash scripts/verify-rotation.sh

test:
	$(PYTHON) -m pytest tests/

down:
	-kind delete cluster --name $(CLUSTER_NAME)

clean: down
	-docker image rm demo-app:local
	rm -rf .pytest_cache tests/__pycache__ app/__pycache__
