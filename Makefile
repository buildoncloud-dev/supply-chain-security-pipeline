# Everything here runs from a POSIX shell: inside WSL, or on a Linux host with
# Docker available. The scripts assume python3, jq, kind, kubectl and docker.

SHELL := /bin/bash

.PHONY: help tools cluster up pipeline policies demo cve status down test lint policy clean

help: ## Show this help
	@grep -hE '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "};{printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

tools: ## Install cosign, syft, trivy, gitleaks, checkov into ~/.local/bin
	bash scripts/bootstrap-tools.sh

cluster: ## Create the kind cluster, registry, Kyverno and policies
	bash scripts/cluster.sh up

up: tools cluster pipeline policies ## Everything: toolchain, cluster, build+sign+attest, then the policies

policies: ## Install the public key Secret and apply the policy overlay
	bash scripts/cluster.sh policies

pipeline: ## Run the local pipeline replica (secrets, iac, build, scan, sbom, push, sign, verify)
	bash scripts/pipeline.sh all

demo: ## Run all four admission scenarios plus the CVE gate
	bash scripts/demo.sh all

cve: ## Only the critical-CVE scenario
	bash scripts/demo.sh cve

policy: ## Render both policy overlays (no cluster needed)
	kubectl kustomize policy/overlays/local-key >/dev/null && echo "local-key overlay OK"
	kubectl kustomize policy/overlays/keyless >/dev/null && echo "keyless overlay OK"

status: ## What is running
	bash scripts/cluster.sh status

test: ## Unit tests for the service
	cd app && go test ./...

lint: ## Parse-check every YAML file with python
	python3 -c "import sys,yaml,pathlib; [yaml.safe_load(p.read_text()) for p in pathlib.Path('.').rglob('*.yaml') if 'evidence' not in p.parts]; print('yaml OK')"

down: ## Delete the kind cluster
	bash scripts/cluster.sh down

clean: down ## Delete the cluster and all generated evidence/keys
	rm -rf evidence keys
