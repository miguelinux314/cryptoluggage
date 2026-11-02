# Manual: built inside a container so that every dependency is tracked (Containerfile.docs).
# Works with podman (default) or docker:  make docs CONTAINER=docker
CONTAINER ?= podman
IMAGE     ?= cryptoluggage-docs
PORT      ?= 8000
# Map the container user onto yours so files written to the repo (site/, .cache/) are yours.
RUN        = $(CONTAINER) run --rm $(if $(filter podman,$(CONTAINER)),--userns=keep-id --user $$(id -u):$$(id -g),--user $$(id -u):$$(id -g)) \
             -e HOME=/tmp -e NO_MKDOCS_2_WARNING=true -v "$(CURDIR)":/work:Z -w /work

.PHONY: docs docs-image docs-serve docs-clean serve

docs-image:
	$(CONTAINER) build -f Containerfile.docs -t $(IMAGE) .

# One-shot build into ./site (the examples are executed for real; results cached in .cache/cl-example)
docs: docs-image
	$(RUN) $(IMAGE) mkdocs build

# Live preview on http://localhost:$(PORT)
docs-serve: docs-image
	$(RUN) -p $(PORT):8000 $(IMAGE) mkdocs serve -a 0.0.0.0:8000

# `make serve`: build the image if needed, then serve the manual with live reload in the container
serve: docs-serve

docs-clean:
	rm -rf site .cache/cl-example
