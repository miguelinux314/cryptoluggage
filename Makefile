# Manual: built inside a container so that every dependency is tracked (container/docs/Containerfile).
# Works with podman (default) or docker:  make docs CONTAINER=docker
CONTAINER ?= podman
IMAGE     ?= cryptoluggage-docs
PORT      ?= 8000
# Map the container user onto yours so files written to the repo (site/, .cache/) are yours.
RUN        = $(CONTAINER) run --rm $(if $(filter podman,$(CONTAINER)),--userns=keep-id --user $$(id -u):$$(id -g),--user $$(id -u):$$(id -g)) \
             -e HOME=/tmp -e NO_MKDOCS_2_WARNING=true -v "$(CURDIR)":/work:Z -w /work

.PHONY: docs docs-image docs-serve docs-clean serve

docs-image:
	$(CONTAINER) build -f container/docs/Containerfile -t $(IMAGE) .

# One-shot build into doc/manual/site (the examples are executed for real; results cached in .cache/cl-example)
docs: docs-image
	$(RUN) $(IMAGE) mkdocs build -f doc/manual/mkdocs.yml

# Preview on http://localhost:$(PORT): builds once, then serves the static result. No file watching and no
# auto-reload (rerun `make serve` to pick up edits; unchanged examples come from the cache, so that is quick).
# `make serve LIVE=1` gives the mkdocs live-reload server instead.
docs-serve: docs-image
ifeq ($(LIVE),1)
	$(RUN) -p $(PORT):8000 $(IMAGE) mkdocs serve -f doc/manual/mkdocs.yml -a 0.0.0.0:8000
else
	$(RUN) -p $(PORT):8000 $(IMAGE) sh -c "mkdocs build -f doc/manual/mkdocs.yml && python -m http.server 8000 -d doc/manual/site"
endif

# `make serve`: build the image if needed, build the manual, serve it (no auto-reload)
serve: docs-serve

docs-clean:
	rm -rf doc/manual/site .cache/cl-example
