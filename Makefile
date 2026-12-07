# Manual: built inside a container so that every dependency is tracked (container/docs/Containerfile).
# Works with podman (default) or docker:  make docs CONTAINER=docker
CONTAINER ?= podman
IMAGE     ?= cryptoluggage-docs
PORT      ?= 8000
# Map the container user onto yours so files written to the repo (site/, .cache/) are yours.
RUN        = $(CONTAINER) run --rm $(if $(filter podman,$(CONTAINER)),--userns=keep-id --user $$(id -u):$$(id -g),--user $$(id -u):$$(id -g)) \
             -e HOME=/tmp -e NO_MKDOCS_2_WARNING=true -v "$(CURDIR)":/work:Z -w /work

.PHONY: docs docs-image docs-serve docs-stop docs-clean serve dist appimage release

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

# Remove every container of the docs image still running (a previous `make docs-serve` that kept port $(PORT))
docs-stop:
	@ids=$$($(CONTAINER) ps -aq --filter ancestor=$(IMAGE)); \
	if [ -n "$$ids" ]; then $(CONTAINER) rm -f $$ids; else echo "No docs containers to remove."; fi

# `make serve`: build the image if needed, build the manual, serve it (no auto-reload)
serve: docs-serve

docs-clean:
	rm -rf doc/manual/site .cache/cl-example

# Distributions for PyPI (sdist + wheel), built from a clean `git archive` of REF (default HEAD) inside a container,
# checked (twine check, wheel contents, install-and-run smoke test) and written to ./dist/. Upload is manual:
#   twine upload dist/cryptoluggage-<version>*
REF ?= HEAD
DIST_DIR ?= dist
DIST_IMAGE ?= cryptoluggage-dist
dist:
	$(CONTAINER) build -f container/release/Containerfile -t $(DIST_IMAGE) .
	mkdir -p "$(DIST_DIR)"
	git archive --format=tar $(REF) | $(CONTAINER) run --rm -i \
	    $(if $(filter podman,$(CONTAINER)),--userns=keep-id )--user $$(id -u):$$(id -g) -e HOME=/tmp \
	    -e SOURCE_DATE_EPOCH=$$(git log -1 --format=%ct $(REF)) -v "$(abspath $(DIST_DIR))":/out:Z $(DIST_IMAGE)

# A standalone AppImage (CLI + web GUI; no tray icon, no TPM), built from a clean `git archive` of REF inside a container
# (Debian 12 base: runs on glibc 2.36 or newer) and written to $(DIST_DIR)/ (./dist/). Run it with `--appimage-extract-and-run` if FUSE is missing.
APPIMAGE_IMAGE ?= cryptoluggage-appimage
appimage:
	$(CONTAINER) build -f container/appimage/Containerfile -t $(APPIMAGE_IMAGE) .
	mkdir -p "$(DIST_DIR)"
	git archive --format=tar $(REF) | $(CONTAINER) run --rm -i \
	    $(if $(filter podman,$(CONTAINER)),--userns=keep-id )--user $$(id -u):$$(id -g) -e HOME=/tmp \
	    -e SOURCE_DATE_EPOCH=$$(git log -1 --format=%ct $(REF)) -v "$(abspath $(DIST_DIR))":/out:Z $(APPIMAGE_IMAGE)

# A whole release in one go (tools/release.sh): builds the sdist, the wheel and the AppImage of REF, stores them under
# the git-ignored releases/<version>/ with checksums and release notes, and prints the commands to tag, push and upload.
# `make release` ; `make release REF=v3.1.4 RELEASE_FLAGS=--no-appimage` (older versions: sdist and wheel only)
RELEASE_FLAGS ?=
release:
	CONTAINER=$(CONTAINER) tools/release.sh --ref $(REF) $(RELEASE_FLAGS)
