SHELL := /bin/bash
SH_FILES := $(shell find bin core adapters modules tui scripts tests completions -type f \( -name '*.sh' -o -name '*.bash' -o -name vpsfortify \))
.PHONY: check test lint format container-test release
check: lint test
lint:
	@for f in $(SH_FILES); do bash -n "$$f" || exit; done
	shellcheck -x -P SCRIPTDIR -e SC1091,SC2034 $(SH_FILES)
	shfmt -d -i 4 -ci $(SH_FILES)
	python3 -m compileall -q core reporting modules scanning scripts security tests
format:
	shfmt -w -i 4 -ci $(SH_FILES)
test:
	python3 -m unittest discover -s tests/unit -v
container-test:
	docker build -t vpsfortify-test -f tests/integration/Dockerfile .
	docker run --rm --network none vpsfortify-test
release:
	python3 scripts/package.py
