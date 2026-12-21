PYTHON ?= python3

.PHONY: test lint typecheck selfscan bench coverage sbom build docker clean

test:
	$(PYTHON) -m unittest discover -s tests -v

lint:
	ruff check sourceline_sast tests tools

typecheck:
	mypy sourceline_sast

selfscan:
	$(PYTHON) -m sourceline_sast sourceline_sast --no-config --fail-on high

coverage:
	$(PYTHON) tools/coverage.py

bench:
	$(PYTHON) tools/benchmark.py

sbom:
	$(PYTHON) tools/generate_sbom.py --output sbom.cyclonedx.json

build:
	$(PYTHON) -m pip wheel . --no-deps -w dist

docker:
	docker build -t sourceline-sast .

clean:
	rm -rf build dist *.egg-info .sourceline-cache
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
