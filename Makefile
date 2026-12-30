.PHONY: install install-dev install-pdf uninstall mypy black black-check isort isort-check flake8 cov test clean cli-test \
    docker-version docker-build docker-build-pdf docker-smoke \
    gpg-check release-patch release-minor release-major release-tag release-tag-dry \
    release-check release-flow release-clean release-build release-info release-status cz-commit cz-changelog cz-bump licences
 
PIP=pip

# 🔧 Install package (runtime only)
install:
	$(PIP) install .

# 🔧 Install package with dev extras (pytest, mypy, flake8, black, isort, etc.)
install-dev:
	$(PIP) install .[dev]

#  🔧 Install package with PDF extras (weasyprint)
install-pdf:
	$(PIP) install .[pdf]

# 🔧 Uninstall package
uninstall:
	$(PIP) uninstall -y dns-benchmark-tool \
	dnspython pandas aiohttp click pyfiglet colorama Jinja2 openpyxl pyyaml tqdm matplotlib \
    mypy black flake8 autopep8 pytest coverage isort

mypy:
	mypy

isort:
	isort

isort-check:
	isort --check-only .

black:
	black .

black-check:
	black --check .

flake8:
	flake8 src scripts
cov:
	coverage erase
	coverage run --source=src -m pytest -vv -s
	coverage html

test: mypy black-check isort-check flake8 cov

clean:
	rm -rf __pycache__ .pytest_cache .mypy_cache htmlcov .coverage coverage.xml \
	build dist *.egg-info .eggs benchmark_results {outdir}


cli-test:
    # Run only the CLI smoke tests marked with @pytest.mark.cli
	pytest -vv -s -m cli tests/test_cli_commands.py

# 📜 CycloneDX SBOM and LICENCES.md in build/licences; fails on a licence that is
# not permitted. Resolves in its own clean environment.
licences:
	python scripts/licence_gate.py

# 🔑 GPG sanity check
gpg-check:
	./gpg-check.sh

# 🚀 Release targets using commitizen
release-patch:
	./release.sh patch

release-minor:
	./release.sh minor

release-major:
	./release.sh major

# 🏷️ Tag after PR merge
release-tag:
	./release-tag.sh

release-tag-dry:
	./release-tag.sh --dry-run

# 🔎 Version consistency check
release-check:
	@echo "🔎 Checking versions..."
	@PYPROJECT_VERSION=$$(grep '^version = ' pyproject.toml | head -n1 | cut -d'"' -f2); \
	INIT_VERSION=$$(grep '^__version__ = ' src/net_benchmark/__init__.py | head -n1 | cut -d'"' -f2); \
	echo "pyproject.toml version: $$PYPROJECT_VERSION"; \
	echo "__init__.py version:    $$INIT_VERSION"; \
	if [ "$$PYPROJECT_VERSION" = "$$INIT_VERSION" ]; then \
		echo "✅ Versions are in sync."; \
	else \
		echo "❌ Version mismatch! Please fix before tagging."; \
		exit 1; \
	fi

# 🔮 Preview next version bump (no changes applied)
release-preview:
	@if [ -z "$(INCREMENT)" ]; then \
		echo "❌ Usage: make release-preview INCREMENT=patch|minor|major"; exit 1; \
	fi; \
	CURRENT_VERSION=$$(grep '^version = ' pyproject.toml | sed -E 's/version = "(.*)"/\1/'); \
	IFS='.' read -r MAJOR MINOR PATCH <<< "$$CURRENT_VERSION"; \
	case "$(INCREMENT)" in \
		patch) PATCH=$$((PATCH + 1)); NEXT_VERSION="$$MAJOR.$$MINOR.$$PATCH" ;; \
		minor) MINOR=$$((MINOR + 1)); PATCH=0; NEXT_VERSION="$$MAJOR.$$MINOR.$$PATCH" ;; \
		major) MAJOR=$$((MAJOR + 1)); MINOR=0; PATCH=0; NEXT_VERSION="$$MAJOR.$$MINOR.$$PATCH" ;; \
		*) echo "❌ Unknown bump type: $(INCREMENT)"; exit 1 ;; \
	esac; \
	echo "🔎 Current version: $$CURRENT_VERSION"; \
	echo "⬆️  Bump type: $(INCREMENT)"; \
	echo "✨ Next version would be: $$NEXT_VERSION"

# 📊 Show current release info
release-info:
	@bash -euo pipefail -c '\
	PYPROJECT_VERSION=$$(grep "^version = " pyproject.toml | head -n1 | cut -d"\"" -f2); \
	INIT_VERSION=$$(grep "^__version__ = " src/net_benchmark/__init__.py | head -n1 | cut -d"\"" -f2); \
	LATEST_TAG=$$(git describe --tags --abbrev=0 2>/dev/null || echo "none"); \
	printf "📊 Release information:\n"; \
	printf "pyproject.toml version: %s\n" "$$PYPROJECT_VERSION"; \
	printf "__init__.py version:    %s\n" "$$INIT_VERSION"; \
	printf "Latest Git tag:         %s\n" "$$LATEST_TAG"; \
	if [ "$$LATEST_TAG" = "v$$PYPROJECT_VERSION" ]; then \
		printf "✅ Repo is in sync: latest tag matches pyproject.toml\n"; \
	else \
		printf "⚠️  Repo not in sync: pyproject.toml version and latest tag differ\n"; \
	fi'


# 🔄 Full release flow: check → dry-run → tag
release-flow:
	@echo "🚦 Starting full release flow..."
	@$(MAKE) release-check
	@$(MAKE) release-tag-dry
	@echo "✅ Dry-run complete. If everything looks good, proceeding to actual tag..."
	@$(MAKE) release-tag
	@echo "🎉 Release flow finished. Signed tag pushed, CI will publish to PyPI."


# 🧹 Clean & build targets
release-clean:
	@echo "🧹 Cleaning build artifacts..."
	@rm -rf build/ dist/ *.egg-info
	@find . -name '__pycache__' -type d -exec rm -rf {} +
	@find . -name '*.pyc' -delete
	@echo "✅ Clean complete. Ready for a fresh build."

release-build: release-clean
	@echo "🔧 Building package..."
	@python -m pip install --upgrade pip build
	@python -m build
	@if [ ! -d "dist" ]; then \
		echo "❌ Build failed."; \
		exit 1; \
	fi
	@echo "✅ Build complete. Artifacts in dist/"


# 🔁 Release status: check + info
release-status:
	@$(MAKE) release-check
	@$(MAKE) release-info

# Commitizen helpers
cz-commit:
	cz commit

cz-changelog:
	cz changelog

cz-bump:
	@if [ -z "$(INCREMENT)" ]; then \
		echo "❌ Usage: make cz-bump INCREMENT=patch|minor|major"; exit 1; \
	fi
	cz bump --changelog --increment $(INCREMENT)

# --- Docker ---------------------------------------------------------------
# Version comes from src/net_benchmark/__init__.py, the same source of truth
# commitizen bumps — never hardcoded, so a local build can't drift from the
# release it claims to be.
NB_VERSION := $(shell python -c "import re,pathlib; print(re.search(r'__version__ = \"([^\"]+)\"', pathlib.Path('src/net_benchmark/__init__.py').read_text()).group(1))")

docker-version:
	@echo $(NB_VERSION)

docker-build:
	docker build --target final-lean \
		--build-arg NET_BENCHMARK_VERSION=$(NB_VERSION) \
		-t net-benchmark:$(NB_VERSION) .

docker-build-pdf:
	docker build --target final-pdf \
		--build-arg NET_BENCHMARK_VERSION=$(NB_VERSION) \
		-t net-benchmark:$(NB_VERSION)-pdf .

docker-smoke: docker-build
	docker run --rm net-benchmark:$(NB_VERSION) --version
	docker run --rm net-benchmark:$(NB_VERSION) http benchmark \
		-t https://example.com -i 3 --quiet --threshold "p95_latency<5000"; \
		echo "exit: $$?"
