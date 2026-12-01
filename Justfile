set shell := ["/bin/bash", "-euo", "pipefail", "-c"]

[private]
default:
    @just --list

# The local gate: the same checks CI runs, with no network.
check: lint-workflows test

# Run the hermetic unit tests against the source tree.
test:
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests

# Check GitHub Actions workflow syntax.
lint-workflows:
    actionlint
