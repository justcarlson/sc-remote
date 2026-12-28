set shell := ["/bin/bash", "-euo", "pipefail", "-c"]

[private]
default:
    @just --list

# The local gate: the same checks CI runs, with no network.
check: lint-workflows typecheck lint format-check build build-check smoke test spec

typecheck:
    pnpm run typecheck

lint:
    pnpm run lint

format-check:
    pnpm run format:check

build:
    pnpm run build

build-check:
    pnpm run build:check

smoke: build-check
    tmp="$(mktemp -d)"; cp dist/sc-remote.mjs "$tmp/sc-remote.mjs"; chmod 0755 "$tmp/sc-remote.mjs"; (cd / && env -i PATH="/usr/bin:/bin:$(dirname "$(command -v node)")" HOME="" NODE_PATH="" "$tmp/sc-remote.mjs" --version); rm -rf "$tmp"

test: build
    pnpm run test

spec:
    pnpm run test:spec

# Check GitHub Actions workflow syntax.
lint-workflows:
    actionlint
