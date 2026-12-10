#!/usr/bin/env bash
# Prepares a GitHub-hosted macOS runner for the test suite. Run before uv sync.
set -euo pipefail

# blasthttp publishes no macOS wheels, and its sdist expects a vendored OpenSSL it doesn't ship.
# Point the build at Homebrew's instead.
brew list openssl@3 > /dev/null 2>&1 || brew install openssl@3
echo "OPENSSL_DIR=$(brew --prefix openssl@3)" >> "$GITHUB_ENV"

# Linux routes all of 127.0.0.0/8 to the loopback interface, but macOS only configures 127.0.0.1.
# Add the other addresses the tests bind (see test_manager_scope_accuracy.py).
for ip in 127.0.0.33 127.0.0.77 127.0.0.88 127.0.0.99 127.0.0.111 127.0.0.222; do
    sudo ifconfig lo0 alias "$ip" up
done

"$(dirname "$0")/ci_workers.sh"
