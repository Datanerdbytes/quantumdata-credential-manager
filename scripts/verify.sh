#!/usr/bin/env bash
# Full local verification: format, lints, tests, then a smoke run of the real
# release binary. The smoke run exercises configuration loading, the
# QUANTUMDATA_MASTER_KEY path, database creation with encryption marker and
# file permissions, and a clean nonzero exit — without touching the macOS
# Keychain and without launching the TUI.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> cargo fmt --check"
cargo fmt --check

echo "==> cargo clippy"
cargo clippy --all-targets -- -D warnings

echo "==> cargo test"
cargo test --quiet

echo "==> cargo build --release"
cargo build --release --quiet

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
key="MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="   # base64 of 32 bytes

if [ ! -t 0 ]; then
    # Headless (CI, piped shells): run to the terminal boundary. The app must
    # load the key, create and encrypt the database, then fail cleanly only
    # because no terminal is available.
    echo "==> smoke run (headless): expecting a clean failure at the TTY boundary"
    out_file="$work/output.txt"
    NOTION_DATA_SOURCE_ID=verify-smoke \
    QUANTUMDATA_MASTER_KEY="$key" \
    DB_PATH="$work/credentials.db" \
    target/release/api-manager </dev/null >"$out_file" 2>&1 &
    app_pid=$!

    # Watchdog: the process must exit on its own; a TUI that lingers means a
    # terminal sneaked in and we must not hang.
    exited=false
    for _ in $(seq 1 20); do
        # The substitution must not fail under pipefail when ps reports the
        # process as already gone — an empty state means "exited".
        state="$(ps -o stat= -p "$app_pid" 2>/dev/null | tr -d ' ' || true)"
        if [ -z "$state" ] || [[ "$state" == *Z* ]]; then
            exited=true
            break
        fi
        sleep 0.5
    done
    if [ "$exited" = false ]; then
        kill -9 "$app_pid" 2>/dev/null || true
        echo "✗ the TUI launched unexpectedly; expected a headless failure" >&2
        exit 1
    fi

    rc=0
    wait "$app_pid" || rc=$?
    if [ "$rc" -eq 0 ]; then
        echo "✗ the binary exited 0; expected a failure at the terminal boundary" >&2
        exit 1
    fi

    [ -f "$work/credentials.db" ] || { echo "✗ database was not created" >&2; exit 1; }
    marker="$(sqlite3 "$work/credentials.db" "SELECT value FROM meta WHERE key='encryption';")"
    [ "$marker" = "v1" ] || { echo "✗ encryption marker missing (got '$marker')" >&2; exit 1; }
    mode="$(stat -f '%Lp' "$work/credentials.db" 2>/dev/null || stat -c '%a' "$work/credentials.db")"
    [ "$mode" = "600" ] || { echo "✗ database permissions are $mode, expected 600" >&2; exit 1; }

    echo "✓ smoke run: key loaded, database created encrypted (marker v1, mode 600), clean failure without a TTY"
else
    # Interactive terminal: never launch the TUI from a script. The database
    # is opened BEFORE terminal setup, so pointing DB_PATH into a missing
    # directory stops the run at the storage layer, deterministically.
    echo "==> smoke run (interactive): expecting a clean database-layer failure"
    out="$(NOTION_DATA_SOURCE_ID=verify-smoke \
           QUANTUMDATA_MASTER_KEY="$key" \
           DB_PATH="$work/missing/credentials.db" \
           target/release/api-manager 2>&1 || true)"
    case "$out" in
        *"Failed to open SQLite database"*)
            echo "✓ smoke run: configuration and master key loaded; storage layer reachable" ;;
        *)
            echo "✗ unexpected behavior: $out" >&2
            exit 1 ;;
    esac
fi

echo "All checks passed."
