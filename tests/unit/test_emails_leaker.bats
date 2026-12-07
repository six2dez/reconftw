#!/usr/bin/env bats
#
# The optional leaker step of emails(): EMAILS_LEAKER=true runs leaker after
# LeakSearch, keeps its records in osint/leaker.jsonl and adds its plaintext
# credentials to osint/passwords.txt as identifier:password.

setup() {
    export SCRIPTPATH="$(cd "$BATS_TEST_DIRNAME/../.." && pwd)"
    TEST_DIR=$(mktemp -d)
    export domain="example.com" dir="$TEST_DIR/example.com"
    export called_fn_dir="$dir/.called_fn" LOGFILE="$TEST_DIR/run.log"
    export tools="$TEST_DIR/tools" CALLS="$TEST_DIR/calls" FIXTURE="$TEST_DIR/leaker.jsonl"
    mkdir -p "$called_fn_dir" "$TEST_DIR/bin" "$tools/LeakSearch/venv/bin"
    : >"$CALLS"
    cd "$dir"

    # Field names as leaker writes them with -j. The third record has no plaintext.
    cat >"$FIXTURE" <<'EOF'
{"source":"proxynova","target":"example.com","email":"jane@example.com","password":"Summer2024!"}
{"source":"dehashed","target":"example.com","username":"jdoe","password":"hunter2","database":"Collection1"}
{"source":"dehashed","target":"example.com","email":"hash.only@example.com","hash":"5f4dcc3b5aa765d61d8327deb882cf99"}
EOF

    # CI installs no recon tools, so they are stubs.
    stub "$TEST_DIR/bin/anew" <<'MOCK'
#!/usr/bin/env bash
[[ "${1:-}" == "-q" ]] && shift
touch "$1"
while IFS= read -r line; do
    grep -Fxq -- "$line" "$1" || printf '%s\n' "$line" >>"$1"
done
MOCK
    # LeakSearch writes a two-column table to the file given with -o.
    stub "$tools/LeakSearch/venv/bin/python3" <<'MOCK'
#!/usr/bin/env bash
printf 'leaksearch %s\n' "$*" >>"$CALLS"
while (($# > 1)); do
    [[ "$1" == "-o" ]] && out="$2"
    shift
done
printf '%s\n' 'old@example.com    leaksearch-pass' >"$out"
MOCK
    # Like the real leaker: results go to the -o file, as JSON lines only with -j.
    stub "$TEST_DIR/bin/leaker" <<'MOCK'
#!/usr/bin/env bash
printf 'leaker %s\n' "$*" >>"$CALLS"
out="" json=false
while (($#)); do
    case "$1" in
        -o) out="$2" ;;
        -j) json=true ;;
    esac
    shift
done
if [[ "$json" == true ]]; then
    cat "$FIXTURE" >"$out"
else
    printf '%s\n' 'email:jane@example.com, password:Summer2024!' >"$out"
fi
MOCK
    # run_command prefixes every tool with "proxychains4 -q" when PROXYCHAINS=true.
    stub "$TEST_DIR/bin/proxychains4" <<'MOCK'
#!/usr/bin/env bash
shift
exec "$@"
MOCK

    export PATH="$TEST_DIR/bin:$PATH"
    source "$SCRIPTPATH/reconftw.sh" --source-only
    # Stub the lifecycle only; _print_msg, run_command, jq and the module stay real.
    start_func() { :; }
    end_func() {
        printf '%s\n' "${3:-OK}" >"$TEST_DIR/badge"
        touch "$called_fn_dir/.$2"
    }
    skip_notification() { :; }
    export EMAILS=true OSINT=true DIFF=false DRY_RUN=false EMAILS_LEAKER=true
    export PROXYCHAINS=false ADAPTIVE_RATE_LIMIT=false DEBUG_LOG=""
    unset LEAKER_SOURCES HTTPS_PROXY https_proxy PROXYCHAINS_BIN PROXYCHAINS_CONF
}

teardown() {
    cd /
    rm -rf "$TEST_DIR"
}

# stub <path>: install stdin as an executable.
stub() {
    cat >"$1"
    chmod +x "$1"
}

# Number of times a tool was called. A count, because errexit ignores a negated
# command: "! grep" in the middle of a test can never fail it.
calls_to() {
    grep -c "^$1 " "$CALLS" || true
}

@test "EMAILS_LEAKER=true runs leaker after LeakSearch and publishes its records and credentials" {
    run emails

    [ "$status" -eq 0 ]
    [ "$(calls_to leaksearch)" -eq 1 ]
    grep -q '^leaker domain example.com ' "$CALLS"
    [ "$(wc -l <osint/leaker.jsonl)" -eq 3 ]
    [ "$(cat osint/passwords.txt)" = $'old@example.com    leaksearch-pass\njane@example.com:Summer2024!\njdoe:hunter2' ]
    [ -f "$called_fn_dir/.emails" ]
}

@test "LEAKER_SOURCES is passed to leaker as its source list" {
    export LEAKER_SOURCES=hudsonrock

    run emails

    [ "$status" -eq 0 ]
    grep -Eq '^leaker .* -s hudsonrock( |$)' "$CALLS"
}

@test "dry-run does not execute leaker" {
    export DRY_RUN=true

    run emails

    [ "$status" -eq 0 ]
    [ "$(calls_to leaker)" -eq 0 ]
    [ ! -e osint/leaker.jsonl ]
}

@test "with PROXYCHAINS=true leaker runs only when HTTPS_PROXY is set" {
    export PROXYCHAINS=true

    run emails

    [ "$status" -eq 0 ]
    [ "$(calls_to leaker)" -eq 0 ]
    [ "$(cat "$TEST_DIR/badge")" = WARN ]
    # _print_msg marks a function as skipped when a warning contains that word.
    [ ! -e "$called_fn_dir/.skip_emails" ]

    export HTTPS_PROXY=http://127.0.0.1:8080 DIFF=true

    run emails

    [ "$status" -eq 0 ]
    [ "$(calls_to leaker)" -eq 1 ]
    [ "$(cat "$TEST_DIR/badge")" = OK ]
}
