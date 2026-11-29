#!/bin/sh
# tests/run.sh — fixture generation + unit + integration (invoked by make test)
set -eu
cd "$(dirname "$0")"
MODE="${1:-NORMAL}"
mkdir -p tmp

if ! command -v openssl >/dev/null 2>&1; then
    echo "FATAL: openssl is required for test fixtures" >&2
    exit 1
fi

# Unit-test CA fixture (valid PEM, bad base64, and a whitelisted symlink)
openssl req -x509 -newkey rsa:2048 -nodes -keyout tmp/unit-ca.key \
    -out tmp/ca.pem -days 3650 -subj '/CN=miniddns Unit Test CA' >/dev/null 2>&1
printf '%s\n' '-----BEGIN CERTIFICATE-----' '!!!not-base64!!!' \
    '-----END CERTIFICATE-----' > tmp/bad.pem
mkdir -p ca
cp tmp/ca.pem ca/ca-certificates.crt
cp tmp/ca.pem ca/test-ca.pem
chmod 0644 ca/ca-certificates.crt ca/test-ca.pem
ln -sf test-ca.pem ca/test-ca-link.pem
cleanup() { rm -rf "$PWD/ca"; }
trap cleanup EXIT INT TERM

# Real-netlink event loop test (§05.3). It re-execs itself into a private
# pid+mount+net namespace; exit 77 means the environment cannot provide one and is
# reported as SKIP, never PASS. CI sets MINIDDNS_TEST_STRICT=1 so that a missing
# namespace fails the gate instead. The script runs under `set -e`: the exit status
# must be captured with `|| rc=$?`, otherwise a SKIP would abort `make test`.
# MINIDDNS_TEST_BINARY overrides the binary under test (default: the in-tree build).
event_test() {
    strict=""
    if [ "${MINIDDNS_TEST_STRICT:-0}" = "1" ]; then strict="--strict"; fi
    rc=0
    python3 event_harness.py --binary "${MINIDDNS_TEST_BINARY:-../build/miniddns}" \
        ${strict} || rc=$?
    # 77 is the harness' SKIP (it prints the reason itself); without --strict it is not
    # a failure, otherwise the exit code is propagated unchanged.
    if [ "$rc" -eq 77 ] && [ -z "$strict" ]; then
        return 0
    fi
    return "$rc"
}

if [ "$MODE" = "ASAN" ]; then
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:verify_asan_link_order=0 \
    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
        ./build/unit
    # integration.py also sets verify_asan_link_order=0 for its subprocesses;
    # this keeps provider/TLS paths under ASan instead of skipping them.
    ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:verify_asan_link_order=0 \
    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
        python3 integration.py
    # No LD_PRELOAD here, so LeakSanitizer stays on for the whole daemon lifecycle.
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
        event_test
else
    ./build/unit
    python3 integration.py
    event_test
fi
