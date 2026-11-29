#!/usr/bin/env python3
"""§14.4 acceptance soak for miniddns: steady state PLUS real address changes.

`make soak` (scripts/soak.py) is a short glibc smoke test in which the address never
changes. This script is the §14.4 acceptance run and proves what the smoke test cannot:

  * with `interval_fallback` cycles and an unchanged address, every cycle is exactly one
    discover GET and two info log lines, and there are ZERO writes (§01, §10.3, §14.4);
  * N scheduled `ip addr add/del` changes on a private interface produce EXACTLY N
    writes, each with the expected content and within the responsiveness budget
    (§01: first request <= 3 s after the change);
  * memory does not grow (§14.4: RSS variation < 64 KiB) and the §14.5 gates hold;
  * it is run once with `write_memo_ms=0` and once with `=60000` (§14.4 memo special):
    the memo is a fixed per-record table, so neither configuration may grow.

Like tests/event_harness.py it re-execs into a private pid+mount+net namespace (exit
77 = SKIP when the host cannot provide one, a failure with `--strict`; the opt-in
sudo fallback needs MINIDDNS_NS_SUDO=1), so static musl builds are covered too. The
provider stand-in is stateful: discover returns the content of the last successful
write, exactly like a real provider. Fewer address changes than requested is a failure:
the run must not pass with the write assertions left empty.

    make soak-accept                                        # 1 h per memo configuration
    make soak-accept SOAK_ACCEPT_SECONDS=86400              # 24 h per memo configuration (~48 h)
    python3 scripts/soak_event.py --seconds 180 --interval 10   # quick check

CPU figures measured here are against the local mock (RSA handshake on loopback); the
production budget is documented in design.md §14.5 and is not reproduced by this run.
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tests"))
sys.path.insert(0, HERE)
from mock_server import MockServer, generate_certs  # noqa: E402
from event_harness import (  # noqa: E402
    SUDO_ENV, add_link, empty_dir, inside_namespace, namespace_is_private, new_work_dir,
    req_lines, run_in_namespace, sh, skip,
)
from soak import (  # noqa: E402
    LIMITS, detect_libc, proc_cpu_seconds, proc_stack_rss_kib, proc_status_kib,
)

ZONE = "023e105f4ecef8ad9ca31a8372d0c353"
WORK = None
BASE_IP = "192.168.50.1"      # always present on the watched interface
LOW_IP = "1.1.1.%d"           # sorts before BASE_IP, so adding it changes the selection


class StatefulMock(MockServer):
    """Provider stand-in: discover returns the content of the last successful write."""

    def __init__(self, *args, initial=BASE_IP, **kw):
        MockServer.__init__(self, *args, **kw)
        self.current = initial

    @staticmethod
    def _json(s, obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        head = ("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                "Connection: close\r\nContent-Length: %d\r\n\r\n" % len(raw)).encode()
        try:
            s.sendall(head + raw)
        except OSError:
            pass

    def _respond(self, s, method, path, body):
        if "/client/v4/zones/" not in path:
            return MockServer._respond(self, s, method, path, body)
        if method in ("PATCH", "POST"):
            m = re.search(r'"content"\s*:\s*"([0-9A-Fa-f:.]+)"', body)
            if m:
                self.current = m.group(1)
            self._json(s, {"success": True, "errors": [],
                           "result": {"id": "rec123", "content": self.current}})
            return
        self._json(s, {"success": True, "errors": [],
                       "result": [{"id": "rec123", "content": self.current}]})


def writes(path):
    return [l for l in req_lines(path) if not l.startswith("GET ")]


def gets(path):
    return [l for l in req_lines(path) if l.startswith("GET ")]


def body(line):
    parts = line.split(" ", 2)
    return parts[2] if len(parts) == 3 else ""


def main_inner(args):
    """Inside the namespace; the scratch directory goes after a clean run and is kept
    (and named) after a failure."""
    global WORK
    WORK = new_work_dir("miniddns-soak-event-")
    rc = run_soak(args)
    if rc == 0:
        shutil.rmtree(WORK, ignore_errors=True)
    elif not empty_dir(WORK):
        print("soak-event: work dir kept for inspection: %s" % WORK)
    return rc


def run_soak(args):
    if not namespace_is_private():
        print("soak-event: FAIL refusing to run: the network or mount namespace is not private")
        return 1
    binary = os.path.abspath(args.binary)
    if not os.path.isfile(binary):
        print("soak-event: FAIL binary missing: %s" % binary)
        return 1
    if os.geteuid() != 0:
        return skip(args, "not root inside the namespace", "soak-event")

    for d in ("bin", "ca", "certs"):
        os.makedirs(os.path.join(WORK, d))
    shutil.copy(binary, os.path.join(WORK, "bin", "miniddns"))
    os.chmod(os.path.join(WORK, "bin", "miniddns"), 0o755)
    binary = os.path.join(WORK, "bin", "miniddns")
    ca = generate_certs(os.path.join(WORK, "certs"))
    for name in ("test-ca.pem", "ca-certificates.crt"):
        shutil.copy(ca, os.path.join(WORK, "ca", name))
        os.chmod(os.path.join(WORK, "ca", name), 0o644)
    with open(os.path.join(WORK, "token"), "w") as f:
        f.write("SOAK_EVENT_TOKEN\n")
    os.chmod(os.path.join(WORK, "token"), 0o600)

    sh("ip link set lo up")
    if not add_link("lan0"):
        return skip(args, "cannot create a dummy/veth/bridge link in this kernel", "soak-event")
    sh("ip link set lan0 up")
    sh("ip addr add %s/24 dev lan0" % BASE_IP)

    libc = detect_libc(binary)
    lim = LIMITS[libc]
    debounce = args.debounce_ms
    interval = args.interval
    changes = args.changes
    # two timer cycles of untouched steady state before the first and after the last change
    settle = max(2 * interval, 10)
    requested_changes = changes
    if changes > 0:
        first = settle + debounce / 1000.0 + 2.0
        last = args.seconds - settle
        while changes > 1 and last - first < changes * (interval + debounce / 1000.0 + 2.0):
            changes -= 1
        if last - first <= 0:
            changes = 0
    slots = []
    if changes > 0:
        span = last - first
        slots = [first + span * i / float(changes) for i in range(changes)]

    reqlog = os.path.join(WORK, "requests.log")
    statefile = os.path.join(WORK, "state.json")
    with open(statefile, "w") as f:
        f.write("{}")
    srv = StatefulMock(os.path.join(WORK, "certs"), statefile, reqlog, bind_port=443)
    srv.start()
    time.sleep(0.3)

    conf = os.path.join(WORK, "soak-event.conf")
    with open(conf, "w") as f:
        f.write("[core]\ninstance = soak-event\ninterval_fallback = %d\ndebounce_ms = %d\n"
                "write_memo_ms = %d\nca_bundle = %s\nlog_level = info\nlock_file = %s\n\n"
                "[detect]\nipv4_mode = iface\nipv6_mode = off\nallow_private_ipv4 = true\n"
                "iface_include = lan0\n\n[provider]\nid = cf\nkind = cloudflare\nzone_id = %s\n"
                "token_file = %s\n\n[record]\nprovider = cf\nname = home.example.com\ntype = A\n"
                % (interval, debounce, args.memo_ms, os.path.join(WORK, "ca", "test-ca.pem"),
                   os.path.join(WORK, "soak-event.lock"), ZONE, os.path.join(WORK, "token")))
    os.chmod(conf, 0o644)

    problems = []
    logf = open(os.path.join(WORK, "daemon.log"), "w")
    p = subprocess.Popen([binary, "--foreground", "-c", conf], stdout=logf,
                         stderr=subprocess.STDOUT)

    def log_text():
        if not logf.closed:
            logf.flush()
        try:
            with open(os.path.join(WORK, "daemon.log")) as f:
                return f.read()
        except OSError:
            return ""

    t0 = time.monotonic()
    deadline = t0 + args.seconds
    samples = []            # (elapsed_seconds, status dict)
    next_sample = t0 + 1.0
    latencies = []
    expected_bodies = []
    next_slot = 0
    boot_done = False
    exited_early = None

    def housekeeping(now):
        """Memory sampling shared by every waiting loop."""
        nonlocal next_sample
        if now >= next_sample:
            samples.append((now - t0, proc_status_kib(p.pid)))
            next_sample += args.sample

    while time.monotonic() < deadline:
        now = time.monotonic()
        if p.poll() is not None:
            exited_early = p.returncode
            break
        if not boot_done and "cycle end" in log_text():
            boot_done = True
            if writes(reqlog):
                problems.append("boot cycle wrote although remote and local IP match")
        if next_slot < len(slots) and now - t0 >= slots[next_slot]:
            i = next_slot
            next_slot += 1
            if i % 2 == 0:
                ip = LOW_IP % (200 - i)
                sh("ip addr add %s/32 dev lan0" % ip)
                want = ip
            else:
                ip = LOW_IP % (200 - (i - 1))
                sh("ip addr del %s/32 dev lan0" % ip)
                want = BASE_IP
            expected_bodies.append('{"content":"%s"}' % want)
            before = len(writes(reqlog))
            t_change = time.monotonic()
            while time.monotonic() - t_change < debounce / 1000.0 + 5.0:
                housekeeping(time.monotonic())
                if len(writes(reqlog)) > before:
                    latencies.append(time.monotonic() - t_change)
                    break
                time.sleep(0.02)
            else:
                latencies.append(None)
                problems.append("change %d (%s) produced no write" % (i, want))
                if p.poll() is not None:
                    exited_early = p.returncode
                    break
            time.sleep(0.5)
        housekeeping(now)
        time.sleep(0.1)

    stack = proc_stack_rss_kib(p.pid)
    cpu = proc_cpu_seconds(p.pid)
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)
    try:
        rc = p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill()
        rc = "KILLED"
    logf.close()
    srv.close()
    if rc != 0:
        problems.append("daemon did not exit 0 on SIGTERM (rc=%s)" % rc)
    if exited_early is not None:
        problems.append("daemon exited early rc=%s" % exited_early)

    text = log_text()
    lines = text.splitlines()
    cycles = sum(1 for l in lines if "cycle start" in l)
    reasons = {}
    for l in lines:
        m = re.search(r"cycle start reason=(\w+)", l)
        if m:
            reasons[m.group(1)] = reasons.get(m.group(1), 0) + 1
    info_lines = sum(1 for l in lines if l.endswith("level=info"))
    n_get, n_wr = len(gets(reqlog)), len(writes(reqlog))
    got_bodies = [body(l) for l in writes(reqlog)]

    # ---- assertions (§14.4) ----
    expected_timer = args.seconds // interval
    if changes < requested_changes:
        problems.append("only %d of %d requested address changes fit into %d s; use a longer "
                        "--seconds or a smaller --interval so the write assertions are real"
                        % (changes, requested_changes, args.seconds))
    if abs(reasons.get("timer", 0) - expected_timer) > changes + 2:
        problems.append("timer cycles=%d, expected about %d" % (reasons.get("timer", 0), expected_timer))
    if n_wr != len(expected_bodies):
        problems.append("writes=%d but exactly %d address changes were made" % (n_wr, len(expected_bodies)))
    if got_bodies != expected_bodies:
        problems.append("unexpected write bodies: got=%s expected=%s" % (got_bodies, expected_bodies))
    bad = [x for x in latencies if x is None or x > 3.0]
    if bad:
        problems.append("%d change(s) were not answered within 3 s" % len(bad))
    # One discover GET per cycle, except for memo hits: within write_memo_ms after a
    # successful write the cycle is answered from the memo table without any request
    # (§05.4.1), so only the memo=0 run has to be exactly one-to-one.
    skipped_by_memo = cycles - n_get
    if cycles == 0 or skipped_by_memo < 0:
        problems.append("discover GETs=%d exceed cycles=%d" % (n_get, cycles))
    elif args.memo_ms == 0 and skipped_by_memo != 0:
        problems.append("discover GETs=%d do not match cycles=%d one-to-one" % (n_get, cycles))
    elif args.memo_ms > 0 and skipped_by_memo > len(expected_bodies) * (args.memo_ms // 1000 // interval + 2):
        problems.append("%d cycles without discover GET is more than the memo window can explain"
                        % skipped_by_memo)
    # info-level lines: "start", "ca loaded", "netlink subscribed", "stop signal" once;
    # then exactly "cycle start" + "cycle end" per cycle (§10.3) plus one
    # "action=update" per write. Anything else is noise (§10.3).
    extra_info = [l for l in lines if l.endswith("level=info")
                  and "cycle start" not in l and "cycle end" not in l
                  and "action=update" not in l and "stop signal=" not in l]
    if info_lines != 4 + 2 * cycles + n_wr or len(extra_info) != 3:
        problems.append("info-level log lines=%d, expected 4 + 2 x %d cycles + %d writes; "
                        "unexpected: %s" % (info_lines, cycles, n_wr, extra_info[3:6]))

    warm = [s for (e, s) in samples if e >= settle and s]
    anon = [s.get("RssAnon", 0) for s in warm if s.get("RssAnon")]
    last = samples[-1][1] if samples else {}
    anon_growth = (max(anon) - min(anon)) if len(anon) >= 2 else 0
    if anon_growth >= 64:      # §14.4: the variation must stay below 64 KiB
        problems.append("RssAnon varied by %d KiB after warm-up (limit < 64 KiB)" % anon_growth)
    if last.get("VmRSS", 0) > lim["rss"]:
        problems.append("VmRSS %d KiB exceeds %d KiB (%s)" % (last["VmRSS"], lim["rss"], libc))
    if last.get("RssAnon", 0) > lim["anon"]:
        problems.append("RssAnon %d KiB exceeds %d KiB (%s)" % (last["RssAnon"], lim["anon"], libc))
    peak = max([s.get("VmHWM", 0) for (_, s) in samples if s] or [0])
    if peak > lim["peak"]:
        problems.append("VmHWM %d KiB exceeds %d KiB (%s)" % (peak, lim["peak"], libc))
    vmpeak = max([s.get("VmPeak", 0) for (_, s) in samples if s] or [0])
    if vmpeak > lim["vmpeak"]:
        problems.append("VmPeak %d KiB exceeds %d KiB (%s)" % (vmpeak, lim["vmpeak"], libc))
    if stack > lim["stack"]:
        problems.append("stack Rss %d KiB exceeds %d KiB (%s)" % (stack, lim["stack"], libc))
    if lim["cpu"] > 0:
        # §14.5: the gate is per cycle, not per second of wall clock. A cycle against the
        # local mock costs ~5-10 ms (loopback RSA handshake), so 100 ms per cycle leaves
        # an order of magnitude of headroom while still catching a leak-like or O(n^2)
        # regression that a `seconds x 1.5/60` form could not see on a 1 h run (it would
        # allow 90 s of CPU there).
        cpu_budget = 2.0 + cycles * 0.100
        if cpu > cpu_budget:
            problems.append("CPU %.3fs exceeds %.1fs (%d cycles x 100 ms + 2 s)"
                            % (cpu, cpu_budget, cycles))
    else:
        cpu_budget = 0.0

    per_cycle_ms = (cpu * 1000.0 / cycles) if cycles else 0.0
    print("soak-event: libc=%s seconds=%d interval=%d memo_ms=%d cycles=%d timer_cycles=%d "
          "gets=%d writes=%d changes=%d max_latency=%s rss=%dKiB anon=%dKiB anon_spread=%dKiB "
          "peak=%dKiB vmpeak=%dKiB stack=%dKiB cpu=%.3fs cpu_per_cycle=%.2fms "
          "cpu_budget=%.1fs"
          % (libc, args.seconds, interval, args.memo_ms, cycles, reasons.get("timer", 0),
             n_get, n_wr, len(expected_bodies),
             ("%.3fs" % max([x for x in latencies if x])) if any(x is not None for x in latencies) else "n/a",
             last.get("VmRSS", 0), last.get("RssAnon", 0), anon_growth, peak, vmpeak, stack,
             cpu, per_cycle_ms, cpu_budget))
    if problems:
        for pr in problems:
            print("soak-event: ERROR: %s" % pr, file=sys.stderr)
        return 1
    print("soak-event: OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="miniddns §14.4 acceptance soak")
    ap.add_argument("--seconds", type=int, default=3600)
    ap.add_argument("--interval", type=int, default=60)
    ap.add_argument("--debounce-ms", type=int, default=1500)
    ap.add_argument("--memo-ms", type=int, default=60000)
    ap.add_argument("--changes", type=int, default=6)
    ap.add_argument("--sample", type=float, default=1.0)
    ap.add_argument("--binary", default=os.path.join(ROOT, "build", "miniddns"))
    ap.add_argument("--strict", action="store_true",
                    help="a missing namespace or link type is a failure, not a SKIP")
    args = ap.parse_args()
    if args.seconds < 30 or args.interval < 1:
        print("soak-event: FAIL seconds must be >= 30 and interval >= 1")
        return 1
    if not (100 <= args.debounce_ms <= 60000):
        print("soak-event: FAIL debounce_ms out of range")
        return 1
    if args.changes < 0:
        print("soak-event: FAIL changes must be >= 0")
        return 1
    if inside_namespace():
        return main_inner(args)
    work = new_work_dir("miniddns-soak-event-")
    rc = run_in_namespace(os.path.abspath(__file__), sys.argv[1:], work, "soak-event",
                          strict=args.strict)
    # Keep the scratch directory of a failed run: it holds the daemon log the failure
    # message points at. Only a clean run is removed, and its leftovers may need the
    # same privilege when the opt-in sudo path ran as root. A SKIP leaves the directory
    # empty, so it is removed as well instead of littering /tmp.
    if rc == 0:
        shutil.rmtree(work, ignore_errors=True)
        if os.path.isdir(work) and os.environ.get(SUDO_ENV) == "1":
            subprocess.run(["sudo", "-n", "rm", "-rf", work], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
    elif empty_dir(work):
        shutil.rmtree(work, ignore_errors=True)
    return rc


if __name__ == "__main__":
    sys.exit(main())
