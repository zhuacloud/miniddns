#!/usr/bin/env python3
"""§14.2/§14.3 event-driven integration test for miniddns (design §05, §06).

Drives the daemon with REAL rtnetlink events (a dummy/veth interface inside a private
user+network namespace) against the local self-signed TLS mock, so the path

    ip addr add/del ──► netlink ──► debounce ──► cycle ──► PATCH

is exercised end to end. The legacy integration.py only covers `--once`, boot failure,
429 and clock-guard paths; this file covers the event loop itself:

  * single address event  -> first write within 3 s (§01 responsiveness goal)
  * sliding debounce window and the 10 x debounce hard cap (§05.3)
  * noise on an excluded interface never starts a cycle, not even a layer-2-skipped
    one (asserted through the `netlink filtered ... noise=` debug counter) (v1.3 layer 1)
  * interface down        -> no-ip skip, zero requests, no record deletion (§14.3)
  * fallback timer        -> cycles without any event (§05.3)
  * IP unchanged          -> one discover GET per cycle and ZERO writes (§01, §14.4)
  * write memo            -> suppresses the redundant PATCH right after a write (§05.4.1)

It needs no root on the host: the script re-executes itself inside a private
user+pid+mount+net namespace (`unshare -rmpf --mount-proc --kill-child`; the daemon dies
with the namespace) and bind-mounts a private /etc/hosts there so that
api.cloudflare.com resolves to the mock server on 127.0.0.1:443. Hosts that confine
unprivileged user namespaces (Ubuntu 24.04's AppArmor policy, some CI runners) are
covered by an opt-in fallback, `MINIDDNS_NS_SUDO=1`, which runs the same namespace
through `sudo -n` and therefore executes the harness, the daemon and the mock as root.
Without a namespace or the `ip` tool it exits 77 (SKIP), which `make test` reports as a
skip, never as a pass; with `--strict` (CI, `make test-event`) that is a failure instead.

    python3 tests/event_harness.py [--binary PATH] [--debounce-ms N] [--strict]
    MINIDDNS_NS_SUDO=1 python3 tests/event_harness.py ...   # allow the sudo fallback
"""
import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time


HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from mock_server import MockServer, generate_certs  # noqa: E402

ZONE = "023e105f4ecef8ad9ca31a8372d0c353"
checks = 0
failures = []


class Skip(Exception):
    pass


def check(name, cond, detail=""):
    """Every line carries the measured values, so a log is evidence without a rerun."""
    global checks
    checks += 1
    if cond:
        print("  ok  %s%s" % (name, (" | " + detail) if detail else ""))
    else:
        failures.append("%s %s" % (name, detail))
        print(" FAIL %s %s" % (name, detail))


def sh(cmd):
    r = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if r.returncode != 0:
        raise RuntimeError("%s: %s" % (cmd, r.stdout.decode("latin1", "replace").strip()))


def req_lines(path):
    try:
        with open(path) as f:
            return [l for l in f.read().splitlines()
                    if l.startswith(("PATCH ", "POST ", "PUT ", "GET "))]
    except OSError:
        return []


def writes(path):
    return [l for l in req_lines(path) if not l.startswith("GET ")]


def gets(path):
    return [l for l in req_lines(path) if l.startswith("GET ")]


def body(line):
    parts = line.split(" ", 2)
    return parts[2] if len(parts) == 3 else ""


def wait_pred(pred, timeout, step=0.004):
    """Poll pred() every `step` seconds; return (monotonic time when it first held, value)."""
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        v = pred()
        if v:
            return time.monotonic(), v
        time.sleep(step)
    return None, pred()


def r3(x):
    return None if x is None else round(x, 3)


class Daemon:
    def __init__(self, work, binary):
        self.work = work
        self.binary = binary
        self.f = None
        self.p = None

    def log(self):
        try:
            with open(os.path.join(self.work, "daemon.log")) as f:
                return f.read()
        except OSError:
            return ""

    def conf(self, name, interval, debounce=1500, memo=0):
        conf = os.path.join(self.work, name)
        with open(conf, "w") as f:
            f.write("[core]\ninstance = event\ninterval_fallback = %d\ndebounce_ms = %d\n"
                    "write_memo_ms = %d\nca_bundle = %s\nlog_level = debug\nlock_file = %s\n\n"
                    "[detect]\nipv4_mode = iface\nipv6_mode = off\nallow_private_ipv4 = true\n"
                    "iface_include = lan0\n\n[provider]\nid = cf\nkind = cloudflare\n"
                    "zone_id = %s\ntoken_file = %s\n\n[record]\nprovider = cf\n"
                    "name = home.example.com\ntype = A\n"
                    % (interval, debounce, memo, os.path.join(self.work, "ca", "test-ca.pem"),
                       os.path.join(self.work, "event.lock"), ZONE,
                       os.path.join(self.work, "token")))
        os.chmod(conf, 0o644)
        return conf

    def start(self, conf):
        self.f = open(os.path.join(self.work, "daemon.log"), "w")
        self.p = subprocess.Popen([self.binary, "--foreground", "-c", conf],
                                  stdout=self.f, stderr=subprocess.STDOUT)
        return self.p

    def stop(self):
        rc = None
        if self.p is not None and self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
            try:
                rc = self.p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.p.kill()
                rc = "KILLED"
        elif self.p is not None:
            rc = "EXITED rc=%s" % self.p.returncode
        if self.f is not None:
            self.f.close()
        return rc


INNER_ENV = "MINIDDNS_NS_INNER"
WORK_ENV = "MINIDDNS_NS_WORK"
SUDO_ENV = "MINIDDNS_NS_SUDO"     # "1": allow the `sudo -n unshare` fallback (runs as root)
FORWARD_ENV = ("ASAN_OPTIONS", "UBSAN_OPTIONS", "LSAN_OPTIONS")
OUTER_NET_ENV = "MINIDDNS_NS_OUTER_NET"     # identity of the launcher's namespaces
OUTER_MNT_ENV = "MINIDDNS_NS_OUTER_MNT"
# `sudo` resets the environment and PID 1 ignores unhandled signals: the daemon is
# killed together with the namespace (--kill-child), not by a signal from the harness.
UNSHARE_FLAGS = ("--mount-proc", "--kill-child=SIGKILL")
WORK = None


def inside_namespace():
    return os.environ.get(INNER_ENV) == "1"


def ns_inode(kind):
    try:
        return os.readlink("/proc/self/ns/%s" % kind)
    except OSError:
        return ""


def namespace_is_private():
    """True only inside the namespace this module created. The harness creates
    interfaces, binds port 443 and replaces /etc/hosts; losing one unshare flag must
    never turn that into an operation on the host, so both the network and the mount
    namespace have to differ from the launcher's before anything else happens."""
    outer_net = os.environ.get(OUTER_NET_ENV)
    outer_mnt = os.environ.get(OUTER_MNT_ENV)
    return bool(outer_net and outer_mnt
                and ns_inode("net") not in ("", outer_net)
                and ns_inode("mnt") not in ("", outer_mnt))


def new_work_dir(prefix):
    """A fresh scratch directory per run; the inner (namespace) process reuses the one
    the outer process created because it is passed through the environment."""
    d = os.environ.get(WORK_ENV)
    return d if d else tempfile.mkdtemp(prefix=prefix)


def empty_dir(path):
    """True when `path` exists and holds nothing, i.e. the inner run never started."""
    try:
        return not os.listdir(path)
    except OSError:
        return False


def namespace_command():
    """(prefix, used_sudo): a command prefix that starts a program in a private
    pid+mount+net namespace. The user-namespace form is tried first; the root form
    through `sudo -n` only when MINIDDNS_NS_SUDO=1 opts in (it runs everything as root).

    A prefix is accepted only if it demonstrably yields a network AND a mount namespace
    different from the launcher's. This check runs before anything else is started
    inside (the wrapper binds /etc/hosts and brings `lo` up), so a prefix that lost a
    flag is never used, not even through sudo."""
    if not shutil.which("unshare") or not shutil.which("ip"):
        raise Skip("unshare/ip unavailable")
    # -n keeps interfaces and port 443 off the host, -m keeps /etc/hosts off it;
    # namespace_is_private() inside the namespace repeats both checks.
    candidates = [("unshare", "-rmpnf") + UNSHARE_FLAGS]
    if os.environ.get(SUDO_ENV) == "1":
        candidates.append(("sudo", "-n", "unshare", "-mpnf") + UNSHARE_FLAGS)
    else:
        candidates = candidates[:1]
    outer_net = ns_inode("net")
    outer_mnt = ns_inode("mnt")
    for prefix in candidates:
        try:
            probe = subprocess.run(list(prefix) + ["--", "sh", "-c",
                                                   "readlink /proc/self/ns/net; "
                                                   "readlink /proc/self/ns/mnt"],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   text=True)
        except OSError:
            continue
        got = probe.stdout.split()
        if probe.returncode == 0 and len(got) == 2 and got[0] not in ("", outer_net) \
                and got[1] not in ("", outer_mnt):
            return list(prefix), prefix[0] == "sudo"
    raise Skip("no private namespace available (unprivileged user namespaces are refused "
               "here and MINIDDNS_NS_SUDO=1 is not set)")


def run_in_namespace(script, argv, work, label, strict=False):
    """Run `python3 script argv` inside a private pid+mount+net namespace with a private
    /etc/hosts. Returns the inner exit code; 77 (SKIP) when the host cannot provide a
    namespace, or 1 in strict mode so that a gate never passes silently."""
    hosts = None
    try:
        prefix, _used_sudo = namespace_command()
        hosts = tempfile.NamedTemporaryFile("w", prefix="miniddns-hosts-", delete=False)
        hosts.write("127.0.0.1 localhost api.cloudflare.com api.ipify.org "
                    "ipv4.icanhazip.com ipv4.ident.me\n")
        hosts.close()
        os.chmod(hosts.name, 0o644)
        # `sudo` resets the environment, so every marker is set by `env` inside; the
        # sanitizer settings are forwarded because LeakSanitizer must stay active there.
        inner = ["env", "%s=1" % INNER_ENV, "%s=%s" % (WORK_ENV, work),
                 "%s=%s" % (OUTER_NET_ENV, ns_inode("net")),
                 "%s=%s" % (OUTER_MNT_ENV, ns_inode("mnt"))]
        inner += ["%s=%s" % (k, os.environ[k]) for k in FORWARD_ENV if os.environ.get(k)]
        inner += [sys.executable, os.path.abspath(script)] + list(argv)
        cmd = list(prefix) + ["--", "sh", "-c",
                              'ip link set lo up 2>/dev/null || true; '
                              'mount --bind "$1" /etc/hosts && shift && exec "$@"',
                              "_", hosts.name] + inner
        return subprocess.call(cmd)
    except Skip as e:
        print("%s: %s (%s)" % (label, "FAIL: strict mode" if strict else "SKIP", e))
        return 1 if strict else 77
    finally:
        if hosts is not None:
            try:
                os.unlink(hosts.name)
            except OSError:
                pass


def skip(args, why, label="event"):
    """Environment cannot provide what the test needs: SKIP (77) unless --strict."""
    print("%s: %s (%s)" % (label, "FAIL: strict mode" if args.strict else "SKIP", why))
    return 1 if args.strict else 77


def add_link(name):
    """A link type whose kernel module is already loaded: dummy, else veth, else bridge."""
    candidates = ("ip link add %s type dummy" % name,
                  "ip link add %s type veth peer name %s-peer" % (name, name),
                  "ip link add %s type bridge" % name)
    for cmd in candidates:
        r = subprocess.run(cmd, shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode == 0:
            return True
    return False


def main_inner(args):
    """Inside the namespace. The scratch directory is removed after a clean run; after
    a failure it is kept and named so the daemon log can be inspected (unless it never
    got as far as creating anything, in which case the outer process removes it)."""
    global WORK
    WORK = new_work_dir("miniddns-event-")
    rc = run_checks(args)
    if rc == 0:
        shutil.rmtree(WORK, ignore_errors=True)
    elif not empty_dir(WORK):
        print("event: work dir kept for inspection: %s" % WORK)
    return rc


def run_checks(args):
    if not namespace_is_private():
        print("event: FAIL refusing to run: the network or mount namespace is not private")
        return 1
    binary = os.path.abspath(args.binary)
    if not os.path.isfile(binary):
        print("event: FAIL binary missing: %s" % binary)
        return 1
    if os.geteuid() != 0:
        return skip(args, "not root inside the namespace")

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
        f.write("EVENT_TEST_TOKEN\n")
    os.chmod(os.path.join(WORK, "token"), 0o600)

    sh("ip link set lo up")
    if not add_link("lan0") or not add_link("lan1"):
        return skip(args, "cannot create a dummy/veth/bridge link in this kernel")
    sh("ip link set lan0 up")

    reqlog = os.path.join(WORK, "requests.log")
    statefile = os.path.join(WORK, "state.json")

    def set_state(d):
        with open(statefile, "w") as f:
            json.dump(d, f)

    set_state({"discover": [{"id": "rec123", "content": "9.9.9.9"}]})
    srv = MockServer(os.path.join(WORK, "certs"), statefile, reqlog, bind_port=443)
    srv.start()
    time.sleep(0.3)
    d = Daemon(WORK, binary)
    deb = args.debounce_ms
    hard_cap = 10 * deb / 1000.0

    try:
        conf = d.conf("event.conf", 0, deb)
        p = d.start(conf)
        t, _ = wait_pred(lambda: "cycle end" in d.log(), 5)
        check("boot cycle completes (no address -> skip, no request)",
              t is not None and not req_lines(reqlog) and "action=skip" in d.log(),
              "cycle_end=%s requests=%d alive=%s"
              % (t is not None, len(req_lines(reqlog)), p.poll() is None))

        # 1. single address event -> first write within 3 s
        t1 = time.monotonic()
        sh("ip addr add 192.168.50.1/24 dev lan0")
        tp, w = wait_pred(lambda: writes(reqlog) and writes(reqlog), 6)
        lat = (tp - t1) if tp else None
        check("single addr event -> first write <= 3 s", tp is not None and lat <= 3.0,
              "latency=%s s (debounce %d ms) write=%s" % (r3(lat), deb, body(w[-1]) if w else None))
        check("PATCH body carries the detected address",
              bool(w) and body(w[-1]) == '{"content":"192.168.50.1"}',
              body(w[-1]) if w else None)

        # 2. address on an excluded interface must not cause a cycle/write. Both
        #    layer-1 (the netlink filter drops the event before the debounce) and
        #    layer-2 (a cycle whose snapshot is unchanged is skipped) would hide it, so
        #    the debug counters are asserted as well: a layer-1 drop logs
        #    `netlink filtered ... noise=` and never arms a cycle, whereas a layer-2
        #    skip can only appear as `cycle skip reason=no_local_addr_change`.
        base = len(writes(reqlog))
        base_skips = d.log().count("cycle skip reason=no_local_addr_change")
        base_filtered = d.log().count("netlink filtered")
        sh("ip link set lan1 up")
        time.sleep(0.2)
        sh("ip addr add 172.16.99.1/24 dev lan1")
        time.sleep(4.0)
        txt = d.log()
        skips = txt.count("cycle skip reason=no_local_addr_change") - base_skips
        filtered = txt.count("netlink filtered") - base_filtered
        check("excluded interface (lan1) noise -> no write within 4 s",
              len(writes(reqlog)) == base, "writes_before=%d after=%d" % (base, len(writes(reqlog))))
        check("excluded interface noise is dropped by the netlink layer-1 filter",
              filtered >= 1 and skips == 0,
              "filtered_lines=%d layer2_skips=%d" % (filtered, skips))

        # 3. sliding window: two events 1 s apart -> exactly one cycle ~1 debounce later
        base = len(writes(reqlog))
        sh("ip addr add 10.1.1.1/24 dev lan0")
        time.sleep(1.0)
        sh("ip addr add 10.0.0.1/24 dev lan0")
        ta2 = time.monotonic()
        tp, w = wait_pred(lambda: (len(writes(reqlog)) > base) and writes(reqlog), 6)
        lat = (tp - ta2) if tp else None
        time.sleep(3.0)
        n = len(writes(reqlog)) - base
        rec = writes(reqlog)[-1] if writes(reqlog) else ""
        check("sliding window: 2 events 1 s apart -> 1 cycle ~%d ms after the last one" % deb,
              tp is not None and deb / 1000.0 - 0.2 <= lat <= deb / 1000.0 + 1.0 and n == 1
              and body(rec) == '{"content":"10.0.0.1"}',
              "latency_after_2nd=%s cycles=%d body=%s" % (r3(lat), n, body(rec)))
        check("deterministic choice: lowest address wins (§06.4)",
              body(rec) == '{"content":"10.0.0.1"}', body(rec))

        # 4. hard cap: events keep arriving faster than the debounce window closes
        #    -> a forced cycle at ~10 x debounce (15 s for the default 1.5 s)
        base = len(writes(reqlog))
        tc = time.monotonic()
        storm_step = max(0.05, min(0.5, deb / 3000.0))
        stop_at = tc + hard_cap + 5.0
        nxt = tc
        last = 250
        first_write = None
        while time.monotonic() < stop_at:
            if time.monotonic() >= nxt:
                sh("ip addr add 1.1.1.%d/32 dev lan0" % last)
                last -= 1
                nxt += storm_step
            if len(writes(reqlog)) > base and first_write is None:
                first_write = time.monotonic() - tc
            time.sleep(0.01)
        time.sleep(3.0)
        forced = writes(reqlog)[base:]
        check("hard cap: continuous events -> forced cycle by ~%.0f s (10 x debounce)" % hard_cap,
              first_write is not None and hard_cap - 1.0 <= first_write <= hard_cap + 2.0,
              "first_forced_write=%s s total_writes=%d" % (r3(first_write), len(forced)))

        # 5. interface down -> an event cycle really runs, finds no IP, skips with no
        #    request at all (the remote record is never deleted)
        base_w, base_g = len(writes(reqlog)), len(gets(reqlog))
        base_cycles = d.log().count("cycle start reason=event")
        base_skips = d.log().count("action=skip reason=no-ip")
        sh("ip link set lan0 down")
        time.sleep(4.0)
        txt = d.log()
        cycles_down = txt.count("cycle start reason=event") - base_cycles
        skips_down = txt.count("action=skip reason=no-ip") - base_skips
        check("iface down -> event cycle with no-ip skip, zero requests (no deletion)",
              len(writes(reqlog)) == base_w and len(gets(reqlog)) == base_g
              and cycles_down >= 1 and skips_down >= 1,
              "new_writes=%d new_gets=%d event_cycles=%d no_ip_skips=%d"
              % (len(writes(reqlog)) - base_w, len(gets(reqlog)) - base_g,
                 cycles_down, skips_down))
        tu = time.monotonic()
        sh("ip link set lan0 up")
        tp, w = wait_pred(lambda: (len(writes(reqlog)) > base_w) and writes(reqlog), 6)
        lat = (tp - tu) if tp else None
        check("iface up -> cycle and write <= 3 s", tp is not None and lat <= 3.0,
              "latency=%s body=%s" % (r3(lat), body(w[-1]) if w else None))
        rc = d.stop()
        check("SIGTERM -> exit 0", rc == 0, "rc=%s" % rc)

        # 6/7. fallback timer + core invariant (IP unchanged => zero writes)
        conf = d.conf("fallback.conf", 5, deb)
        current = [body(l) for l in writes(reqlog) if l.startswith("PATCH ")]
        selected = json.loads(current[-1])["content"] if current else "1.1.1.211"
        set_state({"discover": [{"id": "rec123", "content": selected}]})
        open(reqlog, "w").close()
        p = d.start(conf)
        time.sleep(21.0)
        reasons = {}
        for l in d.log().splitlines():
            m = re.search(r"cycle start reason=(\w+)", l)
            if m:
                reasons[m.group(1)] = reasons.get(m.group(1), 0) + 1
        n_get, n_wr = len(gets(reqlog)), len(writes(reqlog))
        # info-level lines: "start", "ca loaded", "netlink subscribed" once, then
        # exactly "cycle start" + "cycle end" per cycle (§10.3 noise control)
        info_lines = [l for l in d.log().splitlines() if l.endswith("level=info")]
        rc = d.stop()
        check("fallback timer 5 s: 3..5 timer cycles in 21 s (+boot)",
              reasons.get("timer", 0) in (3, 4, 5), "reasons=%s" % reasons)
        check("IP unchanged: one discover GET per cycle, ZERO writes (core invariant)",
              n_wr == 0 and n_get == sum(reasons.values()) and n_get >= 4,
              "cycles=%d gets=%d writes=%d" % (sum(reasons.values()), n_get, n_wr))
        check("steady state is quiet: only cycle start/end at info (§10.3)",
              len(info_lines) == 3 + 2 * sum(reasons.values()),
              "info_lines=%d cycles=%d" % (len(info_lines), sum(reasons.values())))
        check("SIGTERM -> exit 0 (fallback run)", rc == 0, "rc=%s" % rc)

        # 8. write memo: an extra event right after a successful PATCH -> no 2nd PATCH
        set_state({"discover": [{"id": "rec123", "content": "9.9.9.9"}]})
        open(reqlog, "w").close()
        conf = d.conf("memo.conf", 0, deb, memo=60000)
        p = d.start(conf)
        t, _ = wait_pred(lambda: writes(reqlog), 8)
        time.sleep(0.5)
        n1 = len(writes(reqlog))
        sh("ip addr add 203.0.113.77/32 dev lan0")     # new address, same selected IP
        time.sleep(4.0)
        n2 = len(writes(reqlog))
        txt = d.log()
        cycles = txt.count("cycle start")
        check("write memo: extra event right after a successful PATCH -> no 2nd PATCH",
              n1 == 1 and n2 == 1 and cycles == 2 and "reason=write_memo" in txt,
              "patches_before=%d after=%d cycles=%d memo_hit_logged=%s"
              % (n1, n2, cycles, "reason=write_memo" in txt))
        rc = d.stop()
        check("SIGTERM -> exit 0 (memo run)", rc == 0, "rc=%s" % rc)
    finally:
        try:
            d.stop()
        except Exception:
            pass
        srv.close()

    print("\nevent: %d checks, %d failures" % (checks, len(failures)))
    for f in failures:
        print("  FAIL:", f)
    return 1 if failures else 0


def main():
    ap = argparse.ArgumentParser(description="miniddns event-driven integration test")
    ap.add_argument("--binary", default=os.path.join(ROOT, "build", "miniddns"))
    ap.add_argument("--debounce-ms", type=int, default=1500)
    ap.add_argument("--strict", action="store_true",
                    help="a missing namespace or link type is a failure, not a SKIP (CI gate)")
    args = ap.parse_args()
    if args.debounce_ms < 100 or args.debounce_ms > 60000:
        print("event: FAIL debounce out of range")
        return 1
    if inside_namespace():
        return main_inner(args)
    work = new_work_dir("miniddns-event-")
    rc = run_in_namespace(os.path.abspath(__file__), sys.argv[1:], work, "event",
                          strict=args.strict)
    # A failing run keeps its scratch directory: that is where the daemon log the
    # failure message points at lives. Only a clean run is removed, and its leftovers
    # may need the same privilege when the opt-in sudo path ran as root. A SKIP leaves
    # the directory empty, so it is removed as well instead of littering /tmp.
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
