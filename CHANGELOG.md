# Changelog

本文件记录 **规格**（`docs/design.md`）与**代码**的变更。规格变更单独成节，因为 §04 规定"未知 key = 硬错误"，任何新增/删除配置项都是破坏性变更。

格式参照 Keep a Changelog；版本号遵循语义化版本的思路：破坏性规格变更 → minor+（v1.x），澄清/勘误 → patch。

---

## [Unreleased]

### Added

- detect: `[detect].ipv6_warmup = off|echo` and `[detect].ipv6_echo_url` (spec v1.3.4, §06.3.1). Some upstream gateways (CPE IPv6 firewall, ND proxy, NAT66) only forward inbound traffic to an address they have already seen outbound traffic from. An address the kernel never selects as a source — a SLAAC address on an interface whose DHCPv6 `/128` wins source selection — is therefore unreachable from outside while routing outbound perfectly, and the gateway returns no ICMPv6 error, so it reads like a routing fault. With `echo`, the first cycle that publishes a changed IPv6 address issues one `GET` to `ipv6_echo_url` with the socket bound to that address, **before** the DNS write, so the binding exists by the time the record changes. Best effort: a failing endpoint logs `warmup_failed` and the update still proceeds; a body that differs from the candidate logs `warmup_source_mismatch` (NAT66/NPTv6). Default `off`, so existing deployments are unchanged. Measured on a Raspberry Pi 5 behind such a CPE: the SLAAC address went from 0/3 to 3/3 on inbound TCP after one warm-up.


<!-- generated-release-sections -->

## [0.0.1-rc6] - 2026-12-01

**Full Changelog**: https://github.com/zhuacloud/miniddns/compare/0.0.1-rc5...0.0.1-rc6

### Added

- feat(detect): warm up the upstream binding after an IPv6 change (64b3bd1)

### Documentation

- docs: archive the 0.0.1-rc5 change detail out of [Unreleased] (9ae9801)


## [0.0.1-rc5] - 2026-12-01

**Full Changelog**: https://github.com/zhuacloud/miniddns/compare/0.0.1-rc4...0.0.1-rc5

### Fixed

- fix: correct the event loop, netlink walk, lock file and Retry-After handling (def7e05)

### Documentation

- docs: specification v1.3.2 and v1.3.3 with the acceptance evidence (8c2d78b)
- docs: record rc4 production verification of the v1.3.1 netlink fix (74eaa4e)

### Internal

- ci: enforce -Werror and run the namespace and musl-artifact gates (ced93eb)
- test: add real-netlink event tests, the section 14.4 soak and the resource gates (e81974a)


## [0.0.1-rc5] — curated summary

> Hand-written detail for the changes that the generated section above lists as
> commits. Same convention as the `0.0.1-rc1 … rc4` block further down: `[Unreleased]`
> only lists what no tag contains yet.

### Fixed

- daemon: service timers (debounce deadline and hard cap, retry, fallback) before draining the netlink socket. A sustained event storm could previously keep the loop busy and starve all three.
- daemon: refuse a symlink at the lock file path with `lock_symlink_rejected` (`O_NOFOLLOW`; measured on Linux 6.12 for dangling and regular targets alike).
- daemon: a SIGHUP, a re-armed timerfd and the "no local address change" skip no longer bypass the timer and netlink branches of the event-loop wake-up.
- netlink: the message walk stops explicitly on a final message whose aligned length exceeds the remaining bytes. The remainder is unsigned (clang `-Wsign-compare`); only the intermediate revision that kept `NLMSG_NEXT()` with an unsigned remainder wrapped around and read past the datagram into stale buffer content (the released `int` form stopped safely). The unit test fails on that intermediate form.
- daemon: a `POLLERR` on the netlink socket no longer exits the process. The kernel sets `sk_err=ENOBUFS` and wakes the poller when the receive queue overflows, so the socket is drained as usual and the `ENOBUFS` path clears the pending window and resyncs from a full dump (design §05.2). Previously that branch was unreachable and a real overflow terminated the daemon with exit 1.
- scheduler: a `Retry-After` HTTP-date must be a complete date in `GMT`/`UTC`: the obsolete two-digit year, trailing garbage, a trailing zone offset (`GMT+0200`) and a day the month does not have (`31 Jun`, `29 Feb` in a common year) fall back to the backoff sequence instead of silently shifting the retry, while the epoch and a leap-year `29 Feb` are honoured (design §05.5).
- build: `make soak` creates the CA snapshot when it is missing (`make ca-refresh`) instead of failing on a clean checkout, and refuses a non-default `SOAK_BINARY`, which would ignore the LD_PRELOAD mock and let the daemon talk to the real providers. `make soak-accept` takes `SOAK_ACCEPT_INTERVAL` (a 150 s run needs 10 s cycles to fit six address changes) and no soak target builds an unused `redirect.so` any more.
- build: `make soak`, `soak-musl`, `soak-accept` and `test-event` build the in-tree binary only when `SOAK_BINARY` is the default; with an explicit `SOAK_BINARY` (a dist artifact) they used to depend on `all`, which recompiled `build/` with dynamic flags right after a static `make dist` and silently replaced that binary.
- build: fix the two `-Wsign-compare` warnings reported by clang; CI and the release workflow build with `-Werror`, so "zero warnings" is now an enforced gate.

### Added

- tests: real-netlink event-driven integration test (`tests/event_harness.py`, `make test-event`) covering the debounce window and hard cap, excluded-interface noise, link down/up, the fallback timer, the zero-write invariant and the write memo against the TLS mock. It runs in a private pid+mount+net namespace and refuses to start unless both the network and the mount namespace differ from the launcher's (so a lost `unshare` flag can never touch host interfaces, port 443 or `/etc/hosts`); `MINIDDNS_NS_SUDO=1` allows a `sudo -n unshare` fallback where unprivileged user namespaces are confined (CI sets it). `make test` reports a missing namespace as SKIP; `MINIDDNS_TEST_STRICT=1` (CI) turns it into a failure.
- tests: design §14.4 acceptance soak (`scripts/soak_event.py`, `make soak-accept`): exactly one write per address change, one discover GET and two info lines per cycle, memory and CPU gates, once per `write_memo_ms` configuration.
- tests: the CA whitelist and streaming-loader unit checks create their own fixtures, so the full suite runs on a clean checkout; without the untracked `ca/` snapshot six checks used to disappear silently (the suite still reported "0 failures").
- tests: the event harness proves the excluded-interface case through the layer-1 debug counters (`netlink filtered ... noise=`, no `cycle skip reason=no_local_addr_change`) instead of only asserting that no write happened, and it keeps the scratch directory with the daemon log of a failed run.
- soak: the §14.4 acceptance soak gates CPU per cycle (`cycles x 100 ms + 2 s`); the previous wall-clock formula allowed 90 s of CPU on the default 1 h run, which no realistic regression could exceed.
- build/CI: `make soak-musl` runs the resource gate on the static musl artifact inside a private namespace and refuses a binary that does not report `libc=musl`; CI and the release workflow run it on the x64 musl package. The musl allocator comes from the Zig toolchain: with Zig 0.17.1 the same source grows by about 13 KiB per cycle and fails every memory limit.
- CI: clang build and test step as a zero-warning gate; the event tests fail instead of skipping in CI (`MINIDDNS_TEST_STRICT=1`).

### Changed

- docs: specification v1.3.2 (`docs/design.md`): timer-before-netlink rule, lock file symlink policy, `Retry-After` validation, the new test and soak entries, the toolchain sensitivity note in §14.5 with 24 h production figures for 0.0.1-rc4, and the TLS suite evaluation in §16. Revision v1.3.3 records the review follow-ups (netlink `POLLERR` resync, complete `Retry-After` validation, self-contained CA fixtures, per-cycle CPU gate, `make soak` prerequisites). No configuration change.
- docs: `docs/DELIVERY.md` refreshed from the 0.0.1-rc1 figures to the current tree; the hand-written summary of the release candidates moved out of `[Unreleased]`.

### Documentation

- docs: rc4 production verification of the v1.3.1 netlink fix recorded (per-cycle 10.4 ms, per-RA 0.2 ms, about 1.4 s CPU per 24 h projected on the production host); independent review of the v1.3.2 changes and its fixes.


## [0.0.1-rc4] - 2026-11-27

**Full Changelog**: https://github.com/zhuacloud/miniddns/compare/0.0.1-rc3...0.0.1-rc4

### Fixed

- fix(netlink): normalise IFA_F_DEPRECATED from ifa_prefered for IPv6 (a7f6da4)

### Documentation

- docs: record v1.3.1 netlink amendment and rc3 production calibration (76eb58a)


## [0.0.1-rc3] - 2026-11-27

**Full Changelog**: https://github.com/zhuacloud/miniddns/compare/0.0.1-rc2...0.0.1-rc3

### Added

- feat: implement v1.3 CPU and memory governance (M1-M4) (58f8efd)

### Fixed

- fix(release): zero gzip mtime in make_source_tarball.py for deterministic sha256 (ee1cfb8)

### Documentation

- docs: add v1.3 baseline and sync specification amendments (7d2882f)


## [0.0.1-rc2] - 2026-11-12

**Full Changelog**: https://github.com/zhuacloud/miniddns/compare/0.0.1-rc1...0.0.1-rc2

### Fixed

- fix: resolve daemon, TLS/HTTP, config and logging audit findings (3542340)

### Documentation

- docs: document audit fixes and release process changes (6a30159)

### Internal

- build: enforce release gates and add OpenWrt source package (65e95e7)
- build: use 0.0.0-dev for local builds and separate version namespaces (19e1712)
- chore(release): update changelog for 0.0.1-rc1 (0cf6e49)


## [0.0.1-rc1] - 2026-11-11

### Added

- feat: implement miniddns v1.2.0, an event-driven DDNS daemon (7185655)

### Fixed

- fix(ci): keep release tarballs outside the build directory (bacf8b8)
- fix(ci): expose kernel UAPI headers for musl static builds (8c207e0)

### Internal

- build: package eight Linux variants as self-contained tarballs (34521be)
- chore(release): update changelog for 0.0.1-rc1 (a73b90e)
- ci: add automated release pipeline and enforce the release artifact manifest (4ded7c5)


## [0.0.1-rc1 … rc4] — curated summary of the release-candidate line

> Hand-written summary of the changes that the per-tag sections above list as commits.
> It used to sit under `[Unreleased]` and is parked here so that `[Unreleased]` only
> lists what no tag contains yet.

### Fixed

- netlink: normalise `IFA_F_DEPRECATED` from `IFA_CACHEINFO.ifa_prefered == 0` for IPv6 addresses (spec v1.3.1). The kernel clears the flag before the first `RTM_NEWADDR` of every RA lifetime update and re-sets it in `addrconf_verify()`, so the transient message missed the layer-1 fingerprint and armed the debounce on each RA (measured on the production host: about 0.8 ms plus a rescan per RA, ~87 RA/h). A unit test now replays the captured three-message burst.
- daemon: schedule retries after the boot cycle (including clock-guard 30 s retries) and install signals before boot; the first backoff step is now really 5 s.
- daemon: ignore and log SIGHUP, handle poll/signalfd/timerfd errors, and remove duplicate overflow resync/logging.
- config/CLI: explicit missing `-c` paths and config errors return the documented exit codes; `--config=` is rejected; `$LOGS_DIRECTORY/` is expanded for `log_file`; FQDN trailing dots and empty external echo URLs are rejected.
- TLS/HTTP: pin TLS 1.2, initialize `soerr`, make `connect_timeout_ms` cover the handshake, reject framing headers in extra headers, stop at Content-Length/chunked completion, and reject close-delimited bodies without TLS close_notify.
- logging: cap every line at 1024 bytes with `truncated=1`; detect success is debug so steady state remains two info lines per cycle.
- build/release: fail `LIBC=musl` without a musl toolchain; verify ELF arch/size, CA provenance and artifact permissions; add OpenWrt `PKG_SOURCE` source tarball/metadata; create the tag only after all builds pass; install license files from both installers.
- tests: add daemon scheduling/SIGHUP tests, real netlink decode and ENOBUFS tests, keep-alive/truncation/timeout tests, ASan integration coverage and a short soak/resource gate.

### Changed

- docs: spec v1.3.1 amendment; musl gates calibrated from the rc3 production host (`VmRSS` 520 KiB, `RssAnon` 168 KiB, `VmPeak` 780 KiB); documented that cgroup `MemoryPeak` on systemd >= 254 includes `systemd-executor`, the per-cycle cost breakdown (ECDSA chain with a P-384 root) and the RA-rate dependent 24 h CPU budget.
- v1.3 CPU & memory governance (`docs/design-v1.3-baseline.md`, synced to `docs/design.md`):
  - Netlink layer-1 filter (`mn_nl_drain_filtered`) suppresses IPv6 RA `IFA_CACHEINFO` lifetime refreshes and excluded/non-global/tentative/temporary noise while preserving allowed-interface `IFF_UP`/`IFF_RUNNING` carrier flips for NAT hosts; layer-2 local snapshot diff skips spurious `reason=event` cycles without perturbing retry backoff state.
  - Per-cycle IP detection family caching (`mn_detect_ipv4`/`mn_detect_ipv6`), BearSSL default 64-bit RSA/ECDSA verification (`i62`), and Cloudflare dual-stack `A+AAAA` single-cycle discover consolidation (`per_page=100` with automatic typed fallback on `total_pages > 1`); `cycle end` now appends `reason=` and `tls=`.
  - Eliminated transient large file allocations (`mn_checked_open`, 4 KiB streaming CA loader, 576 B stack token-file read, exact-size single-pass config read) and added glibc `mallopt(M_MMAP_THRESHOLD, 16 KiB)` / `malloc_trim(0)` heap trimming.
  - Reduced `[stack] Rss` to `<= 32 KiB` by moving `struct app`, `struct mn_tls` (wiped with `mn_secure_zero`), 32 KiB netlink buffers, and transient `mn_addr_set` off the main thread stack, and added `mn_http_parse_in_place()` to avoid duplicate HTTP response body allocations.
  - Build/soak baseline: `OPT=-Os` for `src/`, `OPT_VENDOR=-O2` for BearSSL, stripped glibc/musl `dist` binaries, `libc=` in `--version`, and dual-track `scripts/soak.py` using `token_file` + full CA bundle + `smaps [stack] Rss`.
- Version namespaces clarified: `docs/design.md` v1.2 is the design specification version, not a software release. Local `make` now reports `0.0.0-dev`; only the release workflow injects `VERSION=X.Y.Z`. Earlier references to "1.2.0" as a software version were a mistake (the historical commit subject below is kept verbatim).

### Added

- Automated release pipeline: tag creation, CI/CD build, generated changelog and GitHub Release publishing, for stable (`X.Y.Z`) and release-candidate (`X.Y.Z-rcN`) versions. See `docs/RELEASE_PROCESS.md`.
- Release artifacts now explicitly bundle the static binary, configuration examples, the install script and systemd/OpenWrt service configuration examples; the manifest is verified by `scripts/verify_release_artifacts.py`.
- Multi-platform packaging: eight Linux tarballs (x86/x64/arm32/arm64 × musl/glibc) built with Zig cross compilation; musl builds are static, glibc builds are dynamic. See `docs/RELEASE_PROCESS.md`.
- Each tarball is now a self-contained install prefix (`README.md`, `bin/`, `conf/`, `examples/`, `install.sh`, `systemd/`, `openwrt/`, `ca/`, `doc/`, `LICENSES/`, `SHA256SUMS`). Only tarballs and the aggregate `SHA256SUMS` are published as release assets; installation and configuration files are no longer uploaded loose.


## [Implementation baseline] — 2026-11（对应设计规格 v1.2，非软件版本号）

### 代码（首次实现，M0–M5 全部完成）

- 按 `docs/design.md` v1.2 实现全部模块：`cfg/log/util/sched`（严格 INI、`<PRI>` 日志、文件权限分级校验）、`ca/tls_http`（BearSSL 0.6 + 两段式 arena + mtime 重载 + chunked/错误分类）、`nl_addr/detect`（rtnetlink 边沿触发、全量 dump、地址分类与确定性选择）、`json_util/provider/prov_cloudflare`（只发 `content` 的 PATCH、创建时带 ttl/proxied）、`main`（ppoll 事件循环、debounce/兜底 timer/退避/时钟守卫/flock/signalfd、全部 CLI）。
- 零写入不变量：每个 cycle 必做 discover；`action=unchanged|skip` 不产生写请求；write memo 仅抑制刚写成功的同一 IP。
- 打包：`systemd/miniddns.service{.in}` + 非 root drop-in、OpenWrt procd、`install.sh`（不装 `miniddns.conf`/token、不自动 enable）、`make units/verify-units/ca-refresh/dist`、`LICENSES/`、`SHA256SUMS`。
- 测试：`make test`（161 项单元 + 23 项 TLS mock 集成）、`make test-asan`（ASan/UBSan 全绿）、`make spec-check`、`make verify-units`、`systemd-analyze verify`、valgrind `--once`/`--check-ca` 零泄漏。
- 资源：musl 静态产物 350 160 B（≤500 KB），idle 常驻 RSS 468 KB / 峰值 664 KB（≤2.5/6 MB），5.5 s idle CPU 1 tick；24 h soak 未在本次交付中执行，见 `docs/DELIVERY.md`。

- Repository policy added: **all interactions with GitHub MUST be in English**, and `README.md` MUST be in English. The rule and its scope are defined in `CONTRIBUTING.md` and enforced by `make spec-check`; `README.md` was translated accordingly.

### 规格

- 1.2.1 实现回写：按 BearSSL 0.6 实际 API 修正 §08.1（调用顺序/信任锚/时间换算偏移 `719528`）、§09.1/§09.2（DN 来自 `append_dn` 回调，DER 字节串）、附录 A.5；无功能语义变更。
- 新增 `docs/DELIVERY.md`（实现与验收报告）、`CONTRIBUTING.md`（仓库语言规范）。

---

## [spec 1.2] — 2025-11

依 `docs/review-design-v1.1.md` 全量修订 40 项（P0×10 / P1×18 / P2×12）。**本节全部是规格变更，无代码变更。**

### 破坏性变更（实现者必须按新规格写，不得兼容旧版）

| 变更 | 原因 |
| --- | --- |
| **删除 `[record].record_id` 配置项** | 跳过 discover 就无法得知远端 content，与"IP 不变零写入"不变量互斥；旧伪代码还会误走 create 分支（P0-1） |
| **新增 `[core].write_memo_ms`（默认 60000）** | 用进程内"刚写成功"备忘，抑制 Cloudflare `GET` 秒级缓存导致的重复 PATCH；替代已被删除的 `record_id` 优化路径 |
| **`[detect].ipv6_mode` 默认值改为 `iface`，枚举去掉 `auto`** | 原默认值 `auto` 不在允许集合内，会拒绝自己的默认值，导致默认启动失败（P0-2） |
| **`[core].lock_file` 默认路径改为 `<RUNTIME_DIRECTORY>/<instance>.lock`** | 原路径不含实例名，与"`instance` 支持多实例"矛盾，第二个实例必然 flock 失败（P1-4） |
| **`[core].log_file` 默认改为 `$LOGS_DIRECTORY/miniddns.log`，且要求位于 `LogsDirectory=` 下** | `ProtectSystem=strict` 下任意路径不可写（P1-6） |
| **日志行格式改为 `<PRI>miniddns: <message> level=<lvl> ...`** | journald 不识别单词级别的 `info`/`error`，全部落成 PRIORITY=6（P0-7，已实测） |
| **错误码 `E_HTTP_4XX` 统一为 `E_HTTP_STATUS` + `http_status=` 字段** | §05.5 与 §08.4/附录 A.3 三处命名不一致（P1-10） |
| **必须实现最小 `Transfer-Encoding: chunked` 解码** | 原"无 Content-Length 则读到 EOF"会把块长度行吃进 body，产生必然的 `E_PARSE`（P0-10） |

### 修正的错误规格

- `[record]` 唯一性从"同一 section 内"改为"跨全文全局"（P1-9）
- 退避定时器 `min(backoff, interval_fallback)` 在 `interval_fallback=0` 时会让失败重试永久失效（P0-6）
- netlink 订阅组补上 `RTNLGRP_LINK`；接口名改由 `if_indextoname()` 取得（`IFA_LABEL` 仅 IPv4 存在）（P1-1、P0-8）
- 候选地址必须排除 `IFF_UP` 为假的接口（内核在 link down 后仍保留地址）（P0-9）
- `SO_RCVBUF` 1 MiB 在无 `CAP_NET_ADMIN` 时被 `net.core.rmem_max` 钳制，补读回校验（P1-2）
- `§08.2` 请求模板的 `POST` 改为 `PATCH`（P0-5）

### 补齐的规格缺口

- 符号链接策略分级：token 禁跟随、conf 允许但校验目标、CA 必须允许（否则 RHEL/Alpine 无法启动）（P0-4）
- `LoadCredential=` 改为可选，不再强制单 provider 单文件（P0-3）
- 定义 `struct mn_provider`、`struct mn_cfg`、`MN_IP_STRLEN` 等此前从未定义的核心类型与常量（P1-11）
- 补 BearSSL DN 的原始编码要求、`append_dn` 分块语义、arena 两段式布局（P1-12）
- `--once` 必须取 flock；`--dry-run` 隐含 `--once`；补齐 CLI 退出码与优先级（P1-16、P2-7）
- 补 `[detect]` 重定向白名单定义与端口限制（P1-8）
- 补地址前缀表遗漏项（`192.0.0.0/24`、`255.255.255.255/32`、`::ffff:0:0/96`、`64:ff9b::/96`、`fec0::/10`、`100::/64`）（P1-7）
- Makefile 补 `CFLAGS`、`build/%.o` 规则、`mkdir -p`、`-fno-pie` 静态链接，以及 `test`/`test-asan`/`ca-refresh`/`units`/`verify-units`/`dist` 目标（P1-15）
- systemd 最低版本声明（≥ 248）与非 root 模式的完整权限矩阵（P1-5、P1-14）
- OpenWrt 补 `DEPENDS:=+ca-bundle` 与 `--check-ca` 时机（P1-18）
- 测试清单补 8 类缺失用例（debounce 硬上限、日志折叠、install 幂等、dist 断言、符号链接、chunked、退避 0、多记录部分失败）（P2-8）

### 文档工程

- 修 4 处 `&gt;` / `&lt;` HTML 实体残留（P2-1）
- HTML 原件移入 `docs/archive/design-v1.1.html`，记录 sha256 与来源，并声明 `design.md` 为唯一权威（P2-4）
- 目录锚点改为 `<a name>` + `<a id>` 双写，兼容更多渲染器（P2-5）
- 补日志值转义规则、`api_msg` 原样输出与截断规则（P2-6）
- 补规格变更流程与版本兼容策略（§04.7、P2-11）
- 补读者分层阅读路径（P2-12）
- 新增顶层文档：`README.md`、`LICENSE`、`THIRD_PARTY_NOTICES.md`、`CHANGELOG.md`、`.gitignore`（P2-3）
- dist 布局新增 `LICENSES/`，否则违反 BearSSL/jsmn 的 MIT 归属条款（P2-3）

---

## [spec 1.1]

- systemd 单元纳入源码与产物分发：新增 `systemd/miniddns.service.in` 模板与成品、`install.sh`、`make install`、OpenWrt procd 脚本、两种安装布局与可迁移性方案；dist 布局新增 `systemd/`、`openwrt/`、`install.sh` 与 `SHA256SUMS`。

## [spec 1.0]

- 初版：目标/架构/配置/运行时/IP 探测/provider 抽象/TLS+HTTP/CA/日志/CLI/systemd/构建/测试/里程碑/风险。
