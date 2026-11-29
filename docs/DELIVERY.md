# miniddns 实现与验收报告（设计规格 v1.3.3 / 软件发布 0.0.1-rc4 之后的工作区）

> 依据：`docs/design.md` v1.2 + 1.2.1 / 1.3.x / 1.3.2 / 1.3.3 修订 · 状态：**已实现并通过全部可执行的验收门禁；§14.4 的 24 h soak 尚未执行**（见 §5）
>
> 注意：`v1.3.3` 是**设计规格版本**，`0.0.1-rcN` 是**软件发布版本**，两者不是同一个编号体系；本地 `make` 默认构建报告 `0.0.0-dev`。本报告取代 2026-11-11 的 rc1 版本（当时为 161 / 23 项检查、"24 h soak 未执行"）。

**证据**：本报告的每个数字都来自一次运行，日志保存在 `.rpi/review-2026-11-29/miniddns-final/`（表中"证据"列；该目录不入库，属于审查留档）。未附日志的数字在表中标注为"无留档"。

## 1. 交付范围

| 里程碑 | 交付物 | 状态 |
| --- | --- | --- |
| M0 | `src/{miniddns.h,cfg.c,log.c,util.c,sched.c,main.c}`、Makefile、`--check-config` | 完成 |
| M1 | `src/{ca.c,tls_http.c}`、BearSSL 0.6 vendor、`--check-ca` | 完成（真实 `api.cloudflare.com` 握手 OK） |
| M2 | `src/{nl_addr.c,detect.c}`、`--print-ip` | 完成（真实 rtnetlink dump + external echo OK；事件路径由 `tests/event_harness.py` 以真实 netlink 事件守护） |
| M3 | `src/{json_util.c,provider.c,prov_cloudflare.c}`、`--once` / `--dry-run` | 完成（零写入不变量有集成与事件两级断言） |
| M4 | 事件循环、debounce 滑窗 + 15 s 硬上限、兜底 timerfd、退避（含 `interval_fallback=0`）、时钟守卫、flock、signalfd | 完成（v1.3.2 起每次唤醒按 signalfd → timerfd → netlink 顺序处理，且任何分支都不再跳过其后的分支） |
| M5 | systemd 单元/模板/drop-in、OpenWrt procd、`install.sh`、`make dist`、CA 快照、LICENSES | 完成 |

第三方组件以源码 vendor：`third_party/bearssl/`（0.6，MIT）、`third_party/jsmn/`（MIT）；许可文本随 `make dist` 进入 `LICENSES/`。

## 2. 关键实现决策与规格回写（§04.7）

实现中发现规格与实际行为不一致时按 §04.7 回写规格正文并追加修订记录：

1. **1.2.1**：BearSSL 0.6 没有 `br_x509_minimal_set_trust_anchors()`，信任锚由 `br_ssl_client_init_full()` 设置；`br_x509_minimal_set_time()` 的天数自 0000-01-01 起算（偏移 719528）；DN 只能来自 `br_x509_decoder_init()` 的 `append_dn` 回调。
2. **1.3 / 1.3.1**：CPU 与内存治理（netlink 两层过滤、按族缓存探测、合并 discover、短生命周期 `calloc`、glibc 堆治理）；`IFA_F_DEPRECATED` 按 `ifa_prefered == 0` 归一化。
3. **1.3.2（2026-11-29 审查回写）**：
   - 事件循环先处理 timerfd 再排空 netlink，SIGHUP、timerfd 被重臂、v1.3 的「本地地址未变化」跳过三者都不再跳过后续分支（§05.3）；
   - netlink 遍历改用无符号剩余长度并显式停止：末条消息对齐后的长度超过剩余字节即停止。独立审查指出仅改成 `unsigned` 会让 `NLMSG_NEXT` 回绕并越过数据报读入陈旧缓冲；新增单元测试在该中间写法上失败（解码到陈旧缓冲并越过数据报读取；ASan 下崩溃）。已发布的 `int` 写法本身是安全的（`NLMSG_OK` 的首个条件在剩余长度为负时短路），这一点用 HEAD 的 `nl_addr.c` 链新单测验证过（§05.2）；
   - lock 文件用 `O_NOFOLLOW` 拒绝末级符号链接（§03）。我曾错误地写入「带 `O_CREAT` 时内核仍会跟随符号链接」并用两段式打开规避；独立审查质疑后用正确的探针实测（Linux 6.12）：普通链接与悬空链接都返回 `ELOOP`，已改回单次 `open` 并更正文档；
   - `Retry-After` 的 HTTP-date 只接受 `GMT`/`UTC` 并校验年日时分秒（§05.5）；
   - 新增事件驱动测试、§14.4 验收 soak 与 musl 门禁（§14.2 / §14.4 / §14.5）；记录 musl 分配器的工具链敏感性与 TLS 套件评估（§14.5 / §16）。
4. **1.3.3（2026-11-29 第二轮审查回写）**：
   - netlink fd 的 `POLLERR` 不再致命：内核 `netlink_overrun()` 置 `sk_err=ENOBUFS` 后 poll 返回 `POLLERR`，原实现会直接以 exit=1 退出，使 §05.2 的「溢出 → 全量 resync」永远不可达；现在照常排空 socket，由 `recvmsg` 的 `ENOBUFS` 触发重同步（§05.2 / §14.3）；
   - `Retry-After` 的 HTTP-date 要求整串合法：拒绝尾随时区偏移（`GMT+0200`）、尾随垃圾与该月不存在的日期（`31 Jun`、平年 `29 Feb`），闰年 `29 Feb` 与 epoch 重新接受（§05.5）；
   - 测试与门禁：单元测试的 CA fixture 改为自包含（干净检出也跑满 **266** 项而不是静默少 6 项）、事件测试用 debug 计数器区分 layer-1 过滤与 layer-2 跳过并保留失败运行的日志、`soak_event.py` 的 CPU 门禁改为按 cycle 计、`make soak` 自动生成 CA 快照并拒绝非默认 `SOAK_BINARY`（§14.1 / §14.2 / §14.4）。

其余语义（零写入、PATCH 只带 content、fail closed、分级符号链接策略等）未偏离规格。

## 3. 验收结果（2026-11-29，HEAD 工作区，Debian 13 / gcc 14.2 / clang 19.1 / Zig 0.13.0）

| 门禁 | 命令 | 结果 | 证据 |
| --- | --- | --- | --- |
| 编译零警告 | `make -j8`（默认 flags，从空 `build/` 起）；`make WARN="-Wall -Wextra -Wno-unused-parameter -Werror"`（gcc 与 clang 各一次） | 三次构建均 0 warning；CI 与发布流程以 `-Werror` 构建 | `gcc-build.log`、`gcc-build-werror.log`、`clang-build-werror.log` |
| 单元测试 | `make test` → `tests/build/unit` | **266 checks, 0 failures**（干净检出无 `ca/` 快照时同样是 266：CA fixture 自包含） | `test-gcc.log` |
| 集成测试 | `make test` → `tests/integration.py` | **41 checks, 0 failures**（新增 lock 符号链接拒绝） | `test-gcc.log` |
| 事件驱动测试 | `make test` → `tests/event_harness.py` | **17 checks, 0 failures**（数值见下表） | `test-gcc.log`、`event-musl.log` |
| 无命名空间主机 | 隐藏 `unshare` 后 `make test` | 单元与集成照常通过，事件测试报告 SKIP，退出码 0；加 `MINIDDNS_TEST_STRICT=1` 则 `Error 1` | `test-gcc-nons.log`、`test-gcc-nons-strict.log` |
| ASan/UBSan | `MINIDDNS_TEST_STRICT=1 make test-asan` | 266 + 41 + 17 全过，无 sanitizer 报告；事件测试不带 `LD_PRELOAD`，LeakSanitizer 对整个守护进程生命周期保持开启 | `test-asan.log` |
| clang | `make CC=clang WARN=…-Werror` + `make test` | 266 + 41 + 17 全过 | `test-clang.log` |
| valgrind | `--print-ip` / `--once` / `--check-ca` / 守护进程 25 个 cycle | 26/26、33/33、19/19、442/442 次分配全部释放，`ERROR SUMMARY: 0 errors` | `valgrind.log` |
| 规格自洽 / 单元模板 / 配置示例 | `make spec-check && make verify-units && make check-config` | OK | `checks.log` |
| 短 soak（glibc 动态版） | `make soak`（60 s，`interval_fallback=2`） | `cycles=31 rss=2196KiB anon=252KiB peak=2224KiB vmpeak=2992KiB cpu=0.140s`，OK | `soak.log` |
| musl 门禁只认 musl | 对 glibc 动态版 `make soak-musl` | `ERROR: --libc musl but the binary reports libc=glibc`，退出码 2 | `soak-musl-glibc-refused.log` |
| musl 产物 | `make dist VERSION=0.0.0-review TARGET_ARCH=x64 LIBC=musl ZIG_TARGET=x86_64-linux-musl` | 二进制 **355,768 B**（≤ 380 KB 目标；sha256 `733c79eb…`），静态、已 strip | `musl-binary-size.txt`、`dist-musl.log` |
| musl 门禁 | `make soak-musl SOAK_BINARY=dist/…-musl/bin/miniddns`（120 s，`--strict`） | `cycles=61 rss=520KiB anon=168KiB stack=32KiB peak=544KiB vmpeak=780KiB cpu=0.300s`，OK；`build/miniddns` 在该步骤前后 sha256 一致（不被重编成动态版） | `soak-musl.log`、`soak-musl-build-unchanged.txt` |
| musl 事件测试 | `make test-event SOAK_BINARY=dist/…-musl/bin/miniddns` | 17 / 17 | `event-musl.log` |
| §14.4 验收 soak（短时） | `scripts/soak_event.py --strict --interval 10`（短跑必须显式降低 `--interval`：每个变化需要 `interval + debounce + 2` s，两端各留 `2 x interval` 的稳态窗口）：memo 0 / 150 s / `--changes 6`（glibc）；memo 60000 / 110 s / `--changes 4`（glibc）；memo 60000 / 150 s / `--changes 6`（musl 产物） | 三次全 OK，每次地址变化恰好 1 次写入，`max_latency` 1.603 / 1.604 / 1.608 s；memo=0 时每 cycle 一次 discover GET（21/21），memo=60000 时 memo 窗口内跳过 GET（7/16、9/21）；info 级日志只有 start / ca / netlink / cycle / update / stop；预热后 `RssAnon` 波动 24–28 KiB。复跑（v1.3.3，`--interval 10`）：memo 0 / 150 s / 6 次 → `cycles=21 gets=21 writes=6 max_latency=1.613s cpu=0.070s`；memo 60000 / 110 s / 4 次 → `cycles=16 gets=7 writes=4 max_latency=1.608s cpu=0.020s`；CPU 门禁按 cycle 计（预算 4.1 s / 3.6 s） | `soak-event-memo0.log`、`soak-event-memo60000.log`、`soak-event-musl.log` |
| §14.4 门禁不可空转 | 75 s 内请求 6 次变化（只放得下 2 次） | 退出码 1：`only 2 of 6 requested address changes fit` | `soak-event-too-short-refused.log` |
| musl 内存平稳性（Zig 0.13.0） | 1 s 周期 120 个 cycle，真实 musl 静态二进制 | `RssAnon` 96 KiB（5–90 s）→ 140 KiB（120 s），`VmHWM` 448–492 KiB；与 120 s 门禁的 168 KiB、现网 160 KiB 同一量级，无线性增长 | `mem-probe-zig013.log` |
| 现网观测（只读） | `systemctl show miniddns`（`0.0.1-rc4` musl 静态版，27.7 h） | `CPUUsageNSec` 0.68 s（≤ 1.5 s 目标）、`VmRSS` 512 KiB、`RssAnon` 160 KiB、`VmHWM` 512 KiB、`MemoryCurrent` 476 KiB、`NRestarts=0` | `production-snapshot.txt` |

事件驱动测试（私有 pid+mount+net 命名空间内的 dummy/veth 接口，对本地 TLS mock；数值取自 musl 产物那次运行）逐项：

| 断言 | 实测 |
| --- | --- |
| 单次地址事件 → 首个写请求 ≤ 3 s，body 为探测到的地址 | 1.598 s（debounce 1.5 s） |
| 相隔 1 s 的两次事件 → 只触发 1 个 cycle（滑窗），选中序最小的地址 | 1.592 s，1 次 |
| 每 0.5 s 一个事件持续 20 s → 10 × debounce 处强制执行 | 15.101 s |
| 被排除接口上的噪声 → 不触发 cycle | 0 次写入 |
| 接口 down → 确实执行了一个事件 cycle、以 no-ip 跳过、零请求；接口 up → ≤ 3 s 恢复 | 1 cycle / 1 次 skip / 0 请求；1.601 s |
| 兜底 timer（5 s）周期触发 | 21 s 内 4 次 |
| IP 不变：每 cycle 一次 discover GET、零写入、稳态只有两行 info | 5 / 5 / 0 |
| write memo 抑制紧随成功写入的重复 PATCH | 是 |
| SIGTERM → 退出码 0 | 是 |

## 4. 目录与产物

- 源码：`src/*.c` / `src/*.h`；vendor：`third_party/`。
- 测试：`tests/unit.c`、`tests/integration.py`（`--once` / 启动失败 / 429 / 时钟守卫 / lock）、`tests/event_harness.py`（事件循环；私有 pid+mount+net 命名空间，启动前校验网络与挂载命名空间确实已隔离，否则拒绝运行）、`tests/mock_server.py`（自签名 TLS mock）、`scripts/soak.py`（短门禁）、`scripts/soak_event.py`（§14.4 验收）。
- 打包资产：`conf/miniddns.conf.example`、`systemd/`、`openwrt/`、`install.sh`、`ca/`（`make ca-refresh` 生成）、`doc/`（`make doc` 生成）。
- 发布产物：8 个 `dist/miniddns-<version>-linux-<arch>-<libc>/` 自包含目录（x86/x64/arm32/arm64 × musl/glibc），各自打成 tar.gz；内含 `README.md`、`bin/`、`conf/`、`examples/`、`install.sh`、`systemd/`、`openwrt/`、`ca/`、`doc/`、`LICENSES/`、`SHA256SUMS`、`THIRD_PARTY_NOTICES.md`。见 `docs/RELEASE_PROCESS.md`。

## 5. 已知限制 / 未执行的验收

- **§14.4 的 24 h soak 未执行**：`make soak-accept SOAK_ACCEPT_SECONDS=86400`（每种 memo 配置 24 h，合计约 48 h）已就绪，只做过 2–3 分钟的短时验证（两种 memo 配置与 musl 产物）；现网 27.7 h 观测只覆盖资源与稳定性，未读取 journal，不能替代该验收。
- **musl 产物内存依赖工具链**：Zig 0.13.0（CI 固定版本）构建在 1 s 周期 120 个 cycle 内 `RssAnon` 96–140 KiB；同一份源码用 Zig 0.17.1 构建每个 cycle 线性增长约 13 KiB 并触发全部内存门禁（valgrind 证明应用无泄漏，差别在 Zig 自 0.17 起自带的 malloc；审查留档 `miniddns-soak-musl-zig017-300s.log`）。因此 musl 门禁必须在发布产物上执行（CI 与发布流程的 `make soak-musl`），升级 `ZIG_VERSION` 之前必须重跑 ≥ 1 h 的长 soak（§14.5）。
- **事件风暴下的定时器顺序修复没有自动化压力测试**：`main.c` 改为定时器优先且分支互不跳过是结构性修复；在命名空间内无法稳定制造足够密集的 netlink 风暴来复现旧的饿死路径。
- **CI 的 `-Werror` 与命名空间回退未在 GitHub runner 上实跑**：本次改动没有触发 CI；`MINIDDNS_NS_SUDO=1` 回退路径在本机未执行（本机用户命名空间可用），`sudo unshare` 形态只做过手工等价验证。
- **静态产物体积依赖 musl**：glibc 静态链接约 1.2 MB，不满足预算；预算针对 musl（`ZIG_TARGET`/`musl-gcc`/OpenWrt SDK）。
- **TLS 1.3 / HTTP 代理 / HTTP2 / 客户端证书 / AIA** 按 §01 明确不做；provider v1 仅 Cloudflare；TLS 套件保留 BearSSL full 列表（评估见 §16）。
- **netlink ENOBUFS**：`recvmsg` 返回值与全量 dump 分支由单元测试覆盖；`POLLERR` 路径已按 §05.2 修正为排空 + resync（v1.3.3），但**真实队列溢出仍未做故障注入**（无法在命名空间内稳定制造），因此该路径只有代码级证据。
- **`doc/design.html`** 为可选项：构建机无 pandoc 时跳过，`dist` 只携带 `doc/design.md`。
- **`--check-config` / `--print-ip` / `--check-ca`** 在开发机上若文件属主非 root，需要 `--allow-non-root-owner`（仅测试用，会打 warn）；生产环境按 §03/A.4 使用 root 属主、0644/0640/0600 权限。

## 6. 复现

```bash
make                                   # 动态构建（gcc）
make WARN="-Wall -Wextra -Wno-unused-parameter -Werror"     # CI 口径：警告即错误
make CC=clang WARN="-Wall -Wextra -Wno-unused-parameter -Werror"
make test                              # 单元 + 集成 + 事件驱动（无命名空间的主机报告 SKIP）
make test-asan                         # 同一套件在 ASan/UBSan 下
MINIDDNS_TEST_STRICT=1 make test-event # 事件测试单独运行；无命名空间即失败（CI 口径）
MINIDDNS_NS_SUDO=1 make test-event     # 主机禁用非特权用户命名空间时，允许 `sudo unshare` 回退（以 root 运行）
make spec-check && make verify-units
make soak                              # glibc 动态版短门禁
make dist VERSION=X.Y.Z TARGET_ARCH=x64 LIBC=musl ZIG_TARGET=x86_64-linux-musl ZIG=/path/to/zig
make soak-musl SOAK_BINARY=dist/miniddns-X.Y.Z-linux-x64-musl/bin/miniddns   # 发布产物的内存门禁（必须是 musl）
make soak-accept [SOAK_ACCEPT_SECONDS=86400] [SOAK_ACCEPT_INTERVAL=60]        # §14.4 验收（每种 memo 配置 24 h，严格模式）
```
