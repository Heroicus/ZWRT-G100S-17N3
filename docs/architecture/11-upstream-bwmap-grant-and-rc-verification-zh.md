# RC 整改：上行 BWmap 授权可配置与 751 v2 传输矩阵验证

## 1. 业务上行 BWmap grant

### 1.1 配置入口与安全默认

- UCI 字段：`zwrt-olt.main.data_grant_bytes`（`0` 或未设置 = 按制式默认；允许 `256..=19120`）。
- 默认保持保守：GPON 非对称 `1024B/125µs`（65.536Mbps 业务 GEM 字节预算），不改变旧设备行为。
- `luci-app-zte-pon/root/etc/init.d/zwrt-olt` 在启动 `serve` 时校验该值：
  - 非数字/越界值安全回退 `0`（默认）；
  - 非零值通过 `--data-grant-bytes <N>` 传入 daemon。
- CLI：
  - 查询：`zwrt-olt policy`（JSON 含 `配置上行BWmap授权字节` 与运行时 `上行BWmap` 对象）
  - 临时设置：`zwrt-olt policy --data-grant-bytes 4096`
  - 恢复默认：`zwrt-olt policy --data-grant-bytes 0`
  - `serve --data-grant-bytes N` 也可用于受控测试实例。
- 持久化设置（重启生效）：
  ```sh
  uci set zwrt-olt.main.data_grant_bytes='4096'   # 0=默认/回滚
  uci commit zwrt-olt
  /etc/init.d/zwrt-olt restart
  ```
- 如同时配置旧的 `upstream_rate_limit_kbps`，两者取较小安全交集（旧限速仍生效）。

### 1.2 GPON 帧预算与边界

GPON 非对称 125µs 上行 GTC 帧 = `19440B`（1.24416Gbps）；每帧布局：

```text
起始保护 128B + [OMCI/PLOAM grant 192B + 业务 T-CONT grant D] + 时隙间 guard 64B + ...
```

单数据 ONU、无尾随 guard 时：

```text
D_max = 19440 - 128 - 192 = 19120B
业务 GEM 字节预算 = D × 8 × 8000 / 1e6 Mbps = D × 64 kbps
```

| 配置 D (B/125µs) | GEM 字节预算 (Mbps) | 起始 stop 字节（单 ONU） |
|---:|---:|---:|
| 1024（默认） | 65.536 | 319 + 1024 = 1343 |
| 2048 | 131.072 | 2367 |
| 4096 | 262.144 | 4415 |
| 8192 | 524.288 | 8511 |
| 16384 | 1048.576 | 16703 |
| 19120（GPON 单 ONU 上限） | 1223.680 | 19439（帧末） |

说明：以上为业务 T-CONT grant 可容纳的 GEM 字节上界；实际 Ethernet goodput 还受 GEM 头/分片、上行突发/物理层开销、ONU 出口/CPU 影响。GPON-SYM 帧为 38880B，单 ONU 上限为 `38880-128-192=38560B`；其默认 `2048B=131.072Mbps`，不因切模式自动达到 2.5G。

### 1.3 多 ONU 动态安全裁剪

`refresh_bwmap_and_gems` 使用 `bwmap_grant_plan()` 按所有 active 时隙（AuthPending 与携带业务的 ONU）计算：

```text
fixed = 128 + 192×Nslots + 64×(Nslots-1)
max_per_data = floor((frame_bytes - fixed) / Ndata)
effective = min(requested, max_per_data)
```

所有授权均在同一帧内，OMCI→业务 grant 字节连续（0 空洞），相邻 ONU 间保留 64B guard，最后一台 stop ≤ frame-1。配置超大值时不会产生重叠：多 ONU 时自动裁剪并在状态 JSON `上行BWmap.已裁剪=true`、`有效字节`、`多ONU单台上限字节` 报告。

| ONU 数 (GPON) | 默认 1024B 是否容纳 | 请求 19120B 时实际每台上限 |
|---:|---|---:|
| 1 | 是 | 19120B |
| 2 | 是 | 9432B |
| 3 | 是 | 6202B |
| 4 | 是 | 4588B |
| 8 | 是 | 2166B |

### 1.4 静默丢包、背压、统计与告警

- TDBA/BWmap 是硬 TDM 授权：OLT 只按授权字节给 ONU 上行窗口，没有从光猫回压给主猫的流控；从光猫 offered 超过 grant 时会在从猫 GPON 驱动内部静默丢弃（GM232 实测：tc Q8 Sent +1,964,548 帧而 GEM tx 仅 +239,475，`tx_dropped=0`/`discard_gem=0`，差额在 gpondrv 内消失，CPU sys 满载）。
- 本 RC 在状态中提供 `上行BWmap` 实际/请求/上限/是否裁剪/理论上限 kbps/Mbps；并记录在 `steps_executed` 与 `policy` JSON。无效 UCI 值回退保守默认；多 ONU 自动裁剪不会静默重叠。
- 未在本次 RC 新增内核告警类型；运行中判断是否被 grant 限制，应比对从猫 GEM tx/oct 与主猫 fttr0 rx（二者一致且接近 `有效字节×64kbps`），同时监控从猫 CPU；切勿仅用 TCP/curl 结果当作光路或 grant 上限。

### 1.5 回滚

```sh
uci set zwrt-olt.main.data_grant_bytes='0'
uci commit zwrt-olt
/etc/init.d/zwrt-olt restart
```

或 `zwrt-olt policy --data-grant-bytes 0`。回滚后恢复 GPON 默认 1024B（65.536Mbps 业务预算）。

## 2. 751 v2 UDP/IPv6/满包/分片 E2E 脚本

- 主机编排：`tests/dataplane/verify_751_transport_matrix.py`
- GM232 构造帧工具：`tests/dataplane/tools/raw_matrix_probe.c`（ARM32 静态编译）
- 主猫抓包工具：`tests/dataplane/tools/fttr_cap_matrix.c`（AArch64 静态编译，IPv4 字段 + 通用 hex 前缀）
- 自检/静态验证（无需硬件）：
  ```sh
  python3 tests/dataplane/verify_751_transport_matrix.py --self-test
  python3 tests/dataplane/verify_751_transport_matrix.py --dry-run
  ```
- 矩阵（每例在 GM232 nbif3 发送 2 帧/组，主猫同时抓 fttr0 与 eth0）：
  1. IPv4 UDP DNS-like :53000→:53（短包）
  2. IPv4 UDP iperf-like :50000→:5201，L2 1500B 满包
  3. IPv4 UDP 2008B 分片（两片，每数据报两片，验证 MF/offset）
  4. IPv6 ICMPv6 Echo Request（link-local）
  5. IPv6 TCP SYN :50000→:80
  6. IPv6 UDP :50001→:5353
  7. IPv6 UDP 1500B 满包 :50001→:5201
  8. IPv6 UDP 2008B 分片（Fragment Header，offset/M 验证）
- 每例断言：
  - `eth0` 捕获匹配该流量特征数量 = 0；
  - `fttr0` 捕获匹配数量 ≥ 发送数；分片例要求每个 datagram 两片都齐全；
  - 失败/前置不满足返回非 0，不输出虚假 PASS。
- 前置物理条件：GM232 在线 O5、nbif3 接到主猫可通、主猫运行 751 v2（`zx279133_fttr_rx_lookup_gem` 在 kallsyms）、main `/tmp/fttr_cap_matrix`、GM232 `/var/tmp/raw_matrix_probe`。
- 执行方式（GM232 网线恢复窗口）：
  ```sh
  export DP_MAIN_RUN=/tmp/mrun.sh
  export DP_GM232_RUN=/path/to/gm232_runner.sh   # stdin远程shell包装器
  # 上传两个静态工具到主猫/GM232后：
  python3 tests/dataplane/verify_751_transport_matrix.py --execute --report /tmp/t14_evidence.md
  ```
- 当前物理窗口不可用时，交付只包含脚本自检/静态验证；真实机矩阵必须等恢复后执行并在证据里标注“未实测”。

## 3. 多从猫回归与 E2E 方案

- Rust mock 回归：`daemon::auth_tests::gpon_two_online_onus_bwmap_no_hole_and_dynamic_grant_clamp`
  - 2 台在线从猫时逐台断言 OMCI 192B → 业务 grant 字节连续，无 16B 空洞；
  - 时隙间 guard=64B，最后一个 grant END_OF_MAP/END_OF_FRAME，stop≤19439；
  - 配置 19120B 时自动裁剪为每台 9432B，第二台 grant 结束于帧末 19439，无重叠。
- 可执行 E2E 方案（恢复物理连接后）：
  1. 用两台兼容 GPON 从猫（不同序列号）同时在线，主猫确认 `在线从光猫数>=2`；
  2. 读 `/var/run/zwrt-olt/state.json` 的 `上行BWmap`（`数据ONU数`、`有效字节`、`已裁剪`）与 `/proc/net/dev` fttr0 rx；
  3. 分别从两台从猫 nbif3/管理口 raw 发包，验证各自 GEM/alloc 的 fttr0 接收计数独立增长、互不串扰；
  4. 检查从猫 GEM tx 与主猫 fttr0 rx 匹配，无丢包/越界签名（详见 docs/architecture/10 与 t12 方法）。

## 4. ignored 测试说明

`zwrt-olt` 仅有 1 个 ignored 测试：

```text
ux3326::tests::real_factory_mtd_extracts_and_verifies_500_bytes
```

- 原因：需要真实设备的 2MiB 只读 factory MTD dump（环境变量 `ZWRT_OLT_FACTORY_MTD`），用于验证从真实 MTD 提取 UX3326S 标定并写 500B/校验 7 页。它不是协议/编解码测试被跳过；相关协议、DDM、标定编解码均有非 ignored 测试覆盖。
- 实跑方式：
  ```sh
  ZWRT_OLT_FACTORY_MTD=/path/to/factory-mtd-2MiB.bin \
    cargo test -p zwrt-olt -- --ignored
  ```
- 本次在本地工作区/VM 未找到 2MiB factory MTD 镜像，因此该测试仍保持 ignored；找到镜像后可按上述命令实跑。

## 5. 多从猫共享 LOID 策略（allow_shared_loid）

- UCI 字段：`zwrt-olt.main.allow_shared_loid`，取值 `0`（默认）/`1`。
- 默认 `0`：保持旧安全行为——不同 serial 的从猫若使用同一 LOID，后到的从猫认证状态为 4（重复 LOID）并被拒绝。
- 设为 `1`：仅放宽“重复 LOID”冲突；每台从猫仍必须通过各自 ME 的 LOID/密码校验（`loid`/`loid_pw`）或 `accept_any` 规则，凭证错误的仍按状态 2/3 拒绝。认证通过的不同 serial 从猫同时在线，分别获得独立 Alloc-ID/GEM/BWmap 授权。
- 适用场景：多台 FTTR 从猫均以默认 `subGateway` 凭证在标准 ITU ONU-G(256) 或 CTC 65530 上认证时，可开启该字段。
- 配置/回滚命令：
  ```sh
  uci set zwrt-olt.main.allow_shared_loid='1'
  uci commit zwrt-olt
  /etc/init.d/zwrt-olt restart
  # 回滚默认安全策略
  uci set zwrt-olt.main.allow_shared_loid='0'
  uci commit zwrt-olt
  /etc/init.d/zwrt-olt restart
  ```
- `auth.conf` 新增可选字段 `allow_shared_loid=0|1`；旧五字段 auth.conf 缺省按 `false` 兼容解析。
- 无 LOID ME 的 OpenWrt 从猫：`auth_mode=accept_any` 已会探测 CTC 65530 与标准 ONU-G 256；若两者均明确不支持，会以 `auth_status=1`、`auth_me=none`、`loid=""` 放行（不需要 LOID 凭证）。在 `loid`/`loid_pw` 模式下无 LOID ME 设备仍会被拒绝是预期安全行为；需要混插此类设备时使用 `accept_any`（或在可信隔离环境用 `legacy`），并注意 `accept_any` 的准入放宽风险。
- Mock 回归：
  - `duplicate_loid_protection_remains_default`：默认阻断第二台同 LOID 从猫（status4）。
  - `allow_shared_loid_accepts_distinct_serials_on_their_verified_me`：GM232 风格 CTC 65530 + 第二台 ITU ONU-G 同 LOID `subGateway`，开启后两台同时 online，alloc/GEM 分别 256/257，均认证通过。
  - `allow_shared_loid_still_rejects_wrong_credentials`：开启后错误密码仍 status3 被拒。
  - `accept_any_allows_openwrt_without_loid_me_alongside_shared_loid_onus`：两台共享 LOID + 一台无 LOID ME OpenWrt 在 accept_any 下三台同时在线。
