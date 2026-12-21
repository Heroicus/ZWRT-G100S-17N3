# ZX279201 → GM232 上下行业务正式发布报告（v3.0.5-fttr 正式版；运营者明确确认不再等待真机待验项，按已知限制发布）

> **发布状态：正式版 GA `v3.0.5-fttr`（基于发版前完整审查后的最终源码重新构建；非旧RC2二进制）。运营者明确确认：不再等待真机待验项，按已知限制发布。** 本报告汇总已验证事实、已知限制与未实测项；发布不等于所有待验项通过，详见 §7/§10/§11。公开 annotated tag `v3.0.5-fttr` 指向最终GA文档提交，精确 tag object/commit 与最终归档校验见交付根 `RELEASE-TAG.txt` 及最终发布摘要；RC1/RC2 tag、归档保持原样。

## 1. 正式版摘要与结论边界

**正式版 `v3.0.5-fttr`（GA，基于发版前完整审查与review-fix后的最终源码重新构建，非旧RC2二进制）在 RC1 基础上纳入 t14 可配置 GPON 上行 BWmap 授权（默认1024B不变）和可选共享LOID策略（默认关闭、安全回退），并已完成构建、刷入主猫验证冷启动、新daemon/status字段、配置保留与多ONU初步共存。运营者明确确认不再等待真机待验项，按本报告列出的已知限制正式发布。**

- 正式版由最终审查修复后的源码重新构建（未再复用旧RC2二进制，也未再刷机）：固件内版本 `FerroOS 3.0.5 / r0+90-0f77866ad8`，`/usr/sbin/zte-core`（stripped，含t14+shared-LOID+review Rust修复）md5 **`1102b06d178242e2ac9ac146b2074306`**（构建树未剥离 `c221101d13aff267fb61e8c5dfe1913f`）；`/lib/modules/7.3.8/npu.ko` md5 **`3ae8e827d2ae0c8e12efa5ed37cfefec`**（含加固后的750 SFP patch重新编译，仍含751 v2 `zx279133_fttr_rx_lookup_gem`）。线上当前运行的是本次最终源码之前的RC2实测镜像；最终GA通过编译/单测/打包校验发布，未再做真机刷写。
- 冷启动：daemon 自动运行（启动后 pid7892；后续现场策略试验重启为新 pid，仍 running）、无 fault；原 `auth_me=auto` 配置（md5 `08a6357d50e88484cda15815a4480f5f`）经 sysupgrade 自动恢复保留。旧配置缺新项时 init 安全默认：`auth.conf allow_shared_loid=0`，`zwrt-olt policy` 输出 `配置上行BWmap授权字节:0`。
- 新状态字段实际核对（默认单/多 ONU）：`status.上行BWmap = {配置字节:0, 默认字节:1024, 请求字节:1024, 有效字节:1024, 单帧字节:19440, 数据ONU数:1→2, 占用时隙数:1→2, 已裁剪:false, 业务上行上限kbps:65536, 业务上行上限Mbps:65.54, 多ONU单台上限字节:19120→9432}`；双在线 ONU 时默认 1024B 在预算内不裁剪，显示每台上限9432B。`/etc/init.d/zwrt-olt` md5 `99a9448f5e348b39ed573832b1aa32e3`，镜像默认 config `data_grant_bytes='0'`、`allow_shared_loid='0'`。
- 真实多 ONU 初步观察：默认 allow_shared_loid=0 时同 LOID 后续 ONU 被 status4 保护拒绝；现场设 `allow_shared_loid='1'`（auth_me=auto）后先后观察到 **GM232(ZTEGD293AF5C,GEM256)+FTTC(FTTC20250926,GEM258)** 同时 authenticated/桥接（online2/bridged2），以及 **FTTC(GEM258)+STAR(STAR0290A998,GEM259)** 同时 authenticated/桥接（online2/bridged2），均为 `ctc_65530/loid=subGateway`；证明共享 LOID 可选策略在真机多厂商组合生效。无 LOID ME 的 ZTEGD1F0E231 在 `loid_pw` 下仍 rejected（auth_status2/auth_me=itu_256，安全预期）；现场曾试 `auth_mode=accept_any`（auto/shared1）但四只均未认证（GM232/FTTC/STAR rejected0、H3C仍rejected0），已回滚 `loid_pw`；`accept_any` 仅单元 mock 覆盖，真机未成功，需 OpenWrt/H3C 侧补 LOID/CTC 或后续适配。**最终UCI：`auth_mode=loid_pw,auth_me=auto,allow_shared_loid=1,data_grant_bytes未设(默认0)`，config md5 `fab40e47a73f05a5b39d16f3bf704ffb`；末次只读state：online2/bridged2/alarm0 = FTTC20250926(GEM258,ctc_65530,bridge2)+STAR0290A998(GEM259,ctc_65530,bridge5)，GM232当前离线(O2)，H3C ZTEGD1F0E231 rejected2。** 多ONU现场光路存在 O5/O4/O2 波动，长时间稳定性未完成，列为本正式版已知限制。
- 离线验证：`cargo test -p zwrt-olt --all-targets` 最终 **120 passed / 0 failed / 1 ignored**（RC1=110，t14+sharedLOID后=117，review修复再+3）；`RUSTFLAGS="-D warnings" cargo check -p zwrt-olt --all-targets`、production applet type check、root workspace tests RC=0；`verify_751_transport_matrix.py` py_compile/self-test(8例)/dry-run通过；sh -n/diff-check通过。正式发布三板固件与270 kmod 已签名打包校验。
- **已知限制发布声明（运营者明确确认）**：运营者已明确确认**不再等待真机待验项，按已知限制正式发布 `v3.0.5-fttr`**。未完成/不稳定项不冒充通过：① GM232 多ONU窗口不稳定/当前 rejected（历史上曾authenticated/桥接并验证GM232 ICMP3/3）；② 共享LOID现场仅验证 FTTC+STAR online2 及曾达到 online3（online3为 STAR+GM232+FTTC）；③ UDP/IPv6/1500B/分片矩阵脚本已就绪但未 `--execute` 真机；④ `data_grant_bytes=4096` 生效已回读验证，但4096B下FFE上传吞吐未复测；⑤ SFP物理模块 `present=0`，仅sysfs状态机通过，无真实模块/link/DDM；⑥ H3C OpenWrt在`loid_pw`未通过需侧配置，`accept_any`真机尝试四只均未认证；⑦ 多拨/固件槽位仅单测/契约/静态验证，未真机上线；⑧ 1 ignored测试需真实只读2MiB factory MTD dump。完整清单见 §7/§11。

## 2. 交付改动（origin `fix/fttr-zx201-gpio`）

| 提交 | 内容 |
|---|---|
| `3aa65eff16` | t1 Rust：GPON BWmap 去除 OMCI/业务 grant 16B 空洞；`create_gem_port_ctp` Attr4=0x8000；t2/t5/t7 前端/多拨；t6 SFP Combo DTS+750 补丁/front；测试修复。 |
| `2df5de0f50` / `fc1cffa67d` | 751 RX 修复初版→**v2**（md5 `cc239de31af848e62bde83325924a840`）：fttr 非 tag IPv4/IPv6 经 `zx279133_fttr_rx_lookup_gem()` 恢复 GEM；eth0 WAN 不变。 |
| `fd547e4536` / `2776f8f98d` / `c5baaa1f83` / `80d8795ab8` | t9 吞吐、t10 通用 ONU 适配（ONU-G TM选项/ME277/278动态选择/安全Create/attr4拒绝回退/auto ME回退）、t12光口能力、RC1报告。 |
| `6c9f1c499d` (tag `v3.0.5-fttr-rc1`) + docs erratum `107bfa894b`/`198f73b87c` | RC1发布规范整改/扁平归档/校验分类/验证矩阵；RC1 tag object `cd8bbddeed695cc6fd774b7c2daea0caa9b71ec2` 固定不改。 |
| **`3012584cac`** | **t14 可配置 GPON 上行 BWmap**：`PolicyConfig.data_grant_bytes:Option<u32>`（UCI `zwrt-olt.main.data_grant_bytes` 0=默认；256..19120合法；非法/旧配置安全回退0），`grant_size_bytes` 与旧 `upstream_rate_limit_kbps` 取较低交集；daemon `bwmap_grant_plan()`：GPON帧19440B、首保护128B、每active时隙OMCI192B、slot间guard64B；单ONU最大19120B（1223.68Mbps级理论上限但受硬件/对端）；多ONU等分安全裁剪（2数据ONU请求19120→有效9432B，stop=19439无重叠），保留OMCI→data连续0空洞；status `上行BWmap`、policy `配置上行BWmap授权字节`、CLI `--data-grant-bytes`、init sanitize并追加参数；新增 transport matrix 8例脚本与 raw probe/capture C 工具、文档 `11-upstream-bwmap-grant-and-rc-verification-zh.md`。 |
| **`469beb0c1d`** | **可选共享 LOID 策略**：`AuthPolicy.allow_shared_loid`（auth.conf可选第6字段，缺省false、旧5字段兼容、非法拒绝）；daemon重复LOID status4仅在 `!allow_shared_loid` 生效，开启后不同serial仍须各自ME凭证/密码/accept_any通过，错误凭证仍status2/3，通过后独立alloc/GEM/BWmap；init/config `zwrt-olt.main.allow_shared_loid='0'`默认安全；accept_any允许无LOID ME设备（auth_me=none/status1）与共享LOID ONU共存；新增4项 auth_tests；文档11补充。 |

`fttr-gm232-nbif3/`（团队工作区，不入git，避免凭据）：t3脚本/README/evidence（v2/v3 E2E、t9日志、t12/t16报告等）。t14工具/脚本在仓库 `tests/dataplane/verify_751_transport_matrix.py`、`tests/dataplane/tools/{raw_matrix_probe.c,fttr_cap_matrix.c}`。

## 3. 离线与构建验证

| 项目 | 命令 | 结果 |
|---|---|---|
| t14 Rust tests | VM `cargo test --offline --locked -p zwrt-olt`（commit3012584cac） | **113 passed / 0 failed / 1 ignored**；新增 data_grant边界/单ONU ladder/双ONU裁剪等。 |
| shared-LOID tests | 同上（commit469beb0c1d最终源码） | **117 passed / 0 failed / 1 ignored**；新增 `duplicate_loid_protection_remains_default`、`allow_shared_loid_accepts_distinct_serials_on_their_verified_me`、`allow_shared_loid_still_rejects_wrong_credentials`、`accept_any_allows_openwrt_without_loid_me_alongside_shared_loid_onus` 全 ok。 |
| warnings/类型检查 | `RUSTFLAGS="-D warnings" cargo check ... -p zwrt-olt --all-targets`；production zte-core-bin aarch64 check | 均 RC=0（0 warning）。 |
| workspace | root `cargo test --offline --locked --workspace` | ROOT_WORKSPACE_RC=0（65个 test-result ok 块）。 |
| host脚本/工具 | `py_compile`、`--self-test`、`--dry-run`、`sh -n init`、`git diff --check` | SELF_TEST_OK cases=8；dry-run 8例；sh_n_rc=0；pycache已清理不入库；diffcheck=0。transport `--execute` 未在最终GM232窗口实跑，脚本对物理离线返回BLOCKED exit2。 |
| **最终GA重编** | VM `make package/zte/luci-app-zte-pon/clean package/zte/luci-app-zte-home/clean package/zte/zte-core/clean target/linux/clean && make -j4`；`stage-dual-release.sh ~/release-fttr-20261218-ga` | CLEAN_RC=0、MAKE_FINAL_GA_RC=0、STAGE_FINAL_GA_RC=0；三板/270kmod/签名/SHA256校验过；镜像内 stripped core `1102b06d…`、未剥离 `c221101d…`、npu `3ae8e827…`(911160B)；init `99a9448f…`、默认cfg `33ac4e1e…`含data_grant_bytes/allow_shared_loid；rootfs核验rpcd md5 `a7337ba4…`与multidial/olt/index修复标记。 |
| **最终审查修复后全量复核** | VM `cargo test --offline --locked -p zwrt-olt --all-targets`；`RUSTFLAGS="-D warnings" cargo check ... --all-targets`；production `cargo build --release -p zte-core-bin --no-default-features --features production --target aarch64-unknown-linux-musl`（OpenWrt linker+`-C target-feature=-crt-static`等Makefile flags） | **120 passed / 0 failed / 1 ignored**；TEST_RC=0、CHECK_RC=0、PROD_BUILD_RC=0；未剥离二进制md5 `c221101d13aff267fb61e8c5dfe1913f` 2167640B ARM64 musl PIE；裸cargo不带OpenWrt linker/flags时报`renameat2`缺符号属环境，不是代码缺陷。 |
| host/前端/patch最终全量 | `python3 -B tools/g100s-17n3/run-host-tests.py` | **81条命令：78通过、3失败**；3失败为既有macOS环境基线：`tests/dataplane`、`tests/woe`、`tests/dataplane/replay.py`；本轮accel50 OK（含auth.conf六字段修复）、ui16 OK（含README docs11/12索引）均通过；JS语法20文件/JSON2/sh -n/py_compile/diff-check通过。 |
| ignored 测试 | `ux3326::tests::real_factory_mtd_extracts_and_verifies_500_bytes`（`ux3326.rs:2872`起，t14后行号随文件） | `#[ignore="requires ZWRT_OLT_FACTORY_MTD=/path/to/2-MiB read-only factory MTD dump (real-image extraction test, not skipped protocol coverage)"]`；需真实只读2MiB factory dump，当前无fixture跳过；唯一ignored项，不是失败。 |

## 4. 真机验证时间线（2026-12-18）

1–6. v1 751签名错误→v2 751 v2 修复成功→v3/t10 RC1：见历史提交与RC1报告；RC1 tag/归档保持。
7. **RC1 v3 刷写与验证**：t10通用适配、GM232 ONU#1/GEM256 authenticated、t9/t12、t16 FFE实验等。**t16（onu，FFE）**：OEM table12+wansrcnat路径命中硬件快切 `/proc/ffe/l3_entry_list`（双向NAT tuple，per-entry计数非零）；大流下载94.07Mbps/GM232 CPU busy11.5%、上传约63.7Mbps/CPU busy6.8%→FFE显著释放CPU，上限仍为eth3 100M FDX（下行）与当前BWmap grant65.5Mbps（上行）；实验后全部rollback、netns/uhttpd/tmp清除。证据 `fttr-gm232-nbif3/T16-FFE-REPORT.md`。
8. **四次 sysupgrade（最终 RC2）**：提交 t14 `3012584cac` + shared-LOID `469beb0c1d` → 清理并重编 `zte-core`/`luci-app-zte-pon` → stage RC2 → 复制扁平归档。刷前现网配置已由 captain 切 `auth_me=auto`；sysupgrade备份 `<DEVICE_TMP>/fttr-pre-rc2-backup.tar.gz` md5 `f7b9f1242ee450573cbcd522df93ea83`（含 auth_me=auto，存 `pre-rc2-upgrade-backup-20261218/`，600权限）。上传主猫新管理IP `192.168.1.248`（lan5，经跳板），校验镜像 md5/sha、`sysupgrade -T -F`通过；23:29:26 CST `sysupgrade -F <DEVICE_TMP>/fttr-512m-rc2.bin`，约2min后上线（uptime reset）。刷后只读核对见 `evidence/t17_main_after_rc2_flash_20261218.txt`、`t17_main_after_rc2_state_20261218.json`：core81dbdec…、npu ec9325…、init99a944…、config08a6…恢复`auth_me=auto`，auth.conf第6行`allow_shared_loid=0`，policy配置授权字节0，state新`上行BWmap`默认1024/有效1024/业务上限65.54Mbps。初次注册FTTC在线；随后GM232恢复O5、状态online2（GM232#1 GEM256认证ctc_65530+bridge5，FTTC#3 GEM258认证ctc_65530+bridge2），GM232本机 `ping -I nbif3 192.168.100.1` **3/3 ttl64 RTT1.03–1.57ms**成功（`evidence/t17_gm232_rc2_e2e_20261218.txt`）。
9. **多厂商共享LOID现场观察（captain执行策略试验，release只读留证）**：默认`allow_shared_loid=0`时STAR与已有同LOID ONU冲突被status4拒绝；captain设`allow_shared_loid=1`并重启daemon后，release捕获 `t17_main_rc2_shared_loid_live_20261218.txt`：GM232(ZTEGD293AF5C,GEM256,bridge5)+FTTC(FTTC20250926,GEM258,bridge2)均authenticated/auth_status1/auth_me=ctc_65530/loid=subGateway，online2/bridged2，BWmap数据ONU2/有效1024/多ONU单台上限9432；随后另一次daemon重启后捕获：FTTC(GEM258,bridge2)+STAR(STAR0290A998,GEM259,bridge5)同LOID同时authenticated/online2/bridged2，GM232当时光路O2离线。ZTEGD1F0E231（无LOID ME）在loid_pw下rejected，accept_any真机放行待验证（mock已过）。现场GM232在多ONU/重启期间出现O5→O4/O2波动；captain随后尝试`auth_mode=accept_any`（auto/shared1）时四只ONU均未认证（GM232/FTTC/STAR rejected0，H3C仍rejected0），已立即回滚`loid_pw`。最终UCI `auth_mode=loid_pw,auth_me=auto,allow_shared_loid=1`；末次状态（`evidence/t17_main_rc2_final_live_20261218.txt`）：online2/bridged2/alarm0，FTTC20250926(GEM258/ctc_65530/bridge2)+STAR0290A998(GEM259/ctc_65530/bridge5)在线，GM232 ZTEGD293AF5C当前离线(光路O2，本机sigpon O2/id255)，H3C ZTEGD1F0E231 rejected(auth_status2/auth_me=itu_256)，BWmap数据ONU2/有效1024/多ONU单台上限9432。GM232的RC2 HTTP/TCP完整成功响应受重启窗口/光路离线干扰未取得完整一组；uHTTPD本机HTTP200/664B与GM232 ICMP3/3为分段证据，不冒充完整HTTP/TCP E2E。RC2默认仍保持`allow_shared_loid=0`，现场最终设1为显式多ONU配置，不属于默认安全基线。

## 5. v3.0.5-fttr 正式发布固件与产物（基于最终审查修复源码重新构建）

**正式发布扁平归档目录**：`<RELEASE_ROOT>/v3.0.5-fttr/`（`release/`25、`kmods/`270、`packages/`8、`zte-core-bin/`1 + 报告/README/TAG/校验说明与清单，共311文件）；压缩包 `<RELEASE_ROOT>/v3.0.5-fttr.tar.gz` 旁附 `.md5`/`.sha256`。本GA归档由最终审查修复源码重新编译（内核750/751、Rust daemon、rpcd/JS均更新），**与旧RC2二进制不同，不可把RC2镜像当成GA**。RC2、RC1、v2归档/tag保留作历史溯源（本地RC2/RC1归档已脱敏重封，见§11.3）；配置备份pre-upgrade/pre-v2/pre-v3/pre-rc2共4套保留（含凭据，600，不入库）。

| 最终正式版 v3.0.5-fttr 重建产物 | 大小 (B) | MD5 |
|---|---:|---|
| `release/G100SP-17N3-512M-sysupgrade.bin`（最终GA重建；未再刷机，线上为前序RC2实测镜像） | 29399711 | **`f6dc989998b55c9e1ed95358f48820f3`** |
| ↳ SHA256 | — | **`53cc5526c1791ffe58e8c475dfa729879e9b2b54eddb0e3cd127fe2f60b21b29`** |
| `release/G100SP-17N3-256M-sysupgrade.bin` | 29399445 | `db2a63c0864a73730545c65c2ac5c13d`（未刷） |
| `release/G100SP-17N6-512M-sysupgrade.bin` | 29399669 | `15a9648aa8a10b0289dd0ba4bd9db222`（未刷） |
| `release/G100SP-17N3-512M-transit.itb` | — | `04a40f2ad54f63b7fd764c61b61de8e1` |
| `packages/zte-core-3.0.5-r36.apk`（含t14+sharedLOID+review Rust修复） | 1168296 | **`3fb42ad7016e15c009c535fb8e450aff`** |
| `packages/luci-app-zte-pon-4.0.0-r11.apk`（含rpcd/JS review修复） | 88159 | **`011a62a6efbd8d238768010cf57c19b2`** |
| `packages/luci-app-zte-home-3.0.5-r11.apk`（含wifi状态修复） | 42288 | **`95a19135eae8008e156eb5c8d503d2e8`** |
| `kmods/kmod-zte-npu-7.3.8-r21.apk`（重编） | 326890 | **`2d9ec4444605f0e33ed24c2b8f2de3a2`** |
| `kmods/kmod-zte-npu-pon-7.3.8-r21.apk`（重编） | — | **`d40093d56028e6635341988d15cc61e6`** |
| 镜像内 `/lib/modules/7.3.8/npu.ko`（stripped，rootfs/transit/full initrd一致） | 911160 | **`3ae8e827d2ae0c8e12efa5ed37cfefec`** |
| 镜像内 `/usr/sbin/zte-core`（stripped） | 2165427 | **`1102b06d178242e2ac9ac146b2074306`** |
| 构建树未剥离 `zte-core`（`zte-core-bin/zte-core`） | 2167640 | **`c221101d13aff267fb61e8c5dfe1913f`** |
| 镜像内 `/etc/init.d/zwrt-olt` | — | `99a9448f5e348b39ed573832b1aa32e3` |
| 刷后恢复的现网RC2 `/etc/config/zwrt-olt`（含auth_me=auto，旧配置缺新项安全默认；GA镜像默认cfg见§11.4） | — | `08a6357d50e88484cda15815a4480f5f` |

**校验清单分类（正式版交付根）**：`MD5SUMS.txt`/`SHA256SUMS.txt` 为精简交付清单（38项：镜像/transit/manifest/stage校验/8 packages APK/关键ZTE/NPU kmod与feed元数据/zte-core-bin/报告/README/TAG/校验说明），均逐项验证bad=0；`MD5SUMS.full.txt`为原构建完整304项=release25+kmods270+packages8+ztec-core1，逐项bad=0，供开发/整包审计；`CHECKSUMS-README-zh.md`说明用途和平台验法；`release/SHA256SUMS*.txt`为stage子集。
**版本标识**：最终GA/RC2/RC1/v2固件内version均3.0.5、revision均r0+90-0f77866ad8（未bump），以二进制md5/tag识别：**最终GA 512M `f6dc9899…`、stripped core `1102b06d…`、npu `3ae8e827…`、zte-core APK `3fb42ad7…`**；RC2为`43c3212b…`/`81dbdec0…`/`45f3881c…`；RC1为`46e24789…`/`b3b9639f…`；不可仅看version字符串。

## 6. 部署/升级记录与回滚

- 主猫现管理IP `192.168.1.248/24`（lan5，br-lan仍 `192.168.100.1/24`），经运营者隔离跳板机（公网地址/端口/用户名已脱敏为 `<JUMP_HOST>:<PORT>`，不随发布文档提供）转发 SSH 到主猫管理IP；sysupgrade因本地镜像无发行签名需`-F`（`-T -F`预演通过后实刷），平台校验tar/FIT/rootfs+回读SHA256，写失败不自动重启；单UBI无A/B，恢复依赖串口/U-Boot/TFTP。RC2刷前备份md5 f7b9f124…已保留；回退镜像RC1（`46e24789…`）和v2（`0d4ce8a5…`）保留工作区，需回退可再sysupgrade旧镜像。
- RC2现场共享LOID：默认UCI `allow_shared_loid='0'`；captain显式测试设1后最终保留为 `auth_mode=loid_pw,auth_me=auto,allow_shared_loid=1`（config md5 fab40e47…，旧备份 `设备本地临时备份（路径已脱敏）` 等为临时），回滚设0/restart或恢复 pre-rc2 备份。`data_grant_bytes`默认0(1024B)；放大用 `uci set zwrt-olt.main.data_grant_bytes='4096'; uci commit zwrt-olt; /etc/init.d/zwrt-olt restart`（或CLI `zwrt-olt policy --data-grant-bytes ...`），回滚0/restart。放大实测尚未完成，现场配置状态/结果以 captain 最终交接为准。

## 7. 正式版验证矩阵、已知限制与评审整改状态

**A. 已验证/本轮新增证据**
- t14 Rust逻辑：数据授权边界256..19120、单ONU ladder 256/1024/2048/4096/8192/16384/19120连续OMCI→data无空洞、双ONU请求19120自动裁剪9432B且末grant stop=19439、CLI/policy/status字段；`cargo test`113项 t14独立提交验证；117项含sharedLOID；审查修复后最终**120项**通过。
- shared-LOID：默认allow0仍status4阻断；allow1不同serial分别ME校验通过后同时online、独立GEM/alloc/BWmap；错密仍拒；accept_any+allow1允许无LOID ME mock第三台online。现场allow1观测到两组同LOID双ONU同时authenticated/桥接（GM232+FTTC；FTTC+STAR），默认0安全保留。
- RC2刷入/冷启动/配置保留/new status字段/新UCI默认回退已真机验证；GM232 ICMP3/3经GEM成功；主猫本机HTTP服务200/664B；t16 FFE命中/Cpu收益作为诊断证据记录，但不能替代RC2 E2E。
- 既有 t9/t12结论仍适用（见§8/§9及历史RC1报告）；751 v2/t10在RC2继续启用（npu/kallsyms/新core）。

**B. 已知限制/未实测项（运营者明确确认按已知限制发布，不再等待真机）**
| 项目 | 状态/待办 |
|---|---|
| data_grant_bytes 放大真机 | 默认1024 policy/state已核对；4096等放大后的raw/TCP吞吐、多ONU自动裁剪及回滚默认**未完成实测**；需GM232稳定窗口与脚本`verify_751_transport_matrix.py --execute`补跑（离线exit2 BLOCKED，不伪造PASS）。 |
| UDP/IPv6/满MTU/分片 | t14脚本8例self-test/dry-run通过，真机 `--execute` 未跑；不宣称通过。 |
| 多厂商/多ONU长稳 | 现场已接4只不同ONU，allow1观察到双在线/桥接；GM232有O5/O4/O2波动且末次O2离线；最终在线FTTC+STAR、H3C rejected2；`auth_mode=accept_any`现场尝试失败（四只均未认证）已回滚loid_pw；H3C/OpenWrt需适配，长稳/并发/多ONU带宽需复测。 |
| GM232 RC2 HTTP/TCP E2E完整组 | ICMP3/3成功；HTTP/TCP成功响应受daemon重启/光路离线窗口影响未完整取得，待稳定后补验（RC1/v2已有成功历史，不等同RC2回归结果）。 |
| SFP Combo真机 | 仅编译/DTS/DTB/静态UI测试；插拔/2.5G链路/回切等未测。 |
| 多拨真实PPPoE | 单测/配置/静态UI过，真实账号并发/切换未测。 |
| 固件槽位 fwslot | 仅静态/方案；真实读写回退未测。 |
| WAN/PPPoE转发、真实拓扑 | 实验LAN/GM232；无真实WAN/PPPoE转发验证。 |
| 大BWmap/性能上限 | 当前grant65.5Mbps、eth3百兆、GM232单核为已知上限；放大授权后的实际可达上限、其他ONU能力、UDP/小包等未测。 |
| 长时间稳定性/多次重启 | 短时窗口；多ONU现场已见光路波动，不作长稳背书。 |

**C. 评审整改与正式发布状态**：R-01 发布口径已按运营者指令由RC候选提升为正式版GA（基于最终审查修复源码重新构建，非旧RC2二进制；已知限制发布）；R-02正式扁平归档 `v3.0.5-fttr/`+tar已产并全量校验，RC1/RC2归档保留；R-03精简MD5/SHA+完整304分类保持；R-04 RC1/RC2 tag不可变保留、新增GA tag `v3.0.5-fttr`，main获授权后FF合并；R-05 ignored说明为2MiB `ZWRT_OLT_FACTORY_MTD`；R-06矩阵更新为已验证/已知限制；R-07版本字符串同需看md5；R-08 t14/sharedLOID已纳入；**R-09 data_grant放大生效已回读但4096B FFE吞吐未复测、UDP/IPv6 --execute未真机；R-10 RC2/GA窗口GM232完整HTTP/TCP成功组未重新取得、多ONU长稳/当前GM232 rejected；R-11 SFP物理模块/DDM/真实link未验仅sysfs状态机通过；R-12 H3C loid_pw未通过/accept_any真机失败；R-13 多拨/固件槽位仅单测契约/静态验证——上述均作为已知限制随GA发布，不再等待真机。**

## 8. 吞吐/极限性能测试（t9/t12/t16摘要）

- 工具/拓扑：跳板机netns macvlan客户端经GM232 NAT→GEM257→主猫→LAN host Python TCP；跳板host回环U37.95/D43.21Gbps排除工具。原始见`t9_perf_summary_20261218.md`/`perf_*.log`。
- 结果：单流U30 62.19Mbps/7.773MB/s(233.3MB)、D30 94.12Mbps(356.8MB)；4×U合计67.30Mbps、4×D合计94.83Mbps；双向同时4U+4D20s U56.08+D91.66=147.73Mbps。主猫CPU busy19.5–27.9%；GM232单核多流U均51.3%(峰值80–100)、D33%、双向35%，无丢包/风暴。
- t12：GPON DS2.48832/US1.24416Gbps；业务alloc/GEM grant1024B/125µs=65.536Mbps硬上限（raw-bulk GEM tx+239475≈62Mbps vs offered1.964M帧）；raw下行主猫fttr0 TX/GM232 GEM RX≈1.057Gbps、discard0、GM232 CPU≈97.9%→下行光/GEM≥1Gbps但GM232单核/eth3 100M限LAN TCP≈94Mbps。
- t16 FFE：OEM table12+wansrcnat命中硬件FFE；D94.07Mbps CPU11.5%、U≈63.7Mbps CPU6.8%，释放CPU但物理/授权上限不变。

## 9. 正式版 Git/Tag/主流关系

- 基线 `main`/`origin/main` = `9b51fd9be43863d4ff378d0305a1347f4b57eb57` 是发布分支祖先且无独有提交。历史 tag `v3.0.5-fttr-rc1`（object `cd8bbdde…`→`6c9f1c499d…`）与 `v3.0.5-fttr-rc2`（object `f0b05d2a…`→`4829c71d1d…`）保留不动、不复用。
- 正式发布：从最终审查修复源码重新构建（review-fix commit `642c0e8d16…`；512M md5 `f6dc9899…`、stripped core `1102b06d…`、npu `3ae8e827…`、APK `3fb42ad7…`），不复用旧RC2二进制；提交本正式报告/README/校验更新，创建 annotated tag **`v3.0.5-fttr`**。按运营者明确授权，确认main为祖先且可fast-forward后，将分支最新commit快进合并到main并push origin main与tag（无merge commit、无强推、不改写历史）。最终HEAD、tag object、main状态与归档校验见交付根 `RELEASE-TAG.txt` 与发布交接摘要。

## 10. RC2 现场补充实测 Addendum（tag 后 docs-only，2026-12-18）

> 本节原为 RC2 tag `v3.0.5-fttr-rc2` / 归档发布后的现场补充观测，现纳入正式版报告；不改变镜像、二进制、RC2 tar 或 tag（RC2 tag仍指向 `4829c71d1d…`，RC2归档内报告为tag时快照；最终GA因发版前审查修复另行重建二进制与归档，硬件观测证据来自前序同源RC2阶段）。现场最终 UCI：`auth_mode=loid_pw`、`auth_me=auto`、`allow_shared_loid=1`、`data_grant_bytes=4096`（config md5 `3b853a3a69a4c337d774dc6c30f6285e`；grant试验前备份 `设备本地临时备份（路径已脱敏）`；镜像默认仍0/0不变）。

1. **共享LOID在线3台**：设 `allow_shared_loid=1` 后稳定窗口达到 **online3 / bridged3**，均 `authenticated/auth_status=1/auth_me=ctc_65530/loid=subGateway`：STAR0290A998（#1，GEM256，桥接5口）、ZTEGD293AF5C GM232（#2，GEM257，桥接5口）、FTTC20250926（#3，GEM258，桥接2口）；H3C ZTEGD1F0E231（#4）`rejected/auth_status=0/auth_me=none/loid=""`。这实证共享LOID策略可在三只不同serial ONU上同时认证并各自分配GEM/桥接。release只读快照（`evidence/t17_main_rc2_posttag_grant4096_live_20261218.txt`）：`运行状态=running、故障状态=false、在线从光猫数=3、已完成桥接下发数=3`；同时存在1条活跃警告告警 `optical_rx_overload`（从光猫#2 GM232，接收光功率读数0.00dBm高于-7.0dBm阈值），提示多ONU/光路读数异常，需衰减/光路复核，不等同故障但属于待处理警告。
2. **data_grant_bytes=4096B 实设与状态回读**：现场设置 `zwrt-olt.main.data_grant_bytes='4096'` 并重启daemon后，`zwrt-olt policy`/state只读核对：`上行BWmap={配置字节:4096, 默认字节:1024, 请求字节:4096, 有效字节:4096, 单帧字节:19440, 数据ONU数:3, 占用时隙数:3, 已裁剪:false, 业务上行上限kbps:262144, 业务上行上限Mbps:262.14, 多ONU单台上限字节:6202}`，daemon running/故障false。说明配置放大与预算计算/状态上报在真机生效；262.14Mbps为当前分配的理论业务上限，不等于实测吞吐。**4096B下GM232 raw/FFE上传吞吐与UDP/IPv6 transport matrix尚未实测**；此时跳板机对GM232 LAN `192.168.10.1` ping/telnet不可达（主猫PON侧该GM232曾authenticated/桥接），缺稳定LAN窗口。回滚默认：`uci set zwrt-olt.main.data_grant_bytes='0'; uci commit zwrt-olt; /etc/init.d/zwrt-olt restart` 或恢复备份；未将未测得吞吐写成通过。
3. **SFP sysfs真机状态机（补充§7）**：现场实测 SFP mux sysfs 状态切换：`mode auto → sfp1g（present=0/active=sfp/speed=1000）→ eth → auto → sfp（speed=2500）→ auto` 全部成功；dmesg显示 `Combo port switched SFP 1000base-x`、`Combo port switched SFP 2500base-x`、`XMAC3 configured`、以及切回RJ45相关日志；写入非法值返回 `EINVAL`；最终恢复 `auto / active=eth / present=0`（当前无物理SFP模块）。因此 SFP 的软件状态机/串行器切换路径从仅静态验证提升为**sysfs真机状态机已验证**；但**物理模块插拔、DDM、真实1000/2500BASE-X link、光模块兼容与回切RJ45带业务仍待验**，不宣称SFP全通过。
4. **accept_any真机尝试**：captain在allow_shared=1下试 `auth_mode=accept_any`，四只ONU（GM232/FTTC/STAR/H3C）均未认证（均 rejected0），已回滚 `loid_pw`；当前线上如上UCI。`accept_any`无LOID ME放行仅mock覆盖，真机未成功，H3C/OpenWrt设备仍需侧端补LOID/CTC或后续适配。
5. **边界**：GM232 PON侧authenticated/桥接与LAN侧192.168.10.1不可达可同时出现（多ONU/重启后光路或厂商LAN地址波动）；RC2窗口完整GM232 HTTP/TCP成功组、4096B吞吐与UDP/IPv6真机`--execute`仍列为待补验，不影响本节已核对的状态字段与多ONU认证/桥接事实；正式版 `v3.0.5-fttr` 按运营者明确确认，在包含上述已知限制的前提下正式发布。

## 11. v3.0.5-fttr 正式发布声明、已知限制与发布卫生

**运营者明确确认：不再等待真机待验项，按已知限制发布 `v3.0.5-fttr` 正式版。** 本正式版由发版前完整代码审查后的最终源码重新构建（非旧RC2二进制）；无设备不再刷机，最终以编译/单测/打包校验发布。

### 11.1 正式版身份
- 512M sysupgrade：md5 **`f6dc989998b55c9e1ed95358f48820f3`**，sha256 **`53cc5526c1791ffe58e8c475dfa729879e9b2b54eddb0e3cd127fe2f60b21b29`**，29399711B（最终源码重建，非RC2旧字节）。
- stripped `/usr/sbin/zte-core` **`1102b06d178242e2ac9ac146b2074306`**；未剥离 **`c221101d13aff267fb61e8c5dfe1913f`**；`npu.ko` **`3ae8e827d2ae0c8e12efa5ed37cfefec`**（911160B）；zte-core APK **`3fb42ad7016e15c009c535fb8e450aff`**；luci-app-zte-pon APK **`011a62a6efbd8d238768010cf57c19b2`**；luci-app-zte-home APK **`95a19135eae8008e156eb5c8d503d2e8`**。
- 正式扁平归档 `<RELEASE_ROOT>/v3.0.5-fttr/` 与 `v3.0.5-fttr.tar.gz`；最终镜像/APK/核心/kmod均因审查修复重新编译，与RC2不同。历史 RC1/RC2 tag与本地脱敏重封归档保留，不复用；最终GA tag `v3.0.5-fttr`、commit hash、归档/报告 hash 由发布交接与归档 `RELEASE-TAG.txt`记录。

### 11.2 已知限制/未实测项（按运营者确认随正式版发布，不声称通过）
1. **GM232 多ONU窗口不稳定/当前 rejected**：曾验证 authenticated/桥接及GM232 ping主猫3/3；多ONU+重启期间出现O5/O4/O2波动，最终快照曾online3随后当前rejected/离线；RC2/GA窗口未重新取得完整GM232 HTTP/TCP成功组（仅取得ICMP3/3与主猫本机HTTP200分段证据）。LAN 192.168.10.1在多ONU期间亦可不可达。
2. **共享LOID验证范围有限**：默认关闭保持安全；现场 `allow_shared_loid=1` 验证 FTTC+STAR online2/bridged2，并曾达到 online3/bridged3（STAR GEM256 + GM232 GEM257 + FTTC GEM258）；未对每厂商所有组合/长稳/重启恢复做完整矩阵。`accept_any`真机尝试四只均未认证，已回滚 `loid_pw`。
3. **UDP/IPv6/1500B/分片矩阵未真机执行**：脚本 `tests/dataplane/verify_751_transport_matrix.py`（8例）及C工具编译/self-test/dry-run通过，但 `--execute` 未在稳定GM232窗口完成；离线时返回BLOCKED exit2，不伪造PASS。
4. **data_grant_bytes放大仅验证生效与回读**：实设4096B并重启后policy/state显示配置/请求/有效4096、默认1024、单帧19440、数据ONU3/时隙3、未裁剪、上限262144kbps/262.14Mbps、多ONU单台上限6202B、故障false；4096B下GM232 raw/FFE上传吞吐未复测，不能把262.14Mbps当实测吞吐；回滚默认0/备份说明见§10，现场最终值以captain交接为准。
5. **SFP仅sysfs状态机验证**：真机无物理模块 `present=0`，auto→sfp1g(1000)→eth→auto→sfp(2500)→auto切换成功、dmesg显示对应SerDes/XMAC3/RJ45、非法值EINVAL；但物理模块插拔、DDM、真实1000/2500BASE-X link、不同模块兼容与带业务回切仍待验。
6. **H3C/OpenWrt未通过**：ZTEGD1F0E231无LOID ME，在`loid_pw`下rejected（auth_status2/itu_256），需OpenWrt侧配置LOID/CTC或后续适配；`accept_any`真机尝试整体失败（四只均未认证），仅mock覆盖。
7. **多拨/固件槽位仅单测、契约/静态验证**：无真实多PPPoE账号/现网并发切换验证；fwslot无真实双槽切换/掉电恢复验证。前端页面为Node/Python/静态DOM契约验证，未做完整真实浏览器/全页面人工验收。
8. **其他未验**：真实WAN/PPPoE转发、真实多从猫/其他厂商ONU长稳、UDP小包/满载长时间稳定性、SFP Combo真机性能、主猫芯粒/光链路长期可靠性；硬件/光路告警如 `optical_rx_overload`（GM232读数0.00dBm>-7dBm）需现场衰减/光路复核，属站点条件不阻塞按限制发布。
9. **ignored测试**：`ux3326::tests::real_factory_mtd_extracts_and_verifies_500_bytes` 需 `ZWRT_OLT_FACTORY_MTD` 指向真实2MiB只读factory MTD dump；无fixture保持ignored，非失败、不伪造。

### 11.3 发布卫生/安全脱敏记录（blocker已修复）
- 审查发现旧版报告含真实跳板机公网IP/端口/用户名及操作者本机绝对路径（高危隐私/基础设施暴露）；正式GA报告/README与最终归档已替换为 `<JUMP_HOST>:<PORT>` / `<RELEASE_ROOT>` / `<DEVICE_TMP>` 占位符，保留私有192.168.*实验内网地址用于技术复现。
- 报告不含真实LOID密码、宽带账号、PPPoE密码、私钥、token或临时凭据；文中 `subGateway` 为公开默认LOID标识，不含密码值。代码/测试中的 `0000000000` 仅为仓库既有/新增mock默认LOID fixture；`secret1/secret2` 为多拨文档合成示例，均非运营者真实凭据。
- 历史已发布 RC1/RC2 的 git tag/commit 属不可变历史（不重写/不强推），其中旧报告副本可能仍含脱敏前文字；对外正式交付请使用 `v3.0.5-fttr` GA归档/当前分支报告。RC2本地归档副本如保留仅作内部溯源，不建议再分发。 本地RC1/RC2归档副本均已按发布卫生要求同步脱敏并重封：RC1 tar md5 `7a4996136cce4083e4cc5cb33427255e` / sha256 `f02eefd473f22eb3f21cf343bcdfccaac418e641bdbcfa3fa8ce9e055d0c68ba`；RC2 tar md5 `1b382d74be6155310ae3b8f0ca2f95d3` / sha256 `d1c1738c9d573f0a842ad3b65cd6f7acab0e82c485da5f20f69e43cb68caa2f6`；此前旧归档哈希作废不再分发。脱敏后两包解包复验精简38项/完整304项均0坏项且无真实公网IP或操作者本机路径。历史已推送 RC1/RC2 commit/tag 不改写；若仓库公开，建议轮换该跳板访问凭据/限制来源并视为已暴露元数据进行处置。

### 11.4 发版前代码审查（完整检查后修复项）
- **审查范围**：`main..HEAD` 60文件 + review-fix工作树；`git diff --check`；Rust `cargo test -p zwrt-olt --all-targets`、`RUSTFLAGS="-D warnings" cargo check ... --all-targets`、production `cargo build --release`（按Makefile OpenWrt musl linker/RUSTFLAGS）、root workspace tests；前端/脚本/内核patch全量host套件；静态扫描TODO/FIXME/debug、secrets/token/私钥、本机路径/公网IP、unsafe、命令注入/eval、DOM XSS sink、rpcd ACL/密码处理。
- **review-fix提交 `642c0e8d163de2d1bf17f3b58bd93f1f8a7b4e4c`**（9文件，+342/-67）：
  1. **发布脱敏 blocker**：GA报告/README与RC1/RC2本地归档副本去除真实跳板公网IP/端口/用户名、操作者本机路径和设备临时路径（改占位符）；历史tag不可变泄露披露并建议轮换。
  2. **Rust daemon修正**：`auth_me=auto`回退保留首个negative status及对应auth_me/loid（修复行为/注释不一致）；EPON无125µs帧预算分支按Epon1G 7812B/Epon10G 78125B安全裁剪不做除零；`BwmapGrantPlan.fixed_bytes`在仅AuthPending/数据ONU0时也检查时隙预算溢出且不破坏已下发BWmap；Nokia option1 mock改用不同T-CONT0x8001/PQ0x8020提高判别性。新增3测试，最终 **120 passed/0 failed/1 ignored**。
  3. **SFP内核patch750加固**：adjust_link在SFP active时恢复SFP carrier/队列而非被phylib铜口状态覆盖；SFP状态/carrier更新在rtnl_lock+phydev->lock下串行；回切RJ45先写mux，I2C失败保持SFP状态并250ms重试，成功才通知RJ45；750→751 patch apply/真实交叉编译通过。
  4. **前端/rpcd修正**（详见`docs/architecture/12-frontend-rpcd-release-review-zh.md`）：多拨校验/密码读取失败立即停止并`uci revert`未提交delta；OLT停止/改制式/策略/认证危险操作二次确认；多拨应用后刷新不再被在途轮询丢弃；首页wifi遥测缺失不再误报“无线未开启”；rpcd失败文案不再过度承诺完整回滚。
  5. **测试契约修正**：init auth.conf新增`allow_shared_loid`第六字段断言/合法值staging；README补docs11/12索引；修复旧测试期望导致的accel/public_copy失败。
- **审查确认**：新增代码未发现 `unsafe`、eval/命令拼接、动态innerHTML/outerHTML等DOM XSS sink、硬编码真实密码/私钥/token；多拨复杂密码含引号/反斜杠/`$`/`#`/`=`/`!`测试覆盖，密码不经argv/状态输出；ACL只新增`multidial_status` read与`multidial_apply` write；内核patch无无界拷贝（sscanf `%15s`写16字节缓冲、sysfs root-only）；raw probe/capture在tests/dataplane/tools不打包。`cargo fmt/clippy` VM无组件，未运行；裸cargo默认静态musl因`renameat2`缺符号失败属未带OpenWrt linker/flags环境，按Makefile生产flags构建成功可复现最终二进制md5。

### 11.5 剩余已知低/中风险（不阻塞按限制发布，建议后续版本处理）
1. **dataplane低/中风险**：已有在线ONU时不会自动发现/纳入新ONU（需重启/重新发现流程）；stale-TCI缺少总帧上限；Create ME277后续步骤失败可能留下孤儿ME277实例；`BwmapKeeper` Mutex只保护快照、commit在锁外，当前单线程路径无UB/数据损坏，但未来多线程可能交错SPI表写；serve loop忽略rearm错误，属可观测性/可靠性低风险。
2. **前端/rpcd F5-F10**：F5多拨跨`multidial/network/firewall`三包分别commit非原子，部分commit后失败无法完全恢复（已如实报错，真机多拨未验）；F6 `base_ifname`校验字符集但不验证`/sys/class/net/<name>`存在，拼错会保存无法拨号配置（不破坏LAN）；F7历史遗留旧Mini-OLT/校准/关光ACL file exec条目仍偏宽（UI已移除，建议后续收紧）；F8 IPTV/po部分i18n不一致；F9场景/确认/写失败故障注入覆盖仍以静态/DOM契约为主；F10极端SIGKILL可留root-only `/tmp/zte-multidial.*`临时密码文件至重启（umask077/TTL清理，非明文全局可读）。
3. **SFP低风险**：`zx201_sfp_set_mux`地址校验到0x3ff但未带I2C_M_TEN，>0x7f会被i2c core拒绝（DT实际0x22）；`sfp_combo_store %15s`容忍尾token，root-only写入口；SFP前端常驻测试仍偏静态，无真实模块验证。
4. **验证环境**：3项仓库基线macOS `patch`重放失败（非本次）；cargo fmt/clippy未运行；硬件/真机未测项见§11.2。运营者已明确不再等待真机待验项，按上述已知限制正式发布。

## 12. OTA 正式发行与离线签名记录（tag 后 docs-only）

> 本节记录 `v3.0.5-fttr` GA tag 后的公开发行操作；不改写镜像源码、GA tag、RC1/RC2 tag或既有归档。最终在线升级资产以本节哈希与 GitHub Release/gh-pages 实际内容为准。

1. **签名可用性核实**：本地编译的原始GA镜像本身未带 `ZWRT.release/.sig`（仅fwtool/rootfs等，需 `sysupgrade -F`）；发行时确认运营者离线 usign release secret 存在（权限600，不随仓库/归档分发），且与仓库内置 `release-current.pub` 匹配（公钥字节一致、key id `c7b18856f27abe02`，以临时挑战签名/验证确认；PyNaCl后端）。没有把私钥写入仓库、归档或日志。
2. **离线签名镜像**：对最终审查修复构建的三块板 sysupgrade 镜像离线内嵌签名 descriptor（`schema=zwrt-release/v1`，`version=3.0.6-fttr`，`build_id=d351e62e46303097d9d11dd15e640a5548cc812a`，`release_sequence=306`，expires_at=1813116787）；root/kernel payload哈希保持GA原值，签名后三镜像均通过 `verify_image`+公钥验签。**OTA版本号必须大于已安装 semantic `3.0.5`**，因此 manifest/descriptor使用 `3.0.6-fttr`（`3.0.5-fttr`作为semver prerelease低于3.0.5会被客户端拒绝）；GitHub release tag/URL仍为 `v3.0.5-fttr`（通过 `--base-url`显式映射）。
3. **GitHub Release 资产更新**：已用 `gh release upload --clobber` 将三镜像及更新后的 `SHA256SUMS.txt`/`SHA256SUMS-464m.txt`/`SHA256SUMS-256m.txt`/`SHA256SUMS-17n6.txt` 替换为OTA签名版本；GitHub API返回25资产且7个替换资产digest/size逐项匹配本地。签名后下载资产哈希：
   - `G100SP-17N3-512M-sysupgrade.bin` 29399711B：MD5 `4282cf7c1a018fc04cfe0b9d5e4f43a4`，SHA256 `b992a29b856070bcec7f49c3e1faf8e255ffd355030f5a9827eafc0b7ab128a2`
   - `G100SP-17N3-256M-sysupgrade.bin` 29399445B：MD5 `89bef889770fe9dfccc137a423a17cd4`，SHA256 `137351af33c17b439391fb4c39a53ddf4414d0ac0d77d8fc80c3dcb329894fd5`
   - `G100SP-17N6-512M-sysupgrade.bin` 29399669B：MD5 `d55820b57a51cd373d20b5546681b083`，SHA256 `6c7a2f158888f79f72972c47a77a500d83f49c17e8dddd489e83d16c30b64344`
   - 未签名本地GA归档 `v3.0.5-fttr/` 保留为构建归档（512M md5 `f6dc9899…`/sha256 `53cc5526…`）；对外下载/OTA请以签名资产为准。签名补充物保存在 `<RELEASE_ROOT>/v3.0.5-fttr-ota-signed/`。
4. **gh-pages OTA发布**：新gh-pages提交 `108a6fac7d15c078e0bdefd6d315431ef93b776a` 已push（fast-forward自01bb983197…）。更新 `kmods/v3.0.5/` 为本次GA重建的265个APK + `packages.adb` + `public-key.pem`（APK公钥哈希与旧feed相同，包内容/签名更新；`packages.adb` md5 `dcf44aec9eb8a98a60ceefd431aff04d`），并更新 `ota/latest.json`、`ota/latest.json.sig`（`channels.stable.version=3.0.6-fttr, release_sequence=306, build_id=d351…, generated_at=2026-12-18T16:24:48Z, expires_at=1813116787, beta=null`；三board URL指向 `releases/download/v3.0.5-fttr/…`）。
5. **线上验收**：GitHub Pages 实际URL `https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json` 与 `.sig` 字节等于发布物；使用仓库 `release-current.pub` 独立验签通过（Ed25519 key id `c7b18856f27abe02`）；manifest三镜像sha256/大小与GitHub Release资产digest一致；线上 `kmods/v3.0.5/packages.adb` md5 `dcf44aec…` 与本地GA feed一致。raw.githubusercontent同commit亦已核对。
6. **给用户的结论**：OTA签名可用并已正式发布到全部在线客户端（稳定频道seq306 > 前305）；无需用户再提供私钥。注意最终签名资产未在本机再次刷机验证（操作者明确无设备不再测）；升级前请阅读§11已知限制。
