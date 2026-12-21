# FerroOS 3.1.0（sequence 310）发版 Runbook

> 内部发版操作手册（release-eng）。所有 `RELEASE_SHA`、产物哈希在最终构建/签名后确定。
> 公钥/私钥、离线 OTA secret 一律不进仓库、不进日志。

## 1. 版本元数据（已完成）

| 项目 | 值 | 位置 |
| --- | --- | --- |
| 固件版本 `etc/zwrt_version` | `3.1.0` | `target/linux/zte/zx279133/base-files/etc/zwrt_version` |
| 序号 `etc/zwrt_sequence` | `310` | `target/linux/zte/zx279133/base-files/etc/zwrt_sequence` |
| kmods feed | `https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v3.1.0/packages.adb` | `.../base-files/etc/uci-defaults/95-g100s-17n3-defaults` |
| defconfig `CONFIG_VERSION_CODE` | `FerroOS-3.1.0` | `configs/g100{p, s}-*defconfig`（3 块板） |
| 包版本 | `zte-core 3.1.0-r36`、`luci-app-zte-home 3.1.0-r11`、`luci-theme-zwrt 3.1.0-r10`、`luci-app-zte-sqm 3.1.0-r22` | `package/zte/*/Makefile` |
| Rust workspace | `3.1.0`（Cargo.toml + Cargo.lock 28 个 workspace 包） | `package/zte/zte-rs/Cargo.{toml,lock}` |
| 发布校验硬编码 | `VERSION="3.1.0"`、`SEQUENCE=310`、kmods v3.1.0 | `tools/g100s-17n3/verify-dual-images.py` |
| staging 校验 | `3.1.0` + kmods v3.1.0 | `tools/g100s-17n3/stage-dual-release.sh` |
| workflow 默认/校验/artifact 名 | `v3.1.0`（两份文件保持一致） | `.github/workflows/build-istoreos-g100s.yml`、`tools/g100s-17n3/github-workflow-build-istoreos-g100s.yml` |
| README | 标题/badge/下载与 kmods 链接/更新摘要指向 v3.1.0 | `README.md` |

`ZWRT_BUILD_ID` 不写死：`package/zte/zte-core/Makefile` 默认取 `git -C "$TOPDIR" rev-parse HEAD`，
`stage-dual-release.sh` 单参数模式强制 `--expected-build-id "$(git rev-parse HEAD)"`。
因此构建树必须是**最终 release commit 的干净 checkout**（HEAD = 40 位 `RELEASE_SHA`，无脏产品源码），
OTA 签名/manifest 也使用同一 `RELEASE_SHA`。

测试硬编码由 auditor 统一更新：`tests/ota/test_ota_signing.py`、`tests/release/test_dual.py`、
`tests/release/test_release_contracts.py`。

## 2. 构建入口与关键事实

- 正式三镜像入口是 `.github/workflows/build-istoreos-g100s.yml` 的“单内核、三 profile”流程
  （`prepare-dual-profile.sh` 合并 3 份 defconfig，`TARGET_MULTI_PROFILE=y`），**不是**
  `build-g100p-256m.sh`（那个脚本只构 256M 单板、输出 `istoreos-` 前缀，已落后于 `ferroos-` 前缀与三镜像流程）。
- 三个板型：`G100SP-17N3-512M`（zte,g100s-17n3, compat 2.0）、`G100SP-17N3-256M`（zte,g100p-17n3-256m, compat 1.0）、
  `G100SP-17N6-512M`（zte,g100p-17n6, compat 2.0）。
- 构建阶段需要**官方 APK 签名私钥**（`private-key.pem`，公钥 DER SHA-256 必须为
  `56b9ce0342b6c975d5223b160d7a9ec4b76953600908d3a165b1a2b680f12f2c`）：
  `make BUILD_KEY_APK_SEC=<key>`；`stage-dual-release.sh` 单参数模式拒绝其他指纹。
  GitHub 仓库 secret `APK_SIGNING_KEY_PEM` 即该官方私钥；本地 Mac 与 VM 磁盘均未找到官方私钥
  （VM 的 `~/istoreos/private-key.pem`、`~/zwrt/private-key.pem` 指纹分别为 `35aa...`、`f74e...`，只可用于 local test）。
- OTA 离线签名私钥：`~/.zwrt-keys/release-current.sec`（600，本机），公钥为仓库
  `package/zte/zte-core/files/usr/share/zte-ota/keys/release-current.pub`；已用 PyNaCl 做挑战签名/验签通过。
  Mac 默认 python 无 PyNaCl、无 usign；临时 venv `/private/tmp/otavenv`（PyNaCl 1.6.2）可用。
  VM 的 `~/istoreos/staging_dir/host/bin/usign` 可用，且系统 python3 已装 PyNaCl 1.5.0。
- 发布只做：Release 资产（签名后的三镜像 + transit/manifest/迁移工具/校验和）、gh-pages
  `kmods/v3.1.0/`（265 APKs + packages.adb + public-key.pem + vermagic.txt + index.json + SHA256SUMS.txt）、
  `ota/latest.json` + `ota/latest.json.sig`（stable: version 3.1.0, sequence 310, build_id=RELEASE_SHA）。

## 3. VM 现状与磁盘方案

- `limactl shell zwrt-build` 可用：Ubuntu aarch64 6C/8G，根盘 58G，当前仅剩约 9.0G。
- `~/istoreos` 21G（旧树 HEAD b34bf1f2，2026-12-12，2 profile 构建，build_dir 18G）与
  `~/zwrt` 16G（dl 1.9G 可复用，build_dir 13G 旧）都太旧，且 3.0.5/3.0.6 之后内核补丁/Rust/前端大量变化，
  **不建议**带脏旧 build_dir 增量；推荐干净 checkout 新树 `~/zwrt-310`，仅复用 `~/zwrt/dl` 下载缓存与 `~/go-bootstrap`、`~/.cargo`、`~/.rustup`。
- 释放空间（需约 40G 空闲；清理旧构建缓存，保留 dl）：
  ```sh
  limactl shell zwrt-build bash -lc '
    rm -rf ~/istoreos ~/woe-g100-release ~/zwrt/build_dir ~/zwrt/staging_dir ~/zwrt/bin ~/zwrt/tmp
    df -h /; ls -la ~/zwrt/dl | head'
  ```
  清理后预计 ~49G 空闲；干净三板构建约需 28–32G（build_dir ~20G + staging ~3G + dl 2–4G + bin/杂项）。
- 预计耗时（6C/8G，del 缓存命中）：干净构建约 **90–180 分钟**；cold download 额外 5–15 分钟；
  8G 内存下内核链接易 OOM，建议 `make -j3`（或 -j4，失败回落 `-j1 V=s`）；3.0.6 的旧产物时间戳显示此前单板构建约 1 小时。
- `~/go-bootstrap/bin/go` 为 go1.24.13（workflow 用 setup-go 1.24.6；`CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT` 用实际 `go env GOROOT` 或 `~/go-bootstrap` 均可，需与 defconfig 提示一致）。
- VM 需要 `make download` 时联网正常（github/openwrt 200）。

### 3.1 若官方 APK 私钥可用：VM 本地三板构建命令（最终以 lead 通知为准）

在 Mac（持有密钥）把官方私钥通过安全方式送入 VM（不要写日志/仓库），如：
`limactl shell zwrt-build bash -lc 'umask 077; cat > ~/.zwrt-keys-apk/private-key.pem' < ~/.zwrt-keys/apk-private-key.pem`

VM 内（RELEASE_SHA 为最终发布提交）：
```sh
cd ~
git clone https://github.com/Heroicus/ZWRT-G100S-17N3.git zwrt-310
cd ~/zwrt-310
git checkout RELEASE_SHA
ln -s ~/zwrt/dl dl           # 复用下载缓存；若无 dl 目录可跳过
export BUILD_KEY_APK_SEC=~/.zwrt-keys-apk/private-key.pem
mkdir -p ~/apk-signer && cp -a tools/g100s-17n3/../.. /dev/null 2>/dev/null || true
# 准备公钥并校验官方指纹
openssl pkey -in "$BUILD_KEY_APK_SEC" -pubout -out public-key.pem
fp=$(openssl pkey -pubin -in public-key.pem -outform DER | sha256sum | cut -d' ' -f1)
[ "$fp" = 56b9ce0342b6c975d5223b160d7a9ec4b76953600908d3a165b1a2b680f12f2c ] || { echo BAD_KEY; exit 1; }
chmod 644 public-key.pem
# 预检
python3 -B tools/g100s-17n3/verify-dual-images.py --check-source-key
# 与 workflow “Configure all three boards” 相同
./scripts/feeds update -a && ./scripts/feeds install -a
python3 -B scripts/zwrt/prepare-ksmbd.py --root "$PWD"
tools/g100s-17n3/prepare-cpufreq.sh
tools/g100s-17n3/prepare-luci-wireless.sh
tools/g100s-17n3/prepare-luci-theme.sh
tools/g100s-17n3/prepare-ttyd.sh
mkdir -p /tmp/g100
go_root=$HOME/go-bootstrap
printf 'CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT="%s"\n' "$go_root" > /tmp/g100/go.config
tools/g100s-17n3/prepare-dual-profile.sh /tmp/g100/g100.config /tmp/g100/go.config
cp /tmp/g100/g100.config .config
make defconfig
# 配置门禁（同 workflow）
for option in SIGNED_PACKAGES SIGNATURE_CHECK USE_APK TARGET_MULTI_PROFILE \
  TARGET_ROOTFS_INITRAMFS TARGET_ROOTFS_INITRAMFS_SEPARATE TARGET_INITRAMFS_COMPRESSION_XZ \
  PACKAGE_kmod-zte-zx279201 PACKAGE_kmod-npu-tun PACKAGE_kmod-mt7996e PACKAGE_wpad-openssl \
  PACKAGE_usteer PACKAGE_zte-miniolt PACKAGE_luci-app-zte-roam \
  TARGET_DEVICE_zte_zx279133_DEVICE_zte_g100s-17n3 \
  TARGET_DEVICE_zte_zx279133_DEVICE_zte_g100p-17n3-256m \
  TARGET_DEVICE_zte_zx279133_DEVICE_zte_g100p-17n6; do
  grep -Fxq "CONFIG_$option=y" .config || { echo "MISSING CONFIG_$option"; exit 1; }
done
[ "$(grep -c '^CONFIG_TARGET_DEVICE_zte_zx279133_DEVICE_.*=y$' .config)" -eq 3 ]
! grep -Eq '^CONFIG_(ALL_KMODS|BUILDBOT|TARGET_ALL_PROFILES|TARGET_PER_DEVICE_ROOTFS|PACKAGE_kmod-tun)=[ym]$' .config
make -j3 download
# 构建（约 1.5–3h；失败时 make -j1 V=s 查错）
time make -j3 BUILD_KEY_APK_SEC="$BUILD_KEY_APK_SEC" || make -j1 V=s BUILD_KEY_APK_SEC="$BUILD_KEY_APK_SEC"
# 校验并 staging（一参模式强制 HEAD 和官方指纹，输出到 ~/g100-out）
rm -rf ~/g100-out
tools/g100s-17n3/stage-dual-release.sh ~/g100-out
du -sh ~/g100-out
```
> 注意：`private-key.pem`/`public-key.pem` 不进 git；`make` 结束会保留 `public-key.pem` 在仓库根（与 workflow 相同），发布前可移除。

### 3.2 备选：没有本地官方 APK 私钥时走 GitHub Actions

官方私钥只存在 GitHub secret `APK_SIGNING_KEY_PEM`，可在 lead 推送最终 release commit 后：
```sh
gh workflow run build-istoreos-g100s.yml --repo Heroicus/ZWRT-G100S-17N3 --ref main \
  -f release_tag=v3.1.0 -f publish_kmods=false
gh run watch --repo Heroicus/ZWRT-G100S-17N3
gh run download --repo Heroicus/ZWRT-G100S-17N3 -n istoreos-g100-multi-v3.1.0 -D /private/tmp/g100-out/release
gh run download --repo Heroicus/ZWRT-G100S-17N3 -n istoreos-g100-kmods-v3.1.0 -D /private/tmp/g100-out/kmods
```
（workflow 350 分钟超时；它用官方 secret 校验指纹并构建+stage，产物未 OTA 签名，随后仍做第 4/5 步。）
此路径不占用 VM、不需要在本机落盘 APK 私钥，但依赖 GH 托管 runner 完整跑通（需实测）。

## 4. 从 VM 取回产物 + 离线 OTA 签名（Mac）

```sh
mkdir -p /private/tmp/g100-out && cd /private/tmp/g100-out
limactl shell zwrt-build tar -C ~/g100-out -cf - . | tar -xf -
# 三份 release 目录：建议留原 staging 到 /private/tmp/g100-unsigned，签名输出到 /private/tmp/g100-signed/3.1.0
cp -a release /private/tmp/g100-unsigned
# 用 Mac venv（PyNaCl 1.6.2）对三镜像逐个内嵌签名 descriptor
SEC=$HOME/.zwrt-keys/release-current.sec
PUB=/Users/heroicus/ChatGPT/光猫优化/ZWRT-310/package/zte/zte-core/files/usr/share/zte-ota/keys/release-current.pub
PY=/private/tmp/otavenv/bin/python
SIGN=/Users/heroicus/ChatGPT/光猫优化/ZWRT-310/tools/g100s-17n3/sign-ota-release.py
for name in G100SP-17N3-512M G100SP-17N3-256M G100SP-17N6-512M; do
  "$PY" "$SIGN" image "/private/tmp/g100-unsigned/$name-sysupgrade.bin" \
    "/private/tmp/g100-signed/3.1.0/$name-sysupgrade.bin" \
    --version 3.1.0 --build-id "$RELEASE_SHA" --sequence 310 \
    --public "$PUB" --secret "$SEC" --backend pynacl
done
# 其余非镜像文件原样复制进签名 release 目录，然后重算所有校验和（顺序重要）
cp -a /private/tmp/g100-unsigned/. /private/tmp/g100-signed/3.1.0/
rm -f /private/tmp/g100-signed/3.1.0/SHA256SUMS*.txt
cd /private/tmp/g100-signed/3.1.0
sha256sum G100SP-17N3-512M* g100s-migrate-464m.sh > SHA256SUMS-464m.txt
sha256sum G100SP-17N3-256M* g100p-migrate-256m.sh > SHA256SUMS-256m.txt
sha256sum G100SP-17N6-512M* g100p-17n6-migrate.sh g100p_17n6_migrate.py > SHA256SUMS-17n6.txt
sha256sum mtd_{erase,write}_strict g100s_mk_env.py tftp_recv.py verify-dual-images.py ota_signing.py gen-ota-manifest.py > SHA256SUMS.tools.txt
sha256sum -- * > SHA256SUMS.txt        # 注意避免把 SHA256SUMS.txt 自身包含：先写临时文件再 mv
# 校验
python3 -B verify-dual-images.py . --require-ota-signatures --require-ota-pubkey \
  --expected-build-id "$RELEASE_SHA" --kmods /private/tmp/g100-out/kmods \
  --apk /home/heroicus.guest/istoreos/staging_dir/host/bin/apk # apk 二进制从 VM 拷到本机（或直接用 VM 校验）
```
> `verify-dual-images.py` 的 `--apk` 需要 Linux aarch64 的 apk 3.0.5，可在 VM 上用同目录脚本跑 `--ota-manifest` 验证；
> Mac 上可先用 `gen-ota-manifest.py --verify` + `sign-ota-release.py image` 的 roundtrip 验证。
> 若签镜像报 `Existing outer signature`，先检查镜像尾部 fwtool record 类型，确需替换再用 `--replace-fwtool-signature`（不要随意丢弃 ucert）。

## 5. 生成并签名 OTA manifest

```sh
cd /private/tmp/g100-signed/3.1.0
cat > /private/tmp/g100-signed/notes-3.1.0.txt <<'EOF'
FerroOS 3.1.0 更新：
• 修复 Wi-Fi 正常开启时首页误报“无线未开启”（rpcd 按实际 MLO/单频无线接口检测）。
• 修复多拨上网页面白屏（LuCI 模块依赖补全）并审计修复其他前端运行时问题。
• 修复 3.0.6 后游戏体验回退（SQM/NPU/加速相关默认配置与实现）。
• 合入发版前独立审计的额外修复；版本 3.1.0，release_sequence 310。
EOF
EXP=$(python3 -c 'import time; print(int(time.time())+365*86400)')
"$PY" /Users/heroicus/ChatGPT/光猫优化/ZWRT-310/tools/g100s-17n3/gen-ota-manifest.py \
  --signed --release-dir . --tag v3.1.0 --public "$PUB" --secret "$SEC" --backend pynacl \
  --build-id "$RELEASE_SHA" --sequence 310 --expires-at "$EXP" --channel stable \
  --notes-file /private/tmp/g100-signed/notes-3.1.0.txt --output /private/tmp/g100-signed/ota/latest.json
# 验证（独立一次）
"$PY" /Users/heroicus/ChatGPT/光猫优化/ZWRT-310/tools/g100s-17n3/gen-ota-manifest.py \
  --verify /private/tmp/g100-signed/ota/latest.json --signed --public "$PUB"
```

## 6. 发布（必须等 lead 明确“对外发布”确认）

```sh
# 6.1 创建/上传 GitHub Release v3.1.0（draft 先上传，确认后 publish；具体以 lead 指示）
gh release view v3.1.0 --repo Heroicus/ZWRT-G100S-17N3 >/dev/null 2>&1 || \
  gh release create v3.1.0 --repo Heroicus/ZWRT-G100S-17N3 --target "$RELEASE_SHA" \
    --title "FerroOS 3.1.0（铁核）" --notes-file /private/tmp/g100-signed/notes-3.1.0.txt
gh release upload v3.1.0 /private/tmp/g100-signed/3.1.0/* --repo Heroicus/ZWRT-G100S-17N3 --clobber
# 6.2 gh-pages：kmods/v3.1.0 + ota/latest.json(.sig)
cd /private/tmp && rm -rf gh-pages-310 && git clone --branch gh-pages --depth 1 git@github.com:Heroicus/ZWRT-G100S-17N3.git gh-pages-310
cd gh-pages-310
mkdir -p kmods/v3.1.0
cp -a /private/tmp/g100-out/kmods/. kmods/v3.1.0/
cp -a /private/tmp/g100-signed/ota/latest.json /private/tmp/g100-signed/ota/latest.json.sig ota/
git add kmods/v3.1.0 ota/latest.json ota/latest.json.sig
git status --short | head
git -c user.name="Heroicus" -c user.email="heroicus@136.com" commit -m "Publish FerroOS 3.1.0 signed kmods (265 APKs, kmods/v3.1.0) and OTA manifest (SEQ=310, build ${RELEASE_SHA:0:10})"
git push origin gh-pages
```
> 发布前需 lead 确认；发布后做线上验收（URL 实际字节、GitHub 资产 digest、manifest 验签、
> `verify-dual-images.py --ota-manifest`、gh-pages kmods 与本地 SHA256 对比）。

## 7. 阻塞与风险

1. **官方 APK 签名私钥**：Mac/VM 未找到（指纹 `56b9ce...`），是本地构建的硬阻塞。
   方案 A：lead/运营者提供官方 `private-key.pem`（放入 `~/.zwrt-keys/apk-private-key.pem`，600）；
   方案 B：lead 推送后走 GitHub Actions `workflow_dispatch`（使用仓库 secret `APK_SIGNING_KEY_PEM`）。
   不能用新建/旧测试 key 发布（stage 脚本拒绝且客户端会验签失败）。
2. **VM 磁盘仅 9G**：必须先清理旧构建树（预计释放 ~40G）；清理项为旧缓存，无生产数据。
3. **8G 内存**：并行度过高易 OOM；用 `-j3` 并在失败时 `-j1 V=s`。
4. **脏工作树 / 未提交修复**：必须等 lead 提交并推送最终 `RELEASE_SHA` 后在干净 checkout 上构建；
   构建期间工作树有未提交变更会导致 `etc/zwrt_build` = HEAD 但代码不含变更，发布门禁会不一致。
5. **测试版本引用**：auditor 统一更新 `tests/`（已确认由 auditor 负责），release-eng 不改 `tests/`。
6. **configs/ 与 target/linux/zte 写范围与 gaming-fix 重叠**：版本 bump 已改 `configs/*defconfig` 仅版本行；
   若 gaming-fix 再改同一文件注意保留 `CONFIG_VERSION_CODE="FerroOS-3.1.0"`。
7. **PyNaCl**：Mac 默认 python 无 nacl、无 usign；已准备 `/private/tmp/otavenv`（PyNaCl 1.6.2）。
   VM 自带 PyNaCl 1.5.0 与 host `usign`；如 venv 丢失可 `PIP_USER=false pip install pynacl` 重建。
8. **OTA 有效期**：`expires_at` 建议 now + 365 天；发布后过期会被客户端拒绝。
