# FerroOS 3.1.2（sequence 312）发版 Runbook

> 内部发版操作手册（release-eng）。`RELEASE_SHA` 为最终发布提交（含版本 bump），
> 构建/OTA 签名/manifest/verify 全部使用同一个 40 位 SHA。
> 本版重点是**首页联网状态后端单一判定**（`internet.up`/`internet.reason`），并继承 3.1.1 的升级保留用户插件。

## ⚠️ 旧版（3.0.x / 3.1.0）升级前必读（继承 3.1.1）

3.0.x / 3.1.0 的旧 `sysupgrade` 只有显式传 `-k` 才会保存 overlay 软件包清单，
而 OTA / LuCI 升级不会传 `-k`。**从 3.0.x / 3.1.0 升到 3.1.1 及以上版本前，请先在旧固件 ssh 执行一次
“升级前保留”命令**（详见 [升级保留用户插件](docs/architecture/15-user-packages-preserve-zh.md)）：

```sh
sysupgrade -k -b /tmp/pre.tgz && mkdir -p /etc/backup &&
tar -xzOf /tmp/pre.tgz etc/backup/installed_packages.txt > /etc/backup/installed_packages.txt &&
grep -qxF /etc/backup/installed_packages.txt /etc/sysupgrade.conf ||
  echo /etc/backup/installed_packages.txt >> /etc/sysupgrade.conf
```

执行后再升级。3.1.1 起 `sysupgrade` 总是保存 overlay 包清单（不再依赖 `-k`），首次开机由
`/etc/init.d/restore-user-packages`（START=99）+ `/usr/sbin/restore-user-packages` 自动重装 overlay 包
（`apk update` 个别源不可达采用 best-effort 不中断重装；日志 `/tmp/restore-user-packages.log`、
失败项 `/etc/backup/restore-user-packages.failed`、完成标记 `/etc/backup/restore-user-packages.done`）。
**3.1.1 起之后的每次升级不再需要这条命令**。

## 1. 版本元数据（3.1.2 / 312）

| 项目 | 值 |
| --- | --- |
| `etc/zwrt_version` | `3.1.2` |
| `etc/zwrt_sequence` | `312` |
| kmods feed | `https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v3.1.2/packages.adb` |
| defconfig `CONFIG_VERSION_CODE` | `FerroOS-3.1.2`（3 板） |
| 包版本（PKG_RELEASE 不变） | `zte-core 3.1.2-r36`、`luci-app-zte-home 3.1.2-r11`、`luci-theme-zwrt 3.1.2-r10`、`luci-app-zte-sqm 3.1.2-r22` |
| Rust workspace | `3.1.2`（Cargo.toml + Cargo.lock 28 个 workspace 成员） |
| verify/stage 门禁 | `VERSION="3.1.2"`、`SEQUENCE=312`、kmods v3.1.2 |
| workflow 默认/校验/artifact | `v3.1.2`、`istoreos-g100-multi-v3.1.2`、`istoreos-g100-kmods-v3.1.2`（两份 YAML 保持一致） |

**易漏清单（提交前核对 `git status`）**：
`target/linux/zte/zx279133/base-files/etc/zwrt_version`、`etc/zwrt_sequence`、
`etc/uci-defaults/95-g100s-17n3-defaults`（kmods/v3.1.2 URL）三者必须与 HEAD 一起提交。

`ZWRT_BUILD_ID` 取构建树 `git rev-parse HEAD`；`stage-dual-release.sh` 单参数模式强制
`--expected-build-id "$(git rev-parse HEAD)"`。构建树必须是最终 `RELEASE_SHA` 的干净 checkout。

## 2. VM 准备（官方 APK key：56b9ce…f12f2c）

```sh
# Mac 端同步浅快照到 VM（保留 ~/zwrt/dl 与 feeds；只覆盖 tracked 文件，保留 build_dir 可增量）
cd /private/tmp/shallowtest && git fetch --depth=1 <Mac-repo> RELEASE_SHA && git checkout -f FETCH_HEAD
tar -C /private/tmp/shallowtest -cf - . | limactl shell zwrt-build 'tar -C ~/zwrt-310 -xf -'
limactl shell zwrt-build bash -lc 'cd ~/zwrt-310 && git rev-parse HEAD && git status --short'

# VM 内（增量构建也可先 make package/base-files/clean package/zte/zte-core/clean，确保版本/新源码进入镜像）
cd ~/zwrt-310
[ -e dl ] || ln -s ~/zwrt/dl dl
APKKEY=/Users/heroicus/.zwrt-keys/apk-private-key.pem
openssl pkey -in "$APKKEY" -pubout -out public-key.pem && chmod 644 public-key.pem
openssl pkey -pubin -in public-key.pem -outform DER | sha256sum   # 必须 56b9ce03…f12f2c
./scripts/feeds install -a
python3 -B scripts/zwrt/prepare-ksmbd.py --root "$PWD"
tools/g100s-17n3/prepare-cpufreq.sh
tools/g100s-17n3/prepare-luci-wireless.sh
tools/g100s-17n3/prepare-luci-theme.sh
tools/g100s-17n3/prepare-ttyd.sh
mkdir -p /tmp/g100
go_root="$HOME/go-bootstrap"
printf 'CONFIG_GOLANG_EXTERNAL_BOOTSTRAP_ROOT="%s"\n' "$go_root" > /tmp/g100/go.config
rm -f /tmp/g100/g100.config
tools/g100s-17n3/prepare-dual-profile.sh /tmp/g100/g100.config /tmp/g100/go.config
cp /tmp/g100/g100.config .config && make defconfig
for option in SIGNED_PACKAGES SIGNATURE_CHECK USE_APK TARGET_MULTI_PROFILE \
  TARGET_ROOTFS_INITRAMFS TARGET_ROOTFS_INITRAMFS_SEPARATE TARGET_INITRAMFS_COMPRESSION_XZ \
  PACKAGE_kmod-zte-zx279201 PACKAGE_kmod-npu-tun PACKAGE_kmod-mt7996e PACKAGE_wpad-openssl \
  PACKAGE_usteer PACKAGE_zte-miniolt PACKAGE_luci-app-zte-roam \
  TARGET_DEVICE_zte_zx279133_DEVICE_zte_g100s-17n3 \
  TARGET_DEVICE_zte_zx279133_DEVICE_zte_g100p-17n3-256m \
  TARGET_DEVICE_zte_zx279133_DEVICE_zte_g100p-17n6; do
  grep -Fxq "CONFIG_$option=y" .config || { echo "MISSING CONFIG_$option"; exit 1; }
done
grep -E 'CONFIG_VERSION_CODE=' .config   # 必须 FerroOS-3.1.2
make -j12 download
```

## 3. 全量构建与 staging（官方 fingerprint）

```sh
cd ~/zwrt-310
# package/index 子 make 回落到 $(TOPDIR)/private-key.pem（rules.mk:296）；必须 umask 022，构建后删除
umask 022
cp "$APKKEY" private-key.pem && chmod 600 private-key.pem && chmod 644 public-key.pem
make -j12 BUILD_KEY_APK_SEC="$APKKEY" > /tmp/build312.log 2>&1 ||
  make -j1 V=s BUILD_KEY_APK_SEC="$APKKEY" > /tmp/build312-verbose.log 2>&1
rm -f private-key.pem
rm -rf ~/g100-out
BUILD_KEY_APK_SEC="$APKKEY" tools/g100s-17n3/stage-dual-release.sh ~/g100-out   # 单参数官方门禁
```

> `stage-dual-release.sh` 需要 `public-key.pem` 在仓库根；secret 通过 `BUILD_KEY_APK_SEC` 环境变量传入
> 或放在仓库根 `private-key.pem`（stage 前如已删需传环境变量）。门禁：三 board、265 APK、官方指纹、
> `--expected-build-id`（=HEAD）、`--require-ota-pubkey`。

## 4. 取回产物、OTA 离线签名、checksums、manifest

```sh
DEST=/Users/heroicus/ChatGPT/光猫优化/firmware/FerroOS-G100-v3.1.2-test
mkdir -p "$DEST"
limactl shell zwrt-build tar -C ~/g100-out -cf - release kmods | tar -C "$DEST" -xf -
REPO=/Users/heroicus/ChatGPT/光猫优化/ZWRT-310
PUB=$REPO/package/zte/zte-core/files/usr/share/zte-ota/keys/release-current.pub
SEC=$HOME/.zwrt-keys/release-current.sec
PY=/private/tmp/otavenv/bin/python
SHA=RELEASE_SHA
mkdir -p "$DEST/ota/release"
for name in G100SP-17N3-512M G100SP-17N3-256M G100SP-17N6-512M; do
  "$PY" "$REPO/tools/g100s-17n3/sign-ota-release.py" image \
    "$DEST/release/$name-sysupgrade.bin" "$DEST/ota/release/$name-sysupgrade.bin" \
    --version 3.1.2 --build-id "$SHA" --sequence 312 \
    --public "$PUB" --secret "$SEC" --backend pynacl
done
rsync -a --exclude '*-sysupgrade.bin' "$DEST/release/" "$DEST/ota/release/"
cd "$DEST/ota/release"
sha256sum G100SP-17N3-512M* g100s-migrate-464m.sh > SHA256SUMS-464m.txt
sha256sum G100SP-17N3-256M* g100p-migrate-256m.sh > SHA256SUMS-256m.txt
sha256sum G100SP-17N6-512M* g100p-17n6-migrate.sh g100p_17n6_migrate.py > SHA256SUMS-17n6.txt
sha256sum mtd_erase_strict mtd_write_strict g100s_mk_env.py tftp_recv.py verify-dual-images.py ota_signing.py gen-ota-manifest.py > SHA256SUMS.tools.txt
ls -1 | grep -v '^SHA256SUMS.txt$' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS.txt
sha256sum -c SHA256SUMS.txt
```

`ota/notes-3.1.2.txt` 必须写明：首页联网状态改为后端单一判定 `internet.up`/`internet.reason`，
前端不再重复推导；其余继承 3.1.1（升级自动保留/重装 overlay 用户插件，以及 3.0.x/3.1.0 旧版升级前的
“升级前保留”命令）。

```sh
EXP=$(python3 -c 'import time; print(int(time.time())+365*86400)')
"$PY" "$REPO/tools/g100s-17n3/gen-ota-manifest.py" --signed --release-dir "$DEST/ota/release" \
  --tag v3.1.2 --public "$PUB" --secret "$SEC" --backend pynacl \
  --build-id "$SHA" --sequence 312 --expires-at "$EXP" --channel stable \
  --notes-file "$DEST/ota/notes-3.1.2.txt" --output "$DEST/ota/latest.json"
"$PY" "$REPO/tools/g100s-17n3/gen-ota-manifest.py" --verify "$DEST/ota/latest.json" --signed --public "$PUB"
```

## 5. 全量门禁（VM 上用 apk 二进制跑）

```sh
limactl shell zwrt-build tar -C "$DEST" -cf - ota | limactl shell zwrt-build 'rm -rf ~/verify-ota-312 && mkdir -p ~/verify-ota-312 && tar -C ~/verify-ota-312 -xf -'
limactl shell zwrt-build bash -lc '
  cd ~/zwrt-310 && python3 -B tools/g100s-17n3/verify-dual-images.py \
    ~/verify-ota-312/ota/release --ota-manifest ~/verify-ota-312/ota/latest.json \
    --require-ota-signatures --require-ota-pubkey --expected-build-id RELEASE_SHA \
    --kmods ~/g100-out/kmods --apk "$PWD/staging_dir/host/bin/apk" \
    --key-sha256 56b9ce0342b6c975d5223b160d7a9ec4b76953600908d3a165b1a2b680f12f2c'
```

另核对三镜像内 `etc/zwrt_version=3.1.2`、`etc/zwrt_sequence=312`、`etc/zwrt_build=RELEASE_SHA`、
`etc/apk/keys/public-key.pem` DER SHA-256=`56b9ce…f12f2c`；并确认 `home_network.inc`/`home_rpc.inc`
的 `internet` 对象与前端 `internet.up` 逻辑已在 ROM 根文件系统（可由构建源码/单测覆盖）。

## 6. 发布（必须等 lead 明确 GO；本 runbook 不自动发布）

```sh
gh release create v3.1.2 --repo Heroicus/ZWRT-G100S-17N3 --target "$SHA" \
  --title "FerroOS 3.1.2（铁核）" --notes-file "$DEST/ota/notes-3.1.2.txt"
gh release upload v3.1.2 "$DEST/ota/release"/* --repo Heroicus/ZWRT-G100S-17N3 --clobber
# gh-pages: kmods/v3.1.2/ + ota/latest.json + ota/latest.json.sig，commit 后 push（等 lead GO）
```

发布后验收：下载 Release 全部资产与本地 sha256 对比；Pages/raw commit-pinned 的 `ota/latest.json`
与 `.sig` 字节一致并用 `release-current.pub` 验签；`kmods/v3.1.2/` 校验和与本地一致。
