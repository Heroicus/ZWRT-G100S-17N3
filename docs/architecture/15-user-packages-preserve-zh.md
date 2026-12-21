# 升级保留用户插件（overlay 软件包自动重装）

## 问题

FerroOS / OpenWrt 的 sysupgrade 会重建 rootfs_data（overlay）。通过 `apk add`
装到 overlay 的用户插件（包括自行安装的梯子、strongSwan 等）会随 overlay 一起被清掉；
3.1.0 之前的 sysupgrade 只有显式传 `-k` 时才记录已安装插件清单，而 OTA / LuCI
升级都不会传 `-k`，所以升级后插件全部丢失（3.0.6 → 3.1.0 就丢掉了 strongSwan）。

## 3.1.1 起的做法

1. `package/base-files/files/sbin/sysupgrade`：生成配置备份时**总是**写入
   `etc/backup/installed_packages.txt`（`包名<TAB>rom|overlay|unknown`），不再需要 `-k`。
2. `package/base-files/files/usr/sbin/restore-user-packages`：只挑选标记为 `overlay`
   的包（用户后来装的，镜像里原本没有），等待 WAN/DNS 就绪后 `apk update` +
   逐个 `apk add`；失败项写入 `/etc/backup/restore-user-packages.failed`，日志在
   `/tmp/restore-user-packages.log`（同时写 syslog tag `restore-user-packages`）。
3. `package/base-files/files/etc/init.d/restore-user-packages`（START=99，procd）：
   首次开机发现 `installed_packages.txt` 且无 `.done` 标记时启动上面的脚本；
   完成后写 `/etc/backup/restore-user-packages.done`，后续开机不再重复。

## 从 3.0.x / 3.1.0 升级到 3.1.1 的特例

3.0.x / 3.1.0 的旧 sysupgrade 仍需要 `-k` 才会记录清单。若要用旧系统的 OTA 直接升 3.1.1，
请先在旧固件（ssh）上执行一次下面的“升级前保留”命令，把当前 overlay 包清单写进
`/etc/sysupgrade.conf`（该文件与清单会被旧 sysupgrade 的配置备份原样带过去）：

```sh
sysupgrade -k -b /tmp/pre.tgz && mkdir -p /etc/backup &&
tar -xzOf /tmp/pre.tgz etc/backup/installed_packages.txt > /etc/backup/installed_packages.txt &&
grep -qxF /etc/backup/installed_packages.txt /etc/sysupgrade.conf ||
  echo /etc/backup/installed_packages.txt >> /etc/sysupgrade.conf
```

执行后再升级（OTA 或手动 sysupgrade 都可以）。3.1.1 首次开机会自动按清单重装所有
overlay 包。**3.1.1 起之后的每次升级不再需要这条命令**（新 sysupgrade 总是保存清单）。

## 限制

- 清单里的包必须仍存在于当前配置的软件源（distfeeds/customfeeds/旧 kmods feed）；
  已下架或只存在于旧版本的包会列在 `.failed` 里，需要另找安装包。
- 手工复制到 `/etc` 以外的非 apk 文件不在此机制内；这类文件请写入 `/etc/sysupgrade.conf`
  （例如本机的 `/etc/ipsec-gw`、`/etc/swanctl`、`/etc/strongswan.d` 等已写入）。
- 新镜像自带的包（标记 `rom`）不会重装。

## 验证

- `tests/release/test_user_packages_restore.py` 契约测试。
- 真机：先在 3.1.0 上安装一个源里有的小包（如 `jq`），按上面的“升级前保留”命令写入清单，
  再升级到 3.1.1，开机后检查 `jq` 是否自动回来、`/etc/backup/restore-user-packages.done`
  是否存在、日志是否有失败项。
