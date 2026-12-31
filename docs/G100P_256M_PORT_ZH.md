# G100P-17N3 256 MiB 闪存版移植说明

适用对象：ZTE ZXEN G100P-17N3，`vid=10`，闪存为 **Winbond W25N02GV**（`ef,aa,22`）或 **禾扬 HYF2GQ4UTACAE**（`01,25,01,25`）256 MiB SPI-NAND，内存 512 MiB。
512 MiB 闪存的 G100S-17N3 继续使用原来的 `zte_g100s-17n3` 设备与 `g100s-migrate-464m.sh`。

### 禾扬 HYF2GQ4UTACAE 支持

同一份 256M 过渡镜像也包含禾扬 `HYF2GQ4UTACAE`（`01,25,01,25,00,00,00,00`，料号中的 Q 是字母）支持。仅凭前两字节不能判定型号，先按下方步骤 1、2 完成原厂整片备份并校验。

阶段一和阶段二默认拒绝该闪存的写入；确认原厂备份完整后，在电脑端显式设置 `G100P_HYF_WRITE=1` 再运行 `--prepare` 和 `--stage2`。内核参数与原厂一致：2048 B 页、128 B OOB、128 KiB 擦除块、片内 ECC 8 bit/512 B，并保留坏块标记探测。请勿在未备份、型号不符或跳过备份校验时写入，也不要在公开反馈中泄露设备标识。

## 与 512M 版的差异

| 项目 | G100S-17N3（512M） | G100P-17N3（256M，本移植） |
| --- | --- | --- |
| 设备名 / board_name | `zte_g100s-17n3` / `zte,g100s-17n3` | `zte_g100p-17n3-256m` / `zte,g100p-17n3-256m` |
| 擦除块 / 页 | 256 KiB / 4 KiB | 128 KiB / 2 KiB |
| U-Boot env | `0x300000`，2 个扇区 | `0x280000`，1 个 128 KiB 扇区（位于原厂 u-boot 分区内） |
| kernel（mtd7） | 16 MiB @ `0x1c00000` | 16 MiB @ `0x1700000` |
| ubi（mtd8） | 464 MiB @ `0x2c00000` | **213 MiB @ `0x2700000`**（overlay 约 170 MiB） |
| 保留不动 | 前 28 MiB + 末尾 4 MiB | 前 23 MiB + 末尾 4 MiB |
| compat_version | 2.0 | 1.0 |
| 迁移起点 | 已刷 OpenWrt 的 SSH 环境 | **原厂中兴固件 Telnet**（BusyBox 1.17） |

## 编译（Linux 服务器）

三板型共用内核的发布构建见[构建工作流](../.github/workflows/build-istoreos-g100s.yml)，包括原生 CPU 频率策略和签名校验。以下是单独移植时使用的构建入口。

```bash
./tools/g100s-17n3/build-g100p-256m.sh --deps   # 首次运行：安装依赖和 Go bootstrap
./tools/g100s-17n3/build-g100p-256m.sh          # 之后
```

产物在 `out-g100p-256m/`：`G100SP-17N3-256M-sysupgrade.bin`、`G100SP-17N3-256M-transit.itb`、`G100SP-17N3-256M.manifest`、`mtd_write_strict`、`mtd_erase_strict`、`g100p-migrate-256m.sh`、`g100s_mk_env.py`、`tftp_recv.py`、`SHA256SUMS.txt`。

## 刷机流程（电脑与光猫在同一网段，电脑 IP 记为 PC）

以下流程只用于原厂系统首次迁移。已经使用 213 MiB UBI、兼容版本 `1.0` 的 G100P 请按[同布局升级](../README.md#同布局升级)操作。保留配置时使用原 LAN 地址。

1. **离线校验**：`./g100p-migrate-256m.sh --check --dir .`
2. **整片备份（只读）**：
   - 生成脚本：`./g100p-migrate-256m.sh --backup-script --pc-ip PC --dir .`
   - 电脑上：`python3 tftp_recv.py backup 6969`，同时运行 `python3 -m http.server 8000 -d stock`
   - 光猫 Telnet：`cd /tmp && wget http://PC:8000/backup.sh -O backup.sh && sh backup.sh`，等待输出 `BACKUP_OK`
   - 校验：`./g100p-migrate-256m.sh --verify-backup --dir .`，然后把 `backup/` 另存到别处
3. **阶段一（原厂系统；HYF2GQ4UTACAE 需先在电脑端设置 `G100P_HYF_WRITE=1`）**：
   - 生成文件：`./g100p-migrate-256m.sh --prepare --pc-ip PC --dir .`
   - 光猫 Telnet：`cd /tmp && wget http://PC:8000/stage1.sh -O stage1.sh && sh stage1.sh`
   - 这一步把过渡镜像写入空闲的 kernel2 槽，再写入一次性 env，每一步都会回读校验。
   - 必须看到 `STAGE1_OK` 才能执行 `reboot`。
4. **阶段二（内存过渡系统，192.168.1.1，SSH root 无密码）**：
   - 运行 `./g100p-migrate-256m.sh --stage2 --dir .`
   - 它会 ubiformat mtd8、写入最终 env，然后执行 `sysupgrade -n`。
5. 重启后重新获取有线 DHCP 地址，访问 `http://192.168.1.1/`（自动跳转 `/ferro/`，不再使用 `/cgi-bin/luci`）。G100P 全新安装的[初始化脚本](../package/zte/zte-pon-tools/files/99-zte-onu-network)将 LAN 地址设为 `192.168.1.1`。**FerroOS 4.0 全新刷机默认空密码（不是 `password`）**，留空直接登录后按弹窗设置管理员密码；更多排查见 [常见问题与排障速查手册](FAQ_TROUBLESHOOTING_ZH.md)。

## 安全设计

- 阶段一只写两处：kernel2 槽（原厂当前运行的是 kernel1）和 env 所在的那一个块。
- env 是一次性的：U-Boot 先把 `bootcmd` 改回 `zxboot` 并保存，然后才尝试启动过渡镜像。这只能降低阶段一的启动风险，无法保证写入过程中断电后一定能恢复。进入阶段二后原厂分区会被覆盖。
- `mtd_write_strict` / `mtd_erase_strict` 在原厂 mtd1（u-boot，3 MiB）上，只允许操作 `0x280000` 这一个 env 块。
- 阶段一运行前会检查：闪存 ID、分区表、当前运行槽，以及当前 env 与备份逐字节一致。

## 待实机验证

- Linux 7.3 spinand 能否识别 W25N02GV（ID 与上游 W25N02KV 条目一致）：在阶段一的内存启动中验证。
- 原厂 U-Boot V2.0.5P1N1 是否支持 `nand read` / FIT `bootm`：在阶段一验证，失败会自动回退。
- `vid=10` 的 LED 映射：只影响指示灯显示。
