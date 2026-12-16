# ZX279133 语音口（VoIP / FXS / SLIC）社区开发分支（WIP）

> [!WARNING]
> **当前分支仅供有实体 RJ11 座机与硬件调试条件的社区开发者继续完善，默认不合入 `main` 发布固件。**
> 维护者手头暂无实体固话座机，因此将已完成的前期逆向档案、Stage 0/1 安全骨架驱动与接入路线整理至独立分支 `wip/voip-fxs`，欢迎有需要和有硬件条件的朋友在此基础上继续提交 PR！

## 本分支已包含的成果（纯开源，不含任何原厂闭源二进制）

| 目录 / 文件 | 说明 |
| --- | --- |
| `docs/voip-fxs/VOIP_FXS_REVERSE_ENGINEERING_ZH.md` | ZX279133 TDM1 / SSP1 / SLIC (`Si32192` / `Le9642`) 逆向技术分析报告 |
| `docs/voip-fxs/VOIP_FXS_BRINGUP_PLAN_ZH.md` | 分阶段安全点亮与验收计划（Stage 0 只读清点 → Stage 1 数字自环 → 后续电气/ALSA/SIP） |
| `package/kernel/zx279133-voice/` | 可选 OpenWrt 内核模块包（默认不启用）：`zx279133-tdm`（TDM1 DMA 引擎与数字自环）+ `zx279133-fxs-probe`（只读清点与高压互锁骨架） |
| `target/linux/zte/files/arch/arm64/boot/dts/zte/zx279133-tdm-fxs-overlay.dtsi` | 默认 `status = "disabled"` 的设备树片段（未在默认板级 DTS 中启用） |
| `tools/g100s-17n3/zwrt-fxs-probe.sh` | 原厂系统只读硬件清点采集脚本 |
| `tests/voip-fxs/test_tdm_driver.c` | TDM 寄存器布局、DMA 打包（A-law / µ-law / S16_LE）与自环主机单元测试 |

## 后续待社区补齐的工作（欢迎 PR）

1. **板级硬件资源实测补齐**：确认 G100S-17N3（1 口 RJ11，历史记录 `Si32192 Rev C / 0xaa`）与 G100P-17N3（4 口 RJ11）在原厂 DTB 中的精确 TDM1 IRQ、LSP1 时钟/复位 ID，以及 SSP1 (`0x14f06000`) 专有 ISI/ZSI 总线时序。
2. **Stage 1 真机数字自环与只读芯片 ID 验证**：在 Linux 7.3.8 上编译测试 `kmod-zx279133-tdm` 与 `kmod-zx279133-fxs-probe`。
3. **SLIC 电气安全与振铃驱动**：实测并实现 Si32192/对应 SLIC 芯片的 LCQC 校准、flyback 高压升压（注意 70–90V 振铃高压安全，务必在有保护与测量条件下进行）、摘挂机检测与 DTMF 收发。
4. **用户态 VoIP / IMS 协议栈与 LuCI 页面**：接入 Asterisk / PJSIP / 运营商语音 VLAN 与 IMS 鉴权配置。

## 安全说明

- 本分支**不包含任何 SLIC 高压升压写寄存器逻辑**，驱动层编译期与运行期均带有高压互锁（禁止无验证直接升压）。
- 切勿直接将 G100S（1 口）与 G100P（4 口）的复位、片选、供电或时隙参数混用。
