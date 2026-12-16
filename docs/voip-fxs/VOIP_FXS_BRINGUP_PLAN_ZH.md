# ZX279133 语音口接入计划：v2.2.0 发布后

**首个合入版本只提供默认关闭的数字自环和只读清点，不开通电话业务。** G100S-17N3 为 1 个 RJ11，G100P-17N3 为 4 个；这不是芯片封装数量。两块板分别建档、分别验收。禁止套用另一块板的复位、片选、供电或时隙。

## 1. 合入边界与依据

- 依据 `refs/codex_voip_fxs_re.md` 第 3、5、8.4、9、13、14 和本目录的 ELF、DTS。该档案的源码快照是 `01578d75950551ae939afb2b27ad2cb024ec0708`，iStoreOS 25.12.6 / Linux 7.3.8、内核包 release 15；不是对发布后 HEAD 的确认。原厂 5.4 模块只作证据，不能装入 7.3.8。`refs/` 不进源码包或固件。
- 路线图 `HARDWARE_ROADMAP_ZH.md` 第三节把 TDM 归入原厂内核，已被 `tdm.ko` 的实现修正。SSP1 专有 ISI 控制器细节仍缺。TDM 寄存器物理基址来自路线图，窗口取可见最小范围，并非已确认总线资源长度。
- G100S 既有记录是 Si32192 Rev C / `0xaa`，本轮未复测。G100P 可能是两个双通道器件，也可能是其他组合。两板 DTS 未见可证明 SLIC 复位持续拉低的配置；路线图描述不能代替测量。本次不抢占 GPIO68，不解除复位，不挂 SSP1，不写任何 SLIC 地址，不含 LCQC、flyback 固件、启动表、馈电和振铃操作。
- 先在发布后独立工作树核对 tag、补丁序号、`target/linux/zte/zx279133/config-7.3`、DTS 来源、内核哈希与 vermagic。保留 v2.2.0 的签名镜像、DTB、配置、包清单与启动日志。不得调整现网、引导链、分区或已发布镜像。

## 2. 可派工顺序

|工作项|依赖|交付与退出条件|
|---|---|---|
|A 证据与基线|v2.2.0 已发布|两块板分别记录型号、VID、PCB、端口、原厂版本、模块、DT 原始属性；保全基线|
|B 离线合包|A 的源码基线|可选 kmod、两个禁用节点；双板完整编译、ABI 校验、默认固件回归|
|C 板级资源|A 的板卡证据|实测独占 TDM 复位、时钟、IRQ、窗口、隔离；任何不明项阻塞上板|
|D 数字自环|B + C|三格式四通道、超时和停机测试，无升压活动；保留原始计数与波形|
|E 只读实物 ID|C + 单独审查的只读传输|确认封装数量、模式和每路映射；读数两次一致，物理禁止升压|
|F ALSA / 后续电气评审|D + E|另提变更；本阶段不接外线，不提供高压解锁流程|

## 3. Stage 0：原厂只读清点

在原厂系统本地已有的授权 shell 运行下列命令，分别保存两个型号的标准输出。脚本本身只读，不挂载 debugfs，不访问 `/dev/usrline`，不触发原厂初始化，不修改原厂当时的供电状态。缺项记为未知，不为补采而启动任何驱动。

```sh
sh /tmp/zwrt-fxs-probe.sh
```

检查 `boardtype`、`portinfo`、`slicinfo`、`usrline*`、中断、已有 SPI 绑定、DT 原始大端字节和 pinmux。`slicinfo` 的 1/3 是 Silicon Labs 分支（PCM/SPI、ISI），2/4 是 Zarlink 分支（MPI、ZSI）；0 是回退，5/6 不在本驱动支持范围。模块与模式冲突时保留双方，不能按端口数定型。原厂系统可能本来已供电，采集结果不是禁止升压的证明。

清点驱动只解析经审核的历史快照：可选的 `zte,stock-mode` 是单个 u32，`zte,id-snapshot` 为 1 或 2 字节，必须成对出现。两项均缺则记录无证据；错误长度或未知型号不绑定为已识别芯片。驱动不会主动读取总线。每个快照仅表示一颗芯片，不可用来填满整板。

|分支|只读鉴别规则|限制|
|---|---|---|
|Si3219x|Direct Reg 0 与 `0xfc` 后为 `0xa8/0xb8`|`0xaa` 的 revision=2；旧 BSP 名称不是最终型号|
|Si3226x|同一掩码得到 `0xc0`|双通道候选，不代表 G100P 已装|
|Le9642|MPI `0x73` 的返回顺序为 RCN、PCN，PCN=`0x75`|双通道候选，`0x49` 不算 Le9642|

`zx_fxs_probe_id()` 仅提供将来接入已验证读取器的接口；未确认物理抑制时不调用读取器，短读、错误、两次不一致均失败。现有 18 项 profile 只保留符号、节、偏移和长度，不是可下载的寄存器表。任何 `CONFIG_ZX279133_FXS_ENERGIZE` 或对应模块定义都会编译失败；运行时即便同时声称已验证且请求升压也返回 `-EOPNOTSUPP`，其他组合为 `-EPERM`。不能仅改 DT 或传参开通高压。

## 4. 软件集成：默认镜像不自启

从 staging 根目录运行 `python3 -B tests/verify_host.py`。依赖 Python 3、cc、clang（ASan/UBSan）、可解析 AArch64 ELF 的 objdump、make、dtc、fdtget、POSIX sh，另有 ShellCheck 时自动运行。程序使用临时目录，不要求 root。简化父节点的 dtc 检查不代替全量 DTB。

以下是发布后在新工作树操作的命令模板，并非本次已执行的构建。`STAGE` 为本交付目录的绝对路径，`OWRT` 为新工作树。先确认目标包目录不存在；不覆盖已有包。

```sh
set -eu
cd "$OWRT"
pkg=package/kernel/zx279133-voice
test ! -e "$pkg"
mkdir -p "$pkg/src"
cp "$STAGE/drivers/zx279133-tdm/openwrt/Makefile" "$pkg/Makefile"
for d in zx279133-tdm zx279133-fxs-probe; do
    mkdir "$pkg/src/$d"
    cp "$STAGE/drivers/$d/"*.[ch] "$STAGE/drivers/$d/Makefile" \
        "$STAGE/drivers/$d/Kconfig" "$pkg/src/$d/"
done
```

1. 检查发布分支实际生成的 `TARGET_zte_zx279133` 条件。外置包用 `KERNEL_MAKE` 在两个 M 目录编译，两个包独立选择、均不自动加载；内核需有 OF、IOMEM、DMA、COMMON_CLK、RESET_CONTROLLER、模块和 misc 支持。`CONFIG_DEBUG_FS` 仅影响调试读数。若改用树内 Kbuild，则在父目录分别引用 Kconfig 与 Makefile，不要重复编译同名模块。
2. 把 `dts/zx279133-tdm-fxs-overlay.dtsi` 放到目标板 DTS 同目录，**仅在 G100S DTS 末尾 include 一次**。G100P 定义 `G100_FLASH_256M` 后包含 G100S；若发布后继承关系有变，改为按板显式传入端口数。该文件是 CPP include，不是可动态加载的 dtbo。`/soc` 无标签、地址及长度均两格；清点节点在根下。不要把历史 ID 或模式写进默认 DT。
3. 在单独测试配置里用 `make menuconfig` 将 `kmod-zx279133-tdm`、`kmod-zx279133-fxs-probe` 选为 `m`，保留默认镜像的两项未选。依次 `make defconfig`、`make target/linux/compile V=s`、`make package/kernel/zx279133-voice/compile V=s`，最后执行项目全量构建。只使用配套 SDK 和该工作树的内核；不复用旧的 .ko、不改 SSP0、不再打包 ZX279201 已拥有的 SSP 驱动。
4. 从两份完整 DTB 回读 `/soc/audio-controller@14f08000` 和 `/fxs-inventory` 的 status，应均为 disabled；端口数应分别为 1、4。默认镜像无 voice 模块自动加载、无外设复位变化。复查 NPU、ZX279201、MT7993 的 vermagic、符号版本、签名和包依赖，回归 PON、以太网、Wi-Fi、USB、启动与升级。未通过不混入发布分支。

## 5. 上板之前必须补齐的事实

|资源|本阶段值|放行条件|
|---|---|---|
|TDM1|`0x14f08000`，最小窗口 `0x78`|原厂 DT 复核真实范围、IRQ 号、触发类型、父控制器和 DMA 地址域|
|时钟|`tdmclk`；ISI 再需 `isiclk`，ZSI 再需 `zsiclk`|确认 LSP1 provider、ID、父时钟、独占性和输出实测；不借用 SSP0 ID|
|复位|`reset-names = "tdm"`|核实独占 TDM 复位线，不得共享 SLIC/SSP；实测启动、卸载、掉电状态|
|引脚与电源|不配置 pinctrl 和 mux|按板确认封装、连接器、片选和复位，外线断开；物理抑制升压，独立仪器确认，保留波形|
|传输|SSP1 候选基址 `0x14f06000`|原厂 `0x2000` 非已验证主线 SPI 传输；时序和路由未证实前不绑定，不并发 SPI|

仅限隔离台架的另一份 DT，补齐资源并明确 `zte,loopback-mode` 为 `pcm`、`zsi` 或 `isi`，且 `zte,digital-isolation-verified` 必须为单个值为 1 的 u32；默认片段没有该声明。该值是集成者的物理核验声明，不是电气保护，不允许从板名推断。TDM 只做内部回环，FXS 节点保持 disabled。没有上述条件则止步于主机测试。

## 6. Stage 1：数字自环验收

- `tdm.ko` 中 `zx_axi_tdm_setup@0x2f44`、`tdm_irq_handler@0x2690`、`zx_axi_tdm_reset@0x314c` 是寄存器时序依据。只访问 23 个命名字，`0x74` 为最后一字，跳过 `0x24` 和 `0x2c..0x40`。软件写掩码仅允许已使用的值，不等于厂家给出的完整可写位表。启动前必须回读 timing bit 22 为 1。非 ISI 请求 2,046,875 Hz，ISI 请求 1,023,437 Hz 和 12,281,250 Hz，不能用四舍五入替代实测。
- 32 位一致性 DMA 分配 `0x1510` 字节，每向四周期；RX 起点 0，TX 起点 `0xa80`。步长 672，载荷 640，尾部 32 字节保护，`0x1500..0x150f` 不提交。首发 0、1，完成 0 后补 2。每周期 80 帧 × 4 路 × 2 字节，计数 `0x9f`。通道字节位置 `8*n + 2*c`，G.711 传入已编码的 A/µ-law 字节，空位分别填 `0xd5/0xfe`；S16_LE 上总线交换两字节。没有 16 kHz 四通道模式。
- `INT_EN=0x1fc0` 与错误掩码 `0x19cc` 不同，仅对已知状态位按推定 W1C 回写。先处理错误，不将错误同帧计为有效完成。提交要求状态 bit 0 清零，停机还要求两向 bit 2 清零，每次最多 100 轮。复位只针对 TDM；单次测试最多恢复三次。若无法静止，禁止再提交、复位和释放该 DMA 分配；本次绑定锁死，不能靠重新绑定验证安全，需停止测试并按台架流程完全断电排查。
- 已核验台架加载后，`/sys/bus/platform/drivers/zx279133-tdm/<设备名>/selftest` 接受具有 `CAP_SYS_ADMIN` 的 `alaw`、`ulaw`、`s16_le` 或 `stop`。先停再换模式。`cat /dev/zx279133-tdm` 每次打开返回一份统计快照；已挂载 debugfs 时 `/sys/kernel/debug/zx279133-tdm/registers` 只读。禁止用裸 MMIO 工具写寄存器。
- 每个格式记录开始、结束快照差值、IRQ 时间戳和时钟；每方向 80/8000 = 10 ms，不预设合并后的 IRQ 必为 200 Hz。四路同时跑独立图案，各连续 30 分钟，TX/RX 必须持续增长，错序、串道、数据错、保护区变化、意外恢复、DMA 错误和高压活动均为零。验证停启、卸载重载、缺资源拒绝绑定；仅在仿真中注入卡忙与复位失败。无高压活动必须用独立仪器判定，不能根据软件计数推断。

## 7. 回退与后续

1. 正常停机先写 `stop`，核验计数停止、进程控制为 0，确认静止后再卸载；出现 locked、DMA 超时或电气异常时停止实验，不能反复卸载重载。恢复已验签的基线镜像和同版本 kmod、DTB，确认复位和电气状态，再跑默认镜像回归。不要单换一个模块。
2. 源码回退按独立提交逆序撤销 DTS 引用、包和驱动；本目录的 `evidence/rollback.py` 仅回退本次 staging 清单，不是刷机脚本。保留原始证据和失败记录。
3. 未来音频层通过 `zx_pcm_ops` 的 produce、consume、elapsed 对接 ALSA；当前没有注册声卡。先支持 8 kHz、80 帧、4 周期和 S16_LE，按板暴露物理通道，再核对压扩编码。SPI/ISI 与恢复共用仲裁、牵涉 SLIC 的任何上电路径、线路状态机、模拟保护和用户态 SIP/IMS 均需独立设计与新验收，不能以本次数字测试代替。
