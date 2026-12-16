# ZX279133 VoIP/FXS reverse-engineering dossier and Linux 7.3.8 implementation blueprint

**The TDM engine is substantially recoverable from `tdm.ko`. The existing hardware roadmap is incorrect about that part.** The more significant remaining blockers are the SSP1 proprietary ISI implementation, the runtime board-description tables, and electrical validation of the SLIC power circuit.

I inspected all eleven requested files, cross-checked symbol providers across all 44 kernel modules, decoded AArch64 relocations and instructions, examined the ARM32 userspace dispatch logic, and checked the target repository.

No hardware was accessed or energized. The workspace is read-only, so the dossier and reproducible extraction code are delivered inline; no repository changes or separate verification-record file were written.

## Evidence classification

- **[VERIFIED: ELF]** — directly established from binary data, relocations or disassembly.
- **[VERIFIED: SOURCE]** — established from the current target repository.
- **[HW: PRIOR]** — previously measured hardware evidence recorded in the repository; not independently repeated this round.
- **[INFERRED]** — supported by evidence, but requires confirmation.
- **[OPEN]** — insufficient evidence to establish the fact.

All module function addresses below are hexadecimal offsets relative to `.text`, unless another section is specified. Userspace executable addresses are ELF virtual addresses.

---

# 1. Executive findings

| Component | Finding | Evidence |
|---|---|---|
| G100S-17N3 | One Si32192, previously observed ID `0xaa` | HW: PRIOR; ELF consistent |
| G100P-17N3 | Four FXS ports specified; exact fitted SLIC population unresolved | OPEN |
| Si3219x support | Complete substantial initialization, calibration and LCQC patch implementation present | VERIFIED: ELF |
| Si3226x support | Separate dual-channel flyback initialization implementation present | VERIFIED: ELF |
| Si3228x support | Identification code present; working initialization path not established | VERIFIED: ELF |
| Le9642/Le9641 support | VP886-family implementation, device identification and operating profiles present | VERIFIED: ELF |
| TDM register map | 23 named registers recovered across a `0x78`-byte register window | VERIFIED: ELF |
| TDM DMA | Four RX and four TX buffers, hardware-managed DMA | VERIFIED: ELF |
| TDM IRQ handling | Interrupt bits, completion processing and recovery recovered | VERIFIED: ELF |
| SSP1 ISI | Client protocol recovered; controller-specific framing remains unresolved | PARTIAL |
| PCM | G.711 A-law, µ-law, linear and wideband software paths recovered | VERIFIED: ELF |
| DTMF | Software detector in `voip_codec.ko` | VERIFIED: ELF |
| Linux 7.3.8 port | Technically feasible as a staged clean implementation | DESIGN |
| Hardware acceptance | Neither board verified this round | OPEN |

**The immediate development target should be an isolated TDM loopback driver, not an energized FXS driver.** This allows a substantial part of the implementation to be validated without bringing up the high-voltage converter.

---

# 2. Source and binary baseline

## 2.1 Target repository

Repository:

`<repo-root>`

Current Git HEAD:

```text
01578d75950551ae939afb2b27ad2cb024ec0708
```

[VERIFIED: SOURCE]

| Item | Current value |
|---|---|
| Distribution baseline | iStoreOS 25.12.6 |
| Kernel | Linux 7.3.8 |
| Kernel package release | 15 |
| Architecture | AArch64 / Cortex-A53 |
| Kernel patch directory | `target/linux/zte/patches-7.3/` |
| Target configuration | `target/linux/zte/zx279133/config-7.3` |

`target/linux/generic/kernel-7.3` specifies:

```makefile
LINUX_VERSION-7.3 = .8
LINUX_KERNEL_HASH-7.3.8 = 92e118f37ec9971bb20f91144cc5907fac4af7899f60109681ce2462e0e22eec
```

The current G100P DTS includes the G100S DTS at line 38. It does not independently describe the different telephony hardware.

## 2.2 Stock binary inventory

[VERIFIED: ELF]

The eight kernel modules are unstripped AArch64 ELF relocatable objects with:

```text
vermagic=5.4.196 SMP mod_unload aarch64
```

The stock kernel ABI is therefore **5.4.196, not 7.3.8**. These modules cannot simply be reused on the new kernel.

| File | Bytes | SHA-256 prefix |
|---|---:|---|
| `tdm.ko` | 59,160 | `8927641e6c3a6f21` |
| `bspdriver.ko` | 187,712 | `bd7de9fdcafd76b4` |
| `plat_132.ko` | 754,576 | `40457cf7c5d7be99` |
| `slc/usrline.ko` | 312,288 | `f49b7202accafe13` |
| `slc/usrline_zlk.ko` | 576,656 | `f8a3b5713a8b7624` |
| `dsp_dev.ko` | 165,464 | `a867b3bc769ef18c` |
| `voip_codec.ko` | 362,496 | `371d6f3cb2e63d91` |
| `kudp.ko` | 22,808 | `2ec742bed17a1866` |
| `bin/slctool` | 12,664 | `043cc4b4a3c6a01f` |
| `bin/voip` | 1,743,680 | `3dfd3d6d08b5c46a` |
| `bin/voipstat` | 486 | `8b6fa70fc3ce1a35` |

Two important corrections:

- `bin/slctool` and `bin/voip` are **stripped ARM32 EABI5 executables**, dynamically linked through `/lib/ld-linux.so.3`.
- `bin/voipstat` is a shell script checking for 15 expected process/task names. It is not a hardware diagnostic executable.

The kernel modules contain symbol tables but no DWARF/BTF type information. Structure sizes below are established from allocation sizes, symbol sizes, strides and field accesses, not recovered original C declarations.

---

# 3. Board topology

## 3.1 The actual board-selection mechanism

**[VERIFIED: ELF] `bspdriver.ko` does not contain the authoritative per-VID board descriptors.**

It imports a global pointer named:

```c
current_board
```

The following functions establish the relevant portions of the structure.

| Function | Offset | Size | Purpose |
|---|---:|---:|---|
| `board_type_acquire` | `0x1b30` | `0x10` | Reads board-description pointer |
| `CspGetBoardDesInfo` | `0x1e80` | `0x28` | Returns board + `0x10` |
| `CspGetSlicInfo` | `0x1ea8` | `0x28` | Returns board + `0x120` |
| `proc_slicinfo_read` | `0x2308` | `0xcc` | Exposes SLIC mode |
| `proc_portinfo_read` | `0x27f0` | `0x194` | Exposes port capabilities |
| `verify_slicinfo` | `0x5338` | `0x3c8` | Hardware identification attempts |
| `spi_chipid_get` | `0x62a0` | `0x58` | Logical port → CS/channel |
| `board_ability_identify` | `0xaf38` | `0x180` | Copies board capabilities |

### Reconstructed board fields

| Offset | Type | Interpretation |
|---|---|---|
| `+0x18` | pointer | Board type/name |
| `+0x2c…0x40` | 6 × `u32` | Pinmux configuration words |
| `+0x48` | pointer | GPIO mapping table |
| `+0x54` | `s8` | GPIO information count |
| `+0x58` | field | LED-related count |
| `+0x60` | pointer | GPIO information elements |
| `+0x68` | `0x28` bytes | Port capabilities |
| `+0x72` | `u16` | POTS port count |
| `+0x8e` | `u16` | Capability named `slic` |
| `+0x120` | `u32` | SLIC interface mode |
| `+0x130` | array | Per-port channel/CS mappings |

The POTS count is independently established by:

```text
board_ability_identify+0x94
    current_board + 0x68 → sPortsInfo

.text+0xb018
    ldrh w10, [x19, #0xa]

.text+0xb070
    strh w10, [x0, #0x58]
```

The corresponding relocation at `.data+0x2b60` resolves to the string `pots` in `sPortDescTbl`.

### `spi_chipid_get()` is not a chip-ID transaction

This is one of the most important findings.

The reconstructed behavior of `bspdriver.ko:.text+0x62a0` is:

```c
int spi_chipid_get(u8 port, u8 *cs, u8 *channel)
{
    if (!cs || !channel)
        return -1;

    if (port >= read_u16(current_board + 0x72))
        return -1;

    *channel = read_u32(current_board + 0x130 + port * 8);
    *cs      = read_u32(current_board + 0x134 + port * 8);

    return 0;
}
```

It performs no SPI access.

Each mapping entry is eight bytes:

```c
struct stock_slic_port_map {
    u32 channel;
    u32 chip_select;
};
```

Consequently, discovering four valid logical ports does not independently establish whether the board has two dual-channel devices or four single-channel devices.

## 3.2 Stock userspace driver selection

[VERIFIED: ELF]

`bin/voip` reads:

```text
/proc/capability/slicinfo
```

At VA `0x1ef7c`, the function identified by its diagnostic string `GetSlicType` parses:

```c
"%*250[^:]: %d"
```

The dispatch logic is at `0x1f0d0–0x1f100`, with an ARM jump table at `0x1f104`.

The decoded selection is:

| SLIC mode | Loaded driver | Implementation |
|---:|---|---|
| 0 | `usrline.ko` | Default/fallback |
| 1 | `usrline.ko` | Silicon Labs PCM/SPI branch |
| 2 | `usrline_zlk.ko` | Zarlink/Legerity branch |
| 3 | `usrline.ko` | Silicon Labs ISI branch |
| 4 | `usrline_zlk.ko` | Zarlink ZSI branch |
| 5 | DXS driver stack | Separate implementation |
| 6 | `usrline_sai.ko` | Saisi implementation |

The jump-table entries were independently decoded and checked for all seven cases.

After loading the selected driver:

```text
0x1f0b4  open("/dev/usrline", ...)
0x1f188  call preconfiguration routine
0x1f198  ioctl(fd, 1, 0)
```

The last operation is `SLIC_DEV_INIT`, not a passive identification request.

This makes the original `/proc/capability/slicinfo` value from a G100P particularly valuable: it immediately distinguishes the principal driver families.

## 3.3 Chip identification paths

### Silicon Labs

`slc/usrline.ko:VerifyChipID`, offset `0xc390`, size `0xd4`.

The function reads direct register zero and dispatches on:

```c
id & 0xfc
```

The jump table is at `.rodata+0xa8c`.

| Masked ID | Logged family | Internal type |
|---:|---|---:|
| `0xa0` | Si3217x | 4 |
| `0xa8` | Si3219x | 8 |
| `0xb8` | Si3219x | 8 |
| `0xc0` | Si3226x | 5 |
| `0xc8` | Si3228x | 7 |
| `0xd0` | Si3228x | 7 |

More precise identification occurs in:

```text
Si3219x_GetChipInfo
.text+0xf19c
size 0xe4
```

It extracts:

```c
revision = id & 7;
part_bits = (id >> 3) & 7;
```

Its lookup maps:

```text
part_bits 5 → 0x29
part_bits 7 → 0x2a
```

For the previously recorded G100S ID:

```text
0xaa & 7        = 2
(0xaa >> 3) & 7 = 5
```

Result: internal device type `0x29`, revision code `2`.

There is a diagnostic inconsistency: `bspdriver.ko:verify_slicinfo` uses an older identification table at `.rodata+0xd8` and labels the `0xa8/0xb8` family as `Si3218x`. The dedicated Silicon Labs driver's more specific identification path labels it `Si3219x`.

The generic BSP log should therefore not override the dedicated driver or physical package identification.

### Zarlink/Microsemi

`slc/usrline_zlk.ko:DeviceNotExite`:

```text
.text+0xb418
size 0x1cc
```

It performs a two-byte revision/product-code read using MPI command `0x73`.

| RCN | PCN | Identification | Channel count stored |
|---:|---:|---|---:|
| `0x04` | `0xb3` | 88266 | 2 |
| `0x04` | `0xb0` | 88262 | 2 |
| `0x04` | `0xb7` | 88286 | 2 |
| — | `0x75` | 9642 | 2 |
| — | `0x49` | 9641 | 1 |

`bspdriver.ko` additionally recognizes RCN `2`, PCN `0x77` as 9622.

The ZLK driver's initialization implementation is strongest for the VP886-family device types corresponding to 9641/9642. Recognition of an ID alone does not establish full initialization support for every logged family.

Microchip independently documents the [Le9642 as a dual-channel, four-wire ZSI device](https://www.microchip.com/en-us/product/LE9642).

## 3.4 G100P versus G100S conclusions

| Property | G100S, VID 14 | G100P, VID 10 |
|---|---|---|
| Physical FXS ports | 1 — prior hardware evidence | 4 — supplied board description |
| Fitted SLIC | Si32192 — prior hardware evidence | **Not established** |
| Direct register 0 | `0xaa` — prior measurement | Unknown |
| Interface | Three-wire ISI | Unknown |
| SLIC mode | 3, consistent with roadmap and code | Unknown |
| Reset | GPIO68, prior hardware evidence | Unknown |
| Chip count | 1 | Unknown |
| CS/channel mapping | Requires original table for exact confirmation | Requires original table |

### Which G100P configurations remain credible?

| Candidate | Assessment |
|---|---|
| 2 × Si3226x | Strong software support; dedicated dual-channel initialization exists |
| 2 × Le9642 | Strong software support; explicitly supported two-device/four-line layout |
| 2 × Si3228x | Identification present, but full initialization not established |
| 4 × Si32192 on one ISI daisy chain | **Ruled out by the interface specification** |
| Four independent single-channel devices | Would require independently demonstrated routing/interfaces |

Skyworks specifies that Si3219x ISI is point-to-point, not a multidrop daisy-chain interface. See [Si3219x datasheet, section 5.1](https://www.skyworksinc.com/-/media/SkyWorks/SL/documents/public/data-sheets/Si3219x-datasheet.pdf#page=22).

The presence of four software channel entries is not evidence of four physical Si32192 devices.

---

# 4. GPIO, pinmux and SSP1

## 4.1 SLIC reset

[VERIFIED: ELF]

There are two reset paths.

### BSP reset

```text
bspdriver.ko
slic_reset_init @ 0x89c8, size 0x54
do_cmd_set      @ 0x86c8, size 0x78
```

Logical sequence:

```c
do_cmd_set(0x15, 1, 0);
/* 100 iterations of stock delay primitive */
do_cmd_set(0x15, 0, 0);
```

For the active mapping, this translates into low followed by high.

### Silicon Labs reset

```text
slc/usrline.ko
SlicHardReset @ 0x0008, size 0x50
```

```c
gpio_line_set(0x15, 0);
gpio_line_set(0x6c, 0);
msleep(1);

gpio_line_set(0x15, 1);
gpio_line_set(0x6c, 1);
msleep(10);
```

**`0x15` and `0x6c` are logical GPIO identifiers, not physical SoC GPIO numbers.**

`bspdriver.ko:gpio_line_set@0x7cc0` resolves them through:

```c
entry = *(current_board + 0x48) + logical_id * 0x18;
```

Recovered entry fields:

| Offset | Meaning |
|---|---|
| `+0x00` | Raw GPIO |
| `+0x0c` | Entry enabled; must equal 1 |
| `+0x10` | GPIO name pointer |
| Size | `0x18` bytes |

The second logical reset entry provides a plausible mechanism for boards with two physical SLICs, but its existence does not establish that VID 10 populates it.

## 4.2 Pinmux functions

[VERIFIED: ELF + SOURCE]

The BSP contains human-readable alternate-function tables. These can be combined with `110-pinctrl-zx279133.patch` and the target `zx279133.dtsi`.

Pinmux base:

```text
0x10e20000
```

### MUX0 — PCM1 / ZSI1 / ISI1

| Pad | Bits | Selector 1 | Selector 2 | Selector 3 | Selector 4 |
|---|---|---|---|---|---|
| `p0-1` | `[5:3]` | PCM1_CLK | ZCLK1 | GPIO2 | MSIF1_PSCLK |
| `p0-2` | `[8:6]` | PCM1_FS | ZSYNC1 | GPIO3 | UART2_RTS |
| `p0-3` | `[11:9]` | PCM1_TXD | ZMOSI1 | GPIO4 | MSIF1_PS_DATA_O |
| `p0-4` | `[14:12]` | PCM1_RXD | ZMISO1 | GPIO5 | MSIF1_PS_DATA_I |

Corresponding BSP symbols:

```text
.data+0x10d0  mux0_field3to5
.data+0x1110  mux0_field6to8
.data+0x1150  mux0_field9to11
.data+0x1190  mux0_field12to14
```

[INFERRED] The G100S three-wire configuration recorded in the roadmap corresponds to selector 4 on `p0-1`, `p0-3`, and `p0-4`.

It does not require assigning `p0-2` to the same selector.

### MUX1 — conventional SSP1

Register:

```text
0x10e20004
```

| Pad | Bits | Selector 0 | GPIO alternative |
|---|---|---|---|
| `p1-5` | `[14:12]` | SSP1_FS0 | GPIO20, selector 3 |
| `p1-6` | `[17:15]` | SSP1_FS1 | GPIO21, selector 3 |
| `p1-7` | `[20:18]` | SSP1_TXD | GPIO22, selector 3 |
| `p1-8` | `[22:21]` | SSP1_RXD | GPIO23, selector 1 |
| `p1-9` | `[24:23]` | SSP1_SCLK | GPIO24, selector 2 |

BSP symbols are located at `.data+0x13b0`, `0x13f0`, `0x1430`, `0x1470`, and `0x1490`.

### GPIO68

The G100S roadmap records:

```dts
reset-gpios = <&gpio4 4 GPIO_ACTIVE_LOW>;
```

The corresponding alternate-function entry is:

```text
mux4_field10
.data+0x1940
selector 0 = gephy_led_l2
selector 1 = GPIO_68
```

The target DTS GPIO ranges associate this with pinctrl pad `p4-8`, register `0x10e20010`, bit 10.

## 4.3 Chip selects

[VERIFIED: ELF]

```text
bspdriver.ko
zx_ssp_set_cs_en   @ 0x68f8
zx_ssp_unset_cs_en @ 0x6950
```

The conventional GPIO-select operations are:

| Logical CS | GPIO20 | GPIO21 |
|---|---:|---:|
| 0 selected | 0 | 1 |
| 1 selected | 1 | 0 |
| 0 deselected | 1 | unchanged |
| 1 deselected | unchanged | 1 |

However:

```text
spi_init @ 0x6d28
```

constructs the device name `spi1.0`, and `get_spi_device_by_chip_select@0x6358` searches for a zero-valued hardware chip-select field.

Therefore, the BSP can implement external selection through GPIO while sharing a controller device. This does not prove those GPIO lines are routed to SLICs in either particular board.

## 4.4 Telephone LEDs

[VERIFIED: SOURCE]

The current G100S DTS, lines 133–137, associates `LED_PHONE1..4` with the disabled PCA9535 at `0x22`.

The BSP GPIO translation functions establish:

| Virtual GPIO | Expander |
|---|---|
| 160–175 | PCA9535 at `0x21` |
| 176–191 | PCA9535 at `0x22` |

Relevant functions:

```text
zte_gpio_set_value_9535 @ 0x7950
zte_gpio_set_value_new  @ 0x84f0
```

**The bit-level PHONE1–PHONE4 assignments remain unproven.**

The existing DTS deliberately disables the second expander because it also controls MT7993 power and reset. The implementation must preserve that behavior until the original GPIO mapping and latched output state are fully understood.

Do not enable the entire expander simply to implement telephone LEDs.

---

# 5. ZX279133 TDM engine

## 5.1 The engine is implemented in `tdm.ko`

The relevant stock functions are:

| Symbol | `.text` | Size |
|---|---:|---:|
| `tdm_register_client_two` | `0x0e04` | `0x68` |
| `tdm_set_loopinner_two` | `0x0ea8` | `0x34` |
| `tdm_set_pcm_mode_two` | `0x140c` | `0x84` |
| `zx_read_buff` | `0x1500` | `0x110` |
| `zx_write_buff` | `0x1610` | `0x118` |
| `axi_rx_process` | `0x1728` | `0x318` |
| `axi_tx_process` | `0x1a40` | `0x314` |
| `dump_tdm_reg_two` | `0x1d54` | `0x278` |
| `dump_tdm_status_two` | `0x1fcc` | `0x4dc` |
| `zx_tdm_init_mode_sel` | `0x24a8` | `0x14c` |
| `tdm_irq_handler` | `0x2690` | `0x658` |
| `zx_axi_tdm_buf_init` | `0x2d10` | `0xe8` |
| `_zx_tdm_pclk_setup` | `0x2df8` | `0x120` |
| `zx_axi_tdm_setup` | `0x2f44` | `0x208` |
| `zx_axi_tdm_reset` | `0x314c` | `0x11c` |
| `zx_tdm_resetup` | `0x3268` | `0x48` |
| `zx_tdm_init_pinctrl` | `0x32f4` | `0xc4` |
| `zx_tdm_init_all` | `0x33b8` | `0x130` |
| `zx_tdm_probe_two` | `0x34e8` | `0x254` |

The module's initialization function installs the `_two` implementations into `stTdm`, a `0x88`-byte dispatch object at `.bss+0x20`.

The compatible table `zte_tdm_match`, `.rodata+0x78`, contains:

```text
zte,zx279132-tdm
zte,zx27912x-tdm
zte,zx27913x-tdm
```

This is direct evidence that the TDM controller implementation is present in the supplied module.

## 5.2 Recovered register map

The map was recovered using `dump_tdm_reg_two`, which copies `0x78` bytes from the mapped MMIO base and prints selected words using individually relocated format strings.

The base `0x14f08000` comes from the hardware roadmap, not a hardcoded address in this module.

| Offset | Physical address | Stock register name | Recovered behavior |
|---:|---:|---|---|
| `00` | `14f08000` | TDM_VERSION | Version |
| `04` | `14f08004` | TIMING_CONTRL | Framing, loopback |
| `08` | `14f08008` | OFFSET | TX/RX offset configuration |
| `0c` | `14f0800c` | TX_FIFO_CTRL | TX FIFO initialization |
| `10` | `14f08010` | RX_FIFO_CTRL | RX FIFO initialization |
| `14` | `14f08014` | TX_FIFO_STATUS | TX status |
| `18` | `14f08018` | RX_FIFO_STATUS | RX status |
| `1c` | `14f0801c` | INT_EN | Interrupt enable |
| `20` | `14f08020` | INT_STATUS | Interrupt status/acknowledgement |
| `24` | `14f08024` | Unknown | Not decoded |
| `28` | `14f08028` | F_COUNTER1 | Frame counter |
| `2c–40` | `14f0802c–40` | Unknown | Six unnamed words |
| `44` | `14f08044` | TS_MASK0 | Timeslot mask |
| `48` | `14f08048` | TS_MASK1 | Timeslot mask |
| `4c` | `14f0804c` | TS_MASK2 | Timeslot mask |
| `50` | `14f08050` | TS_MASK3 | Timeslot mask |
| `54` | `14f08054` | PROCESS_CTRL | Engine start/stop |
| `58` | `14f08058` | TX_DMA_SADDR | TX DMA source |
| `5c` | `14f0805c` | TX_DMA_CNT | TX transfer count |
| `60` | `14f08060` | TX_DMA_STA | TX DMA submission/status |
| `64` | `14f08064` | RX_DMA_DADDR | RX DMA destination |
| `68` | `14f08068` | RX_DMA_CNT | RX transfer count |
| `6c` | `14f0806c` | RX_DMA_STA | RX DMA submission/status |
| `70` | `14f08070` | DEBUG1 | Debug |
| `74` | `14f08074` | DEBUG2 | Debug |

This is the recovered operational register map, not a complete vendor register specification. The seven unnamed words must remain untouched.

## 5.3 Probe and clock initialization

[VERIFIED: ELF]

`zx_tdm_probe_two` executes:

```text
0x352c  zx_tdm_init_all()
0x3534  zte_get_slic_info()
0x3550  allocate 0x3640-byte device state
0x35d8  zx_axi_tdm_buf_init()
0x35f4  of_iomap(node, 0)
0x3624  of_irq_get(node, 0)
0x365c  PROCESS_CTRL = 0
0x3684  mode-3 clock setup
0x3694  other-mode clock setup
0x36c0  request_threaded_irq()
0x36e0  irq_set_affinity_hint()
0x36ec  optional lookup of tdm_control_func
0x3708  zx_axi_tdm_setup()
```

The clock names are explicitly present:

```text
tdmclk
zsiclk
isiclk
```

The initial reset provider is obtained using:

```c
devm_reset_control_array_get(...)
```

### Requested clock frequencies

| Mode | TDM clock request | Additional clock | Mode configuration |
|---|---:|---|---|
| 3 — ISI | 1,023,437 Hz | `isiclk` = 12,281,250 Hz | index 2 |
| 4/5 | 2,046,875 Hz | Enable `zsiclk` | index 1 |
| Other | 2,046,875 Hz | None observed | index 0 |

These are the exact integer constants in the code:

```text
0x000f9dcd = 1,023,437
0x001f3b9b = 2,046,875
0x00bb65a2 = 12,281,250
```

They must not be silently replaced by rounded nominal values before measuring the actual clock-provider output.

### Device-tree properties

`zx_tdm_init_mode_sel@0x24a8` parses:

```dts
voip-mode-mux = <&syscon register_offset lsb width>;
voip-mode-config = <pcm_value zsi_value isi_value>;
```

The register field is constructed as:

```c
msb = lsb + width - 1;
```

The three mode values are retained as bytes.

**Missing:** the original phandle, register offset, bit position, field width and three mode values.

The module also contains lookup strings for:

```text
isi_pins
zsi_pins
pcm_pins
```

However, `zx_tdm_init_pinctrl` is not referenced by the normal probe path, and no `pinctrl_select_state` import was found.

`slic_mode_pinmux_init@0xfcc` merely prints the diagnostic indicating that TDM does not configure the pinmux.

This supports the conclusion that another component performs the actual board pin configuration.

## 5.4 DMA geometry

[VERIFIED: ELF]

`zx_axi_tdm_buf_init@0x2d10` allocates:

```c
dma_alloc_attrs(dev, 0x1510, &dma_handle, ..., 0);
```

The region is initialized with `0xd5`.

### Buffer layout

```text
DMA base D

D+0000   RX period 0
D+02a0   RX period 1
D+0540   RX period 2
D+07e0   RX period 3

D+0a80   TX period 0
D+0d20   TX period 1
D+0fc0   TX period 2
D+1260   TX period 3

D+1500   RX producer index
D+1504   TX producer index
D+1508   Completed RX index
D+1510   End
```

| Parameter | Value |
|---|---:|
| DMA allocation | `0x1510` = 5,392 bytes |
| Period stride | `0x2a0` = 672 bytes |
| Active period payload | `0x280` = 640 bytes |
| Padding per period | `0x20` = 32 bytes |
| Periods per direction | 4 |
| Channels | 4 |
| Narrowband frames per period | 80 |
| Hardware DMA count | `0x9f` |

The relationship is exact:

```text
(0x9f + 1) × 4 = 640 bytes
80 frames × 8 bytes = 640 bytes
```

This is consistent with a word-count-minus-one DMA counter.

### Recovered device-state structure

`zx_tdm_probe_two` allocates `0x3640` bytes.

| Offset | Field |
|---|---|
| `+0x0000` | IRQ |
| `+0x0008` | MMIO base pointer |
| `+0x0010` | DMA address |
| `+0x0018` | DMA CPU pointer |
| `+0x0020` | Four PCM mode words |
| `+0x0030` | Channel count, initialized to 4 |
| `+0x0038` | RX DSP buffer area |
| `+0x1438` | TX DSP buffer area |
| `+0x2838…2844` | Software buffer indices |
| `+0x2868` | RX synchronization pointer |
| `+0x2870` | TX synchronization pointer |
| `+0x32f8` | Last error status |
| `+0x32fc` | IRQ count |
| `+0x334c` | Recovery-in-progress flag |
| `+0x3600` | RX completion-related object |
| `+0x3620` | TX completion-related object |

The hardware DMA address registers are written with 32-bit stores. The new driver should establish a 32-bit DMA mask before allocating buffers.

## 5.5 Exact operational initialization sequence

The following is a reconstruction of the observable behavior of `zx_axi_tdm_setup@0x2f44`, not a hardware-tested replacement driver.

```c
PROCESS_CTRL = 0;

TIMING_CONTRL = 0;
TIMING_CONTRL = pcmtype == 3
              ? 0x00200783
              : 0x00200f83;

OFFSET = 0x00010001;

TS_MASK0 = 0xff;
TS_MASK1 = 0;
TS_MASK2 = 0;
TS_MASK3 = 0;

TX_FIFO_CTRL = 1;
RX_FIFO_CTRL = 1;
TX_FIFO_CTRL = 0;
RX_FIFO_CTRL = 0;

TX_FIFO_CTRL |= 0x1e;
RX_FIFO_CTRL |= 0x1e;

TX_DMA_CNT = 0x9f;
RX_DMA_CNT = 0x9f;

TX_DMA_SADDR = D + 0x0a80;
TX_DMA_STA |= 1;

RX_DMA_DADDR = D;
RX_DMA_STA |= 1;

INT_EN = 0;
INT_STATUS = 0xffffffff;
INT_EN |= 0x1fc0;

PROCESS_CTRL |= 7;

TX_DMA_SADDR = D + 0x0d20;
TX_DMA_STA |= 1;

RX_DMA_DADDR = D + 0x02a0;
RX_DMA_STA |= 1;
```

The original performs several of the above operations as individual read-modify-write instructions. The constants shown represent the resulting configuration.

The first two DMA periods are submitted during startup.

## 5.6 Interrupt handling

`tdm_irq_handler@0x2690`

| Bit | Mask | Interpretation |
|---:|---:|---|
| 2 | `0x0004` | TX FIFO underrun |
| 3 | `0x0008` | RX FIFO overrun |
| 6 | `0x0040` | Synchronization failure |
| 7 | `0x0080` | TX error |
| 8 | `0x0100` | RX error |
| 9 | `0x0200` | TX DMA completion |
| 10 | `0x0400` | RX DMA completion |
| 11 | `0x0800` | TX DMA underrun |
| 12 | `0x1000` | RX DMA overrun |

The stock initialization enables:

```text
INT_EN = 0x1fc0
```

The error recovery condition uses:

```text
ERROR_MASK = 0x19cc
```

At `0x2700–0x2704`, the handler reads `INT_STATUS` and writes the same value back. This strongly indicates write-one-to-clear semantics.

TX completion handling begins at `0x2848`; RX completion handling begins at `0x29dc`.

Each path:

1. Advances the relevant index modulo four.
2. Polls DMA status bit zero, bounded to 100 iterations.
3. Submits the next DMA buffer.
4. Schedules the corresponding high-priority tasklet.

The stock handler also coordinates TDM recovery with SLIC SPI activity through:

```text
g_spiused
g_tdmreset
g_tdmskipcount
g_spiskipcount
```

This synchronization is important: a replacement audio driver must not reset the TDM engine while the shared interface is executing a SLIC control transaction.

### Reset recovery

`zx_axi_tdm_reset@0x314c`:

```text
Stop PROCESS_CTRL
Clear DMA/software indices
Poll TX/RX DMA status bit 2
Assert reset control
Stock delay approximately 50 µs
Deassert reset control
Re-run zx_axi_tdm_setup()
```

Unlike the stock implementation, the new driver should treat failure to quiesce the DMA engine as a hard recovery failure instead of continuing blindly.

## 5.7 Internal loopback

A particularly useful discovery:

```text
tdm_set_loopinner_two @ 0x0ea8
```

The function sets or clears:

```c
TIMING_CONTRL & BIT(22)
```

Specifically:

```text
0x0ec0  ORR 0x00400000
0x0ed0  AND 0xffbfffff
```

This provides a concrete stage-one test mechanism while leaving the external SLIC in reset.

---

# 6. SSP1 and ISI transport

## 6.1 Existing OpenWrt SSP implementation

[VERIFIED: SOURCE]

The repository already contains:

```text
target/linux/zte/patches-7.3/181-spi-zx279133-ssp.patch
```

It implements the conventional SSP PIO controller used by the ZX279201 companion.

The current DTS instantiates SSP0 at `0x14f05000`.

Recovered source register definitions:

| Offset | SSP register | Known fields |
|---:|---|---|
| `0x04` | CONTROL | START bit 1, DONE bit 4 |
| `0x08` | CONFIG | Frame format `[1:0]`, CPOL 2, CPHA 3 |
| `0x0c` | DATA | Byte FIFO access |
| `0x10` | FIFO_CONTROL | Current driver writes `0x770` |
| `0x14` | STATUS | BUSY bit 4, RX count `[9:5]`, TX space `[14:10]` |

FIFO depth is 16 entries.

**[INFERRED]** SSP1 may share this standard register layout, but that does not establish its additional ISI framing requirements.

## 6.2 Stock SSP client protocol

`bspdriver.ko:spi_frf_set@0x63d0`

```c
if (mode == 3 || mode == 6)
    spi->mode = 0x2000;
else
    spi->mode = 3;
```

The actual store is to stock `struct spi_device + 0x2f0`.

That is a structure-field offset, **not an SSP hardware register offset**.

The client functions are:

| Function | Offset | Size |
|---|---:|---:|
| `SPI_BUS_LOCK` | `0x62f8` | `0x1c` |
| `SPI_BUS_UNLOCK` | `0x6338` | `0x1c` |
| `spi_frf_set` | `0x63d0` | `0x64` |
| `spi_sync_transfer.constprop.8` | `0x64d8` | `0x84` |
| `spi_readb` | `0x6990` | `0x80` |
| `spi_writeb` | `0x6a10` | `0x78` |

They pass individual bytes through the kernel SPI subsystem.

There is an additional porting issue: in current upstream Linux, SPI mode bit 13 represents `SPI_TX_OCTAL`. Consequently, copying the stock `0x2000` flag into a modern SPI client's mode field would be incorrect. See [Linux SPI UAPI definitions](https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/linux/spi/spi.h).

The new driver needs a controller-specific ISI interface, rather than reusing this private ABI.

## 6.3 ProSLIC direct-register protocol

[VERIFIED: ELF]

`slc/usrline.ko`:

```text
ctrl_ReadRegister  @ 0x009c
ctrl_WriteRegister @ 0x0134
```

The four-byte channel-selection table at `.data+0x0` contains:

```text
00 10 08 18
```

The logical command construction is:

```c
control_read  = 0x60 | channel_code[channel & 3];
control_write = 0x20 | channel_code[channel & 3];
```

A direct-register read consists of:

```text
Control byte
Register address
Read data byte
```

The stock code inserts a delay primitive with argument `0x218e` between operations.

The indirect RAM access wrappers are:

```text
ctrl_ReadRAMWrapper  @ 0x02e4, size 0x160
ctrl_WriteRAMWrapper @ 0x0444, size 0x13c
```

Recovered direct registers:

| Direct register | Purpose |
|---:|---|
| `0x04` | RAM status, busy bit 0 |
| `0x05` | RAM address high portion |
| `0x06–0x09` | Packed RAM data |
| `0x0a` | Address low portion/transaction trigger |

For a 29-bit RAM value:

```c
r5  = (addr >> 3) & 0xe0;
r6  = value << 3;
r7  = value >> 5;
r8  = value >> 13;
r9  = value >> 21;
r10 = addr & 0xff;
```

The byte assignments truncate to eight bits.

The wrapper polls the busy condition with a bounded counter of 201. Its error propagation is insufficient for a new safety-critical implementation; the replacement must return explicit timeout and transport errors.

## 6.4 Zarlink MPI framing

`usrline_zlk.ko:VpMpiCmd@0x006c`, size `0x188`.

The standard transaction sequence is:

```text
0x4a
execution-channel byte
command byte
payload or returned bytes
```

Read commands are identified by the low command bit.

For mode 4, the implementation sends an additional `0x06` before reading data.

`VpMpiCmdParasSet@0x0`:

- Calls `zte_get_slic_info`.
- Changes the inter-byte delay from 3 to 6 µs for mode 4.
- Modifies byte 9 of the device profile by OR-ing `0x06`.

This is a distinct transport from Silicon Labs ISI.

## 6.5 What remains missing from SSP1

No supplied module establishes the following:

- The actual SSP1 controller register sequence implementing `0x2000`.
- Its serializer/ISI frame configuration.
- The clock/reset-controller register fields for SSP1.
- The coupling between TDM1 and SSP1.
- The actual ISI host-side framing timing.
- The SSP1 interrupt assignment.
- The original DT mode-mux values.

The stock controller implementation is likely built into the original kernel, but the supplied binaries alone cannot prove where every missing implementation resides.

---

# 7. Silicon Labs ProSLIC initialization

## 7.1 API identity

[VERIFIED: ELF]

The `SiVoiceAPIVersion` pointer at `.data+0x08` resolves to:

```text
9.0.0
```

`ProSLICMLTAPIVersion` at `.data+0x10` resolves to:

```text
4.0.0
```

The module therefore contains the actual ProSLIC API implementation, not just an external API wrapper.

### Recovered object sizes

| Object | Size |
|---|---:|
| SiVoice control interface | `0x58` / 88 bytes |
| SiVoice device | `0x18` / 24 bytes |
| SiVoice channel | `0x28` / 40 bytes |
| Silicon Labs port-map entry | 7 bytes |
| Silicon Labs board configuration | `0x30` / 48 bytes |
| Silicon Labs runtime port | `0x58` / 88 bytes |
| Patch descriptor | `0x28` / 40 bytes |
| General configuration | `0xa0` / 160 bytes |
| DC-feed preset | `0x60` / 96 bytes |
| Ring preset | `0x78` / 120 bytes |
| PCM preset | 5 bytes |

Relevant allocation functions:

```text
SiVoice_createControlInterfaces @ 0x4600
SiVoice_createDevices           @ 0x46a8
SiVoice_createChannels          @ 0x474c
```

## 7.2 Initialization call graph

```text
usrline_ioctl_dev_init            0x8ad4
 └─ InitSlicChip                  0xc9c0
     ├─ make_port_map             0xb994
     └─ InitSiliconBoard          0xc4dc
         ├─ SlicHardReset         0x0008
         ├─ VerifyChipID          0xc390
         ├─ SiVoice_create*
         ├─ SetGeneralCfgByChipType
         ├─ SiVoice_SWInitChan    0x4874
         ├─ SiVoice_Reset         0x4938
         ├─ ProSLIC_Init_MultiBOM 0x0a54
         │   ├─ Si3219x_Init_MultiBOM
         │   └─ Si3226x_Init_MultiBOM
         └─ InitSiliconChip       0xc148
```

`SlicGetPTC@0xba94` returns 1 for product VIDs 10 through 15 inclusive. Thus both requested boards use the same PTC-selection branch in this driver.

That is not evidence that the fitted SLIC models are identical.

## 7.3 Si3219x LCQC patch

The patch is present and recoverable.

### Descriptor

```text
Symbol:       si3219xPatchRevALCQC
Section:      .rodata
Offset:       0x17e8
File offset:  0x244c8
Size:         0x28
Serial:       0x05042017
```

The descriptor's four `R_AARCH64_ABS64` relocations resolve as follows:

| Descriptor field | Object | `.rodata` | File offset | Bytes |
|---:|---|---:|---:|---:|
| `+0x00` | `patchData` | `0x1888` | `0x24568` | `0x284` |
| `+0x08` | `patchEntries` | `0x1868` | `0x24548` | `0x20` |
| `+0x10` | Serial | — | `0x244d8` | 4 |
| `+0x18` | `patchSupportAddr` | `0x1848` | `0x24528` | `0x1c` |
| `+0x20` | `patchSupportData` | `0x1810` | `0x244f0` | `0x38` |

The program consists of **160 nonzero 32-bit words followed by a zero terminator**.

SHA-256 of the complete `0x284`-byte program array:

```text
964870f043dd552cdd91c06c2e4ac20c2fd12fd5d66710eaa5276139801a0c8f
```

### Jump entries

```text
03b7 0f0e 1028 10ed
0740 069f 0524 11c1
05af 1034 0000 0000
0000 0000 0000 0000
```

### LCQC support RAM table

These are the exact recovered address/value pairs, in hexadecimal:

| RAM address | Value |
|---:|---:|
| `0x320` | `0x00200000` |
| `0x2b6` | `0x00080000` |
| `0x2b7` | `0x00200000` |
| `0x31b` | `0x00180000` |
| `0x392` | `0x07fcfdda` |
| `0x2f6` | `0x00400000` |
| `0x2f5` | `0x00000000` |
| `0x31e` | `0x00123400` |
| `0x31d` | `0x00123400` |
| `0x31c` | `0x00123400` |
| `0x0e2` | `0x0035d540` |
| `0x3f3` | `0x03f00000` |
| `0x3f2` | `0x00100000` |

The address terminator is zero.

### Patch loader

| Function | Offset |
|---|---:|
| `ProSLIC_LoadPatchJMPLow` | `0x0580` |
| `ProSLIC_LoadJMPHigh` | `0x0604` |
| `ProSLIC_LoadSupportRAM` | `0x0b24` |
| `ProSLIC_VerifyPatch` | `0x0b80` |
| `ProSLIC_LoadPatch_extended` | `0x347c` |
| `ProSLIC_LoadPatch` | `0x3708` |

Recovered loader behavior:

1. Invoke the device user-mode mechanism.
2. Disable patch execution through direct register `0x51`.
3. Clear jump entries.
4. Initialize program-address RAM `0x54e`.
5. Transfer program words through RAM `0x54f`, shifted left by nine.
6. Restore low and high jump entries.
7. Store the patch serial in RAM `0x1c0`.
8. Apply the support RAM table.
9. Verify the program and enable execution on success.

The low jump entries use direct registers `0x52–0x61`; the upper entries use RAM `0x63d–0x644`.

The presence of this machinery disproves the assumption that the LCQC patch must first be recovered from encrypted `vmlinux`.

## 7.4 General configuration and presets

A second important discovery is that the static general configuration is **not necessarily the configuration used during normal startup**.

`Si3219x_Init_MultiBOM@0xfdbc` copies a `0xa0`-byte preset into the active general configuration before calling the initialization routine.

| Symbol | `.data` | File offset | Size |
|---|---:|---:|---:|
| `Si3219x_PCM_Presets` | `0x1e8` | `0x2adc8` | `0x14` |
| `Si3219x_Tone_Presets` | `0x200` | `0x2ade0` | `0x24` |
| `Si3219x_Impedance_Presets` | `0x258` | `0x2ae38` | `0x200` |
| `Si3219x_DCfeed_Presets` | `0x458` | `0x2b038` | `0x360` |
| `Si3219x_Ring_Presets` | `0x7b8` | `0x2b398` | `0x258` |
| `Si3219x_General_Configuration_MultiBOM` | `0xa40` | `0x2b620` | `0xa0` |
| `Si3219x_General_Configuration` | `0xae8` | `0x2b6c8` | `0xa0` |

The active MultiBOM preset differs materially from the initial static object.

Notably:

| Field | Initial object | MultiBOM preset |
|---|---:|---:|
| Configuration `+0x04` | `0x0c` | `0x0c` |
| Configuration `+0x3c` | `0x03d70a20` | `0x03d70a20` |
| Configuration `+0x40` | `0x06666635` | `0x0570a3ad` |
| Configuration `+0x98` | `0x00030350` | `0x00030000` |

Using the driver's diagnostic voltage divisor, `1,074,000`, the `+0x40` values correspond to approximately 100 V and 85 V magnitude respectively.

This is a reason not to lift the initial `.data` object directly into a new driver.

## 7.5 Initialization and calibration sequence

`Si3219x_Init_with_Options@0xf738`, size `0x684`.

| Instruction offset | Operation |
|---:|---|
| `0xf824` | Channel identification path |
| `0xf8a0` | Master status verification |
| `0xf8ac` | Control-interface verification |
| `0xf94c` | Require revision code 2 |
| `0xf958` | Require configuration type `0x0c` |
| `0xfa30` | `ProSLIC_LoadPatch` |
| `0xfa3c` | `ProSLIC_VerifyPatch` |
| `0xfaec` | `Si3219x_GenParamUpdate`, phase 4 |
| `0xfb44` | First calibration |
| `0xfb84` | `Si3219x_PowerUpConverter` |
| `0xfbbc` | Second calibration |
| `0xfbf8` | `Si3219x_GenParamUpdate`, phase 5 |

The two calibration masks are:

```text
First:  00 00 01 80
Second: 00 c0 18 80
```

`ProSLIC_Calibrate@0x3c10` programs direct registers `0x1a–0x1d`, polls register `0x1d` bit 7 and uses 10 ms delay intervals.

| Calibration | Counter limit | Approximate nominal timeout |
|---|---:|---:|
| Initial | 100 | 1 second |
| Post-converter | 300 | 3 seconds |

A timeout disables the affected channel and records error `0x10`.

These are stock software limits, not independent electrical certifications.

## 7.6 DC-DC converter and protection

`Si3219x_PowerUpConverter@0xf280`, size `0x4b8`.

The converter path contains explicit short-circuit and voltage-ramp checks.

| Location | Recovered behavior |
|---|---|
| `0xf2e8–0xf30c` | Linefeed transition through state 2 to open |
| `0xf328–0xf34c` | Save and mask enhancement register `0x2f` |
| `0xf368–0xf36c` | Initial converter-control operation |
| `0xf394` | Validate converter configuration type |
| `0xf3e0` | Load converter-specific RAM table |
| `0xf3f0` | 20 ms delay |
| `0xf40c` | Load follow-up RAM table |
| `0xf41c` | 50 ms delay |
| `0xf434–0xf47c` | Compare measured battery against half the expected value |
| `0xf4ac–0xf518` | Disable channel on short-circuit failure |
| `0xf520–0xf590` | Transition to normal converter operation |
| `0xf5a4–0xf624` | Check final battery ramp |
| `0xf678–0xf6e8` | Disable channel on ramp timeout |

Important RAM locations:

| RAM | Function recovered |
|---:|---|
| `0x003` | Measured battery voltage |
| `0x2ff` | Expected feed battery |
| `0x300` | Expected ringing battery |
| `0x35c` | Ring-related limit |
| `0x602` | Converter power control |
| `0x60f` | Converter status |
| `0x611` | Polarity/inversion-related configuration |
| `0x613` | Converter initialization configuration |
| `0x663` | Converter initialization configuration |

The initial battery check is equivalent to:

```c
if (signed_vbat < expected_vbat / 2)
    disable_channel_and_report_short();
```

The final ramp check requires approximately:

```c
signed_vbat >= expected_vbat - 0x51eb82
```

`0x51eb82` corresponds to approximately 5 V in the driver's diagnostic scaling.

The ramp timeout is reached after 201 unsuccessful polling iterations with 10 ms delays. Both principal startup failures record error `0x0a`.

### Power-down

`ProSLIC_PowerDownConverter@0x2720`, size `0x234`, includes a controlled linefeed transition, converter shutdown and battery-decay monitoring.

The routine compares measured battery magnitude against approximately 5 V and reports error `0x0c` on timeout.

This is a useful basis for the new driver's shutdown state machine. Independent electrical discharge verification is still necessary.

### The −106 V issue

**The proposed −70 V to −106 V range is not an established safe operating envelope for Si32192.**

The recovered MultiBOM configuration indicates:

```text
Expected ordinary battery magnitude: approximately 60 V
Ringing-battery configuration cap:   approximately 85 V
```

The public Skyworks Si3219x datasheet specifies a maximum operating battery magnitude of 100 V for the listed Si32192 variants, subject to converter and loop conditions. It also describes automatic power-fault opening and thermal protection.

See [Skyworks Si3219x electrical specifications and protection](https://www.skyworksinc.com/-/media/SkyWorks/SL/documents/public/data-sheets/Si3219x-datasheet.pdf).

The exact assembled-board MOSFET, capacitor, converter and protection-component ratings remain unknown. The software values must not be treated as permission to exceed those limits.

### Alarm handling

`Si3219x_EnableInterrupts@0xfe2c` uses configuration bytes `+0x98…+0x9b`.

For the recovered MultiBOM preset:

```text
IRQ enable values: 00 00 03 00
```

`ProSLIC_GetInterruptHelper@0x3800` reads the interrupt summary and status registers.

The interrupt mapping at `.rodata+0x50` includes:

| Event number | Diagnostic |
|---:|---|
| 9 | VBAT_IA |
| 12 | LONG_HI_IA |
| 13 | VOC_TRACK_IA |
| 36 | IRQ_P_HVIC |
| 37 | P_THERM_IA |

`ProSLIC_isReinitRequired@0x3740` checks RAM `0x5db`, bit 22, together with direct linefeed register `0x1e`.

`HandleSiEvent@0xc044` contains the diagnostic handling.

No complete, continuously invoked software protection-monitoring path was established from the relocation analysis. The new implementation must explicitly enforce fault handling rather than assuming the existence of these helper functions guarantees protection.

---

# 8. DC feed, ringing, hooks and PCM

## 8.1 DC-feed profiles

`Si3219x_DCfeed_Presets` contains nine `0x60`-byte records.

`si_update_dcpara@0xad64` selects:

| Feed setting | Other/default current | 24 mA | 28 mA | 32 mA |
|---|---:|---:|---:|---:|
| 48 V | 0 | 1 | 2 | 3 |
| 52 V | 4 | 5 | 6 | 7 |

These are selection inputs. The ninth record is present but is not selected by this ordinary mapping.

`Si3219x_DCFeedSetupCfg@0x1078c` saves the existing linefeed state, opens the line, applies the configuration and restores the state.

Its 24 consecutive preset words map to RAM addresses:

```text
27a 27b 27c 27e 27f 280
281 282 283 284 285 355
354 2bd 35a 35b 2be 356
357 358 359 2ec 2f0 2ef
```

## 8.2 Ring profiles

`Si3219x_Ring_Presets` contains five `0x78`-byte records.

`si_update_ringpara@0xacf0`:

| Configuration input | Preset |
|---:|---:|
| 55 | 0 |
| 65 | 1 |
| 70 | 2 |
| 75 | 3 |
| 85 | 4 |
| Other | 2 |

The first 14 32-bit words are associated with:

```text
2f3 34c 34d 34e 34b 27d 35c
350 34f 352 351 2f1 380 300
```

`Si3219x_RingSetup@0xff08` performs two explicit clamps:

```text
Preset +0x18 <= 0x006c94d7
Preset +0x34 <= active_general_configuration[+0x40]
```

It additionally programs ring timing/control through registers `0x27–0x2a`, `0x26` and `0x42`.

### Actual stock linefeed transitions

`si_signal_ctrl@0xb798`:

| Operation | Linefeed state |
|---|---:|
| Ring ON | 4 |
| Ring cadence OFF | 2 |
| Ring cleanup | 1 |

The cadence-off state is different from full cleanup. A clean implementation must preserve that distinction and handle off-hook ring trip independently.

## 8.3 Hook detection

[VERIFIED: ELF]

```text
usrline_scan               @ 0xa7e0
ScanSiBoard                @ 0xe138
ProSLIC_ReadHookStatus     @ 0x1700
ProSLIC_HookChangeDetect   @ 0x2058
```

The direct hardware indication is:

```c
off_hook = !!(read_direct(0x22) & BIT(1));
```

`ScanSiBoard` uses software state and counters for:

- Hook debouncing.
- Hook flash.
- Pulse digit recognition.
- On-hook reporting.
- Off-hook reporting.

Default counters initialized at `0xc8cc–0xc8d8`:

```text
ports + 0x18 = 38
ports + 0x1a = 42
```

The stock scan thread calls `schedule_timeout(1)`.

These are scan-count thresholds, **not proven millisecond values**. The target repository currently sets `CONFIG_HZ_100=y`, so blindly copying the stock tick-dependent implementation may substantially change debounce behavior.

Use monotonic elapsed-time comparisons in the new driver.

## 8.4 PCM configuration and timeslots

`SlicCfgParaBasedBoardType@0xbb14` initializes:

```text
BoardCfg + 0x1e = 1   PCM preset
BoardCfg + 0x1f = 2   slot width
BoardCfg + 0x20 = 1   base offset
```

`si_timeslot_set@0xcb00` calculates:

```c
tx_bit_offset = base + 8 * width * tx_slot;
rx_bit_offset = base + 8 * width * rx_slot;
```

With the default configuration:

| Logical slot | TX bit offset | RX bit offset |
|---:|---:|---:|
| 0 | 1 | 1 |
| 1 | 17 | 17 |
| 2 | 33 | 33 |
| 3 | 49 | 49 |

`ProSLIC_PCMTimeSlotSetup@0x15fc` programs:

| Register | Function |
|---:|---|
| `0x0b` | PCM mode/enable |
| `0x0c` | TX start low |
| `0x0d` | TX start high and edge configuration |
| `0x0e` | RX start low |
| `0x0f` | RX start high |

The PCM preset array contains four five-byte entries:

```text
01 00 00 00 00
00 00 00 00 01
03 00 00 00 00
03 01 00 00 00
```

The transport stride must not be confused with the encoding: eight-bit compressed audio can occupy a 16-bit-spaced lane.

### TDM data packing

The RX and TX tasklets establish the following layout.

For channel `c = 0…3`, sample `n = 0…79`:

```c
k = 8 * n + 2 * c;
```

| PCM mode | RX extraction |
|---|---|
| G.711 | `dma[k]` |
| Narrowband linear | `dma[k+1]`, `dma[k]` |
| Wideband linear | Previous pair plus `dma[k+5]`, `dma[k+4]` |

The transmit path performs the inverse arrangement.

I tested the narrowband G.711 and linear mapping in memory, using independent channel patterns:

```text
PASS synthetic g711   320 byte positions; padding intact
PASS synthetic linear 640 byte positions; padding intact
```

The wideband mapping overlaps other narrowband lanes. Four simultaneous wideband channels must not be assumed supported.

### Exact DSP encoding mapping

`dsp_dev.ko:dsp_dev_ioctl@0x9704`, especially `0xb814–0xb990`, and `voip_codec.ko:SetPcmLaw@0x12bf0` establish:

| DSP law | Encoding | Bytes/channel/period | Idle fill | TDM mode |
|---:|---|---:|---:|---:|
| 0 | G.711 A-law | 80 | `0xd5` | 0 |
| 1 | G.711 µ-law | 80 | `0xfe` | 0 |
| 2 | Linear 16-bit, 8 kHz | 160 | `0x00` | 1 |
| 3 | Linear 16-bit, 16 kHz | 320 | `0x00` | 2 |

The encoding distinction is independently confirmed by `g711_expand@0x54b0`:

- A-law path uses XOR `0x55`.
- µ-law path uses bitwise complement and bias `0x84`.

`SetPcmLaw` explicitly assigns 8,000 Hz or 16,000 Hz.

The exact SLIC-side encoding correspondence should still be confirmed with captured digital samples before claiming end-to-end interoperability.

### Interrupt-rate discrepancy

The roadmap records 200 Hz / 5 ms.

The recovered narrowband DMA geometry gives:

```text
80 samples / 8000 samples/s = 10 ms per direction
```

Two independently delivered TX and RX completions could produce approximately 200 interrupt events per second.

That is a plausible reconciliation, not a measured result. Whether the hardware combines completion flags must be established using interrupt timestamps.

---

# 9. Zarlink / Le9642 initialization

The second driver contains a substantial independent VP886 implementation.

## 9.1 Recovered object layout

| Symbol | Location | Size | Interpretation |
|---|---|---:|---|
| `port_map` | `.data+0x168` | `0x40` | Two device records |
| `BoardCfg` | `.bss+0x40` | `0x140` | Four × `0x50` |
| `ports` | `.bss+0x180` | `0xe0` | Four × `0x38` |
| `gDevCtx` | `.bss+0x558` | `0x490` | Two × `0x248` |
| `g886DevObj` | `.bss+0x9e8` | `0xe10` | Two × `0x708` |
| `g886LineObj` | `.bss+0x17f8` | `0x10c0` | Four × `0x430` |
| `gLineCtx` | `.bss+0x28b8` | `0x40` | Four × `0x10` |

`legerity_init` explicitly iterates two device contexts.

`fill_port_map@0x9198` indexes the corresponding device row by:

```c
(cs & 1) * 0x20
```

Each row contains channel records with a six-byte stride.

This is direct evidence that the driver was designed to support two devices serving four telephone lines.

It is not evidence that the G100P uses that exact configuration.

## 9.2 Device profiles

| Profile | Section offset | Bytes |
|---|---:|---:|
| `DEV_PROFILE_ZLR964124_IB90V` | `.data+0x288` | `0x32` |
| `RING_25HZ_SINE_ARRAY_ZLR964124` | `.rodata+0x938` | `0x6e` |
| `DC_ZLR9641_18MA` | `.rodata+0x9a8` | `0x10` |
| `DC_FEED_V_MA_ZLR964124` | `.rodata+0x9b8` | `0x80` |
| `AC_china_680_ZLR964124` | `.rodata+0xa38` | `0xf0` |
| `AC_FXS_600_ZLR964124` | `.rodata+0xb28` | `0xf0` |

The profiles explicitly support Chinese 680-ohm and conventional 600-ohm impedance configurations.

## 9.3 Initialization call graph

```text
InitSlicChip                   0xc1a8
 ├─ make_port_map              0x91f8
 ├─ VpMpiCmdParasSet           0x0000
 ├─ VpApiMutexInit
 ├─ legerity_init              0xb5e4
 │   ├─ DeviceNotExite         0xb418
 │   ├─ VpMakeDeviceObject
 │   ├─ InitProfileByChip      0xa250
 │   ├─ VpMakeLineObject
 │   ├─ VpMapLineId
 │   ├─ VpInitDevice
 │   ├─ Wait for CHIP_INITED
 │   ├─ VpInitLine
 │   ├─ Wait for PORT_INITED
 │   ├─ Configure event masks
 │   ├─ VpSetLineState
 │   ├─ VpCalLine
 │   ├─ Wait for PORT_CAL_CMP
 │   └─ Configure slots, codec, pulse and gains
 └─ VpSysTestHeapInit
```

Key lower-level implementations:

| Symbol | Offset | Size |
|---|---:|---:|
| `Vp886CalLineSM` | `0x11b1c` | `0x279c` |
| `Vp886CalCodecSM` | `0x14a54` | `0x1bf4` |
| `Vp886Cal` | `0x17210` | `0x158c` |
| `Vp886SetLineStateFxsInt` | `0x1a8c0` | `0x9b0` |
| `Vp886ProcessHookEvent` | `0x1f0dc` | `0x3d8` |
| `Vp886GetEvent` | `0x1fa38` | `0xea0` |
| `Vp886InitDevicePcnRcn` | `0x215e4` | `0x22c` |
| `Vp886InitDeviceSM` | `0x226bc` | `0xd4c` |
| `Vp886InitDevice` | `0x23408` | `0x9b4` |

The ZLK path uses its own calibration and event state machines. It must not share Silicon Labs converter-control or patch logic.

## 9.4 Ring and hook handling

```text
AlarmHandle          @ 0xb338
ProcessFXSEvent      @ 0xb23c
ProcessFXSSignaling  @ 0x9d74
leg_signal_ctrl      @ 0x8f7c
leg_timeslot_set     @ 0x8b50
```

`AlarmHandle` uses:

```text
VpApiTick()
VpGetEvent()
ProcessFXSEvent()
```

Recovered signaling event identifiers:

| ID | Event |
|---:|---|
| `0x01` | Off-hook |
| `0x02` | On-hook |
| `0x10` | Flash |
| `0x20` | Start pulse |
| `0x80` | Pulse digit |

`leg_signal_ctrl` uses VP line-state values 9 for ring-on, 6 for cadence-off and 0 for cleanup.

`leg_timeslot_set` multiplies the logical slot by the configured width, default two. Unlike the ProSLIC branch, these are VP API slot units, not the same direct bit-offset representation.

---

# 10. DSP, DTMF and RTP

## 10.1 Stock media architecture

```text
Analog phone
    │
SLIC
    │
PCM / ISI / ZSI
    │
tdm.ko
    │
dsp_dev.ko
    ├── voip_codec.ko
    └── kudp.ko
            │
          IP/RTP
```

`dsp_dev.ko` contains:

| Symbol | Offset |
|---|---:|
| `HandleDTMF` | `0x0240` |
| `P_RTP_Init` | `0x3064` |
| `DSP_2833DTMFPlayProc` | `0x87e0` |
| `DSP_DTMFCidPlayProc` | `0x8990` |
| `dsp_dev_ioctl` | `0x9704` |
| `DSP_Proc_Tdm_Tx` | `0xbb90` |
| `DSP_Proc_Tdm_Rx` | `0xe390` |

The two large PCM processing functions have sizes `0x2800` and `0x1698`.

The client interface is independently confirmed by:

```text
tdm.ko:tdm_register_client_two @ 0xe04
dsp_dev.ko:tdm_com             .bss+0x24828, size 0x38
```

Seven pointer-sized fields:

```c
struct stock_tdm_client {
    void *open;
    void *read;
    void *write;
    void *close;
    void *set_pcm_mode;
    void *rx_sync;
    void *tx_sync;
};
```

## 10.2 DTMF detection

The main detector is implemented in software.

```text
voip_codec.ko
tone_det_api    @ 0x8378
tone_preprocess call at 0x843c
dtmf_detect     @ 0x3e98, size 0x42c
compute_DFT     calls at 0x3ee0 and 0x3f00
```

The detector coefficient array:

```text
DTMF_digit_Coef
.data+0x1118

70 77 85 94 121 134 148 163
```

The recovered digit mapping table:

```text
DTMF_Digit_Table
.data+0x1158

 1   2   3  12
 4   5   6  13
 7   8   9  14
10   0  11  15
```

The Silicon Labs API additionally contains:

```text
ProSLIC_DTMFReadDigit @ 0x222c
```

which reads register `0x3c` and masks its low nibble.

However, the helper's existence does not establish that the stock telephone service relies on hardware DTMF detection. The software DSP path is directly evidenced.

## 10.3 RTP transport

`kudp.ko`:

| Function | Offset |
|---|---:|
| `SendUdpPacket` | `0x0138` |
| `udp_del_media` | `0x0424` |
| `udp_tx_data` | `0x05a8` |
| `udp_start` | `0x0704` |
| `udp_close` | `0x0c94` |
| `udp_add_media` | `0x0f80` |

It imports kernel sockets, `kernel_sendmsg`, network hooks and packet-processing facilities.

There is no architectural requirement to reproduce this proprietary in-kernel RTP implementation. Userspace RTP handling is preferable for the new port.

---

# 11. Missing dependencies and recoverability

## 11.1 Cross-module symbol audit

I scanned symbol definitions and unresolved imports across all 44 supplied `.ko` files.

### Resolved providers

| Symbol | Provider |
|---|---|
| `spi_chipid_get` | `bspdriver.ko` |
| `spi_readb` / `spi_writeb` | `bspdriver.ko` |
| `SPI_BUS_LOCK` / `SPI_BUS_UNLOCK` | `bspdriver.ko` |
| `gpio_line_set` | `bspdriver.ko` |
| `zx_tdm_resetup` | `tdm.ko` |
| `slic_mode_pinmux_init` | `tdm.ko` |
| `g_spiused` / `g_tdmreset` | `tdm.ko` |
| `pfun_voice_callback` | `cpu_ctrl.ko` |
| `SetPcmLaw` | `voip_codec.ko` |
| `udp_tx_data` | `kudp.ko` |

### No provider in the supplied modules

| Symbol | Consequence |
|---|---|
| `current_board` | Missing actual board descriptor and GPIO maps |
| `product_vid` | Missing original board-selection source |
| `zte_get_slic_info` | Missing authoritative SLIC mode accessor |
| `zte_gpio_set_value` | Missing original low-level GPIO implementation |
| `chip201_gpio_tbl` | Missing companion GPIO initialization data |
| `skip_softirq_voice` | Vendor scheduling integration unavailable |

`tdm_control_func` is additionally resolved through `kallsyms_lookup_name`, rather than a normal ELF import.

**`plat_132.ko` does not provide the missing TDM/SSP/SLIC board definitions.** It also imports `product_vid`.

## 11.2 Recovery assessment

| Subsystem | Recoverable from supplied material? |
|---|---|
| TDM operational register map | Yes, substantially |
| TDM initialization | Yes |
| TDM DMA | Yes |
| TDM IRQ handling | Yes |
| TDM internal loopback | Yes |
| PCM packing | Yes |
| ProSLIC register protocol | Yes |
| LCQC patch program | Yes |
| LCQC support tables | Yes |
| ProSLIC calibration logic | Yes, substantially |
| Si3226x code and patch | Yes |
| VP886 code and profiles | Yes |
| Software DTMF | Yes |
| RTP architecture | Yes |
| Actual VID-specific GPIO records | No |
| G100P fitted parts | No |
| Telephone LED bit numbers | No |
| SSP1 proprietary ISI controller implementation | No |
| Original interrupt number and CRM fields | No |
| Complete electrical operating envelope | No |

The missing components may reside in stock built-in kernel code, original device-tree data, other firmware components or physical board design information. It would be inaccurate to classify every missing item as proven to exist exclusively in encrypted `vmlinux`.

---

# 12. Reproducible patch and profile extraction

The following Python extractor was run against the supplied `usrline.ko`. It verifies the original SHA-256 before interpreting file offsets.

It performs no hardware operations.

```python
from pathlib import Path
from struct import unpack_from as get
from hashlib import sha256

b = Path("slc/usrline.ko").read_bytes()

assert sha256(b).hexdigest() == (
    "f49b7202accafe130fea7564c2831ff35096b5adfff65da5851b35a1df0e6f9d"
)

for name, d, j, a, v, nw, ns in [
    ("LCQC", 0x24568, 0x24548, 0x24528, 0x244f0, 161, 14),
    ("Flbk", 0x25258, 0x25238, 0x25208, 0x251b0, 269, 22),
]:
    words = get(f"<{nw}I", b, d)
    addr = get(f"<{ns}H", b, a)
    data = get(f"<{ns}I", b, v)

    assert words.index(0) == nw - 1
    assert addr.index(0) == ns - 1

    print(name, sha256(b[d:d + 4*nw]).hexdigest())

    print("program", *(
        f"{w:05x}" for w in words[:-1]
    ))

    print("jumps", *(
        f"{w:04x}" for w in get("<16H", b, j)
    ))

    print("support", *(
        f"{x:03x}:{y:08x}"
        for x, y in zip(addr[:-1], data)
    ))

for name, start, count, stride in [
    ("LCQC-config", 0x2b620, 1, 0xa0),
    ("DC",          0x2b038, 9, 0x60),
    ("ring",        0x2b398, 5, 0x78),
    ("PCM",         0x2adc8, 4, 5),
]:
    for i in range(count):
        p = start + i * stride
        print(name, i, b[p:p + stride].hex())
```

Verified program hashes:

```text
LCQC:
964870f043dd552cdd91c06c2e4ac20c2fd12fd5d66710eaa5276139801a0c8f

Si3226x flyback:
19d399378a94b9eb490373b5fa0f969b3be1836070f91f928fd825774a9c21ff
```

The flyback descriptor is `si3226xPatchRevCFlbk`, `.rodata+0x24a8`, serial `0x04232014`, containing 268 nonzero program words.

The two patch families contain duplicate local symbol names such as `patchData`. An extractor that selects the first or last symbol by name alone can silently associate the wrong program with a device. The descriptor relocations are the authoritative binding.

---

# 13. Recommended clean Linux 7.3.8 architecture

## 13.1 Design choice

I recommend **ALSA PCM plus a dedicated FXS line-control interface**, with SIP, RTP and DSP in userspace.

Do not recreate the original monolithic proprietary kernel telephony framework.

```text
                     LuCI / UCI
                         │
                    ubus / procd
                         │
                  zte-voipd
          ┌──────────────┼──────────────┐
          │              │              │
       SIP/IMS        RTP/RTCP       Line FSM
          │              │              │
       Accounts       DSP / AEC      Hook/ring
                         │              │
                     ALSA PCM       /dev/zte-fxs
                         │              │
─────────────────────────┼──────────────┼────────────
                     Kernel
                         │              │
                 zx279133-tdm      zx279133-fxs
                         │              │
                 TDM DMA/IRQ       SLIC backend
                         │           ┌──┴──┐
                         │       Si3219x VP886
                         │           └──┬──┘
                         └─────── ISI/ZSI/PCM
```

## 13.2 Proposed source layout

These are proposed paths, not files already created.

```text
target/linux/zte/patches-7.3/
├── 100-clk-zx279133.patch
├── 110-pinctrl-zx279133.patch
├── 181-spi-zx279133-ssp.patch
├── 182-spi-zx279133-voice-transport.patch
├── 185-sound-zx279133-tdm.patch
└── 186-misc-zx279133-fxs.patch

target/linux/zte/files/
├── drivers/misc/zte-fxs/
│   ├── Kconfig
│   ├── Makefile
│   ├── core.c
│   ├── transport.c
│   ├── si3219x.c
│   ├── si3226x.c
│   ├── vp886.c
│   └── safety.c
├── sound/soc/zte/
│   ├── zx279133-tdm.c
│   ├── zx279133-pcm.c
│   └── zx279133-voice.h
└── include/uapi/linux/
    └── zte-fxs.h

package/kernel/linux/modules/
└── zte.mk

package/zte/
├── zte-voipd/
└── luci-app-zte-voip/
```

Only implement the positively identified SLIC backends initially. The other filenames describe extension points, not mandatory first-release work.

## 13.3 Kernel module responsibilities

### `zx279133-tdm`

- Map and validate MMIO resources.
- Obtain clock and reset resources.
- Implement the recovered DMA engine directly.
- Register ALSA PCM operations.
- Implement internal loopback.
- Synchronize SPI/ISI transactions with TDM recovery.
- Publish underrun, overrun, sync-loss and reset counters.
- Support clean probe failure and removal.

The hardware provides its own DMA registers. A generic DMAengine controller is not required unless subsequent evidence establishes one.

Suggested initial PCM capabilities:

```c
rates       = SNDRV_PCM_RATE_8000;
formats     = SNDRV_PCM_FMTBIT_S16_LE;
channels    = board_fxs_count;
period_size = 80;
periods     = 4;
```

Support A-law and µ-law after the linear path is verified.

The DMA address mask and ALSA period-completion behavior should follow the upstream [DMA API](https://docs.kernel.org/core-api/dma-api-howto.html) and [ALSA driver documentation](https://docs.kernel.org/sound/kernel-api/writing-an-alsa-driver.html).

### `zx279133-fxs`

Maintain an independent state machine for each physical line and a shared state machine for each converter/power domain.

```text
RESET
  ↓
IDENTIFIED
  ↓
DIGITAL_READY
  ↓
CALIBRATED
  ↓
FEED_ACTIVE
  ├── OFFHOOK
  ├── RINGING
  └── ONHOOK
         ↓
      FAULT
```

Any failure in identification, calibration, power supervision or communication must prevent progression to an energized state.

The driver should not expose arbitrary high-voltage register writes through its production UAPI.

### Proposed userspace ABI

```c
struct zte_fxs_event {
    __u64 timestamp_ns;
    __u32 sequence;
    __u16 port;
    __u16 type;
    __s32 value;
    __u32 flags;
};
```

Events:

```text
FXS_EVENT_ONHOOK
FXS_EVENT_OFFHOOK
FXS_EVENT_FLASH
FXS_EVENT_RING_TRIP
FXS_EVENT_DIGIT
FXS_EVENT_POWER_FAULT
FXS_EVENT_THERMAL_FAULT
FXS_EVENT_TRANSPORT_FAULT
FXS_EVENT_CALIBRATION_FAILED
```

Control operations:

```text
GET_CAPABILITIES
GET_LINE_STATUS
GET_ALARMS
SET_LINE_STATE
START_RING
STOP_RING
SET_PCM_SLOT
SET_COUNTRY_PROFILE
CLEAR_FAULT
```

Use a versioned fixed-width ABI, `poll()` and an event queue. This avoids reproducing stock ARM32 pointer-containing ioctl structures.

## 13.4 Device tree

The current repository does not provide the necessary TDM1/SSP1 resource descriptions.

The following illustrates the proposed schema. Placeholders are deliberately unresolved.

```dts
tdm1: audio-controller@14f08000 {
    compatible = "zte,zx279133-tdm";
    reg = <0x0 0x14f08000 0x0 TDM_RESOURCE_SIZE>;

    interrupts = <GIC_SPI TDM1_IRQ IRQ_TYPE_LEVEL_HIGH>;

    clocks = <&lsp1_clk TDM1_CLK>,
             <&lsp1_clk ZSI1_CLK>,
             <&lsp1_clk ISI1_CLK>;

    clock-names = "tdmclk", "zsiclk", "isiclk";

    resets = <&lsp1_clk TDM1_RESET>;

    status = "disabled";
};

ssp1: spi@14f06000 {
    compatible = "zte,zx279133-ssp";
    reg = <0x0 0x14f06000 0x0 SSP1_RESOURCE_SIZE>;

    clocks = <&lsp1_clk SSP1_PCLK>,
             <&lsp1_clk SSP1_WCLK>;

    clock-names = "pclk", "wclk";
    resets = <&lsp1_clk SSP1_RESET>;

    status = "disabled";
};
```

Then describe SLIC population separately in each board DTS.

Do not inherit an enabled G100S SLIC node automatically into the G100P variant.

## 13.5 OpenWrt integration requirements

The target currently has:

```text
CONFIG_HZ_100=y
# CONFIG_SOUND is not set
```

The existing SSP controller is selected as a module by:

```text
package/kernel/linux/modules/zte.mk:41
```

The current `zte-zx279201` package owns `spi-zx279133-ssp.ko`. Avoid introducing a second package that installs the same module.

Required integration work:

1. Enable the target's audio capability.
2. Resolve `kmod-sound-core` dependencies in `package/kernel/linux/modules/sound.mk`.
3. Add dedicated TDM and FXS kernel packages.
4. Keep voice packages optional and board-specific.
5. Rebuild the kernel and matching kmod set together.
6. Recheck kernel ABI compatibility with the existing NPU, ZX279201 and MT7993 modules.

The repository's existing kernel ABI constraints make this more than an isolated package build.

## 13.6 Userspace SIP/IMS bridge

Recommended approach:

- C or Rust control daemon.
- Existing SIP stack rather than implementing SIP from scratch.
- ALSA PCM integration.
- Userspace G.711 encoding/decoding.
- Userspace echo cancellation and DTMF detection.
- RTP telephone-event support.
- Independent account and registration state per line.

For a four-port gateway, Asterisk with a dedicated FXS channel adapter is a reasonable alternative if PBX functionality is needed. For an ONU whose primary responsibilities remain routing and PON, a smaller dedicated daemon is preferable.

IMS support must be treated separately from generic SIP:

- Operator voice VLAN.
- DHCP and route selection.
- P-CSCF discovery.
- Registration identity and authentication.
- Operator-specific SIP headers.
- Session timers.
- RTP media policy.
- Emergency-call and service requirements.

Successfully registering a local SIP account is not proof of operator IMS compatibility.

---

# 14. Hardware bring-up and acceptance plan

## Stage 0 — Passive board identification and boost-off verification

**Objective:** establish what is physically installed without initiating telephone service.

Capture the following from each original firmware separately:

```sh
uname -a

cat /proc/capability/boardtype
cat /proc/capability/portinfo
cat /proc/capability/slicinfo

cat /proc/interrupts | grep -iE 'tdm|ssp|spi'

ls -l /sys/bus/spi/devices/

cat /proc/modules | grep -E \
    'tdm|usrline|bspdriver|dsp_dev|voip_codec|kudp'

dmesg | grep -iE \
    'slic|siliconlab|si32|9641|9642|legerity|tdm|zsi|isi'
```

Capture the original device-tree nodes and properties in raw form, including:

```text
compatible
reg
interrupts
clocks
clock-names
resets
voip-mode-mux
voip-mode-config
pinctrl-names
pinctrl-0
```

Use passive examination of the PCB to establish package markings, converter count, reset routing, crystal/clock signals and whether alternative component positions are populated.

The stock BSP also contains an authenticated-build-specific GPIO diagnostic path:

```text
gpio_dev_ioctl @ 0x98c0
request low byte 0xb0
jump destination 0x9b00
argument size 0x38
```

It prints GPIO names, logical IDs and raw GPIO numbers. The reported `valid` field is a comparison of current level against the expected value, not proof of physical population.

For active ID reading, first independently establish that the converter is physically inhibited, the electrical interface voltage is known and the attached telephone lines are disconnected. Restrict the new transport to identification transactions.

Do not invoke the original `SLIC_DEV_INIT` path as a substitute for identification.

**Exit criteria**

- Exact model and package count recorded for each board.
- Logical-port mapping reconciled with physical connectors.
- Reset and CS routing confirmed.
- Repeated ID reads stable.
- No converter activity observed.

## Stage 1 — Digital TDM and low-voltage transport

Keep the SLIC power stage inhibited.

1. Implement the TDM resource and clock providers.
2. Measure generated clocks and frame timing.
3. Check version-register readback.
4. Allocate the recovered DMA geometry.
5. Test internal loopback using timing bit 22.
6. Stream deterministic per-channel patterns.
7. Compare transmitted and received buffers.
8. Check DMA boundaries and the 32-byte padding.
9. Verify interrupt acknowledgement.
10. Exercise controlled stop/start and unload/reload.
11. Validate SPI-control serialization and error handling.

**Proposed acceptance targets**

| Test | Requirement |
|---|---|
| Four-lane digital pattern | No channel crossovers |
| DMA integrity | No out-of-bounds accesses |
| Stable loopback | No unexpected data changes |
| Interrupts | Completion counts consistent with measured clocks |
| Recovery | Bounded and repeatable |
| 30-minute continuous test | Zero unhandled DMA errors |
| SLIC converter | Remains inhibited |

## Stage 2 — Controlled DC feed and hook detection

Proceed only after establishing the exact SLIC model, converter BOM, component ratings, original operating profile and independent means of removing power.

Use an isolated, current-limited bench setup and a suitable telephone-line simulator. Monitor battery voltage, loop current, supply current and temperature with appropriately rated instrumentation.

Validate:

- Correct device-specific patch identity and verification.
- Calibration completion and error reporting.
- Controlled transition into ordinary feed.
- On-hook and off-hook indication.
- Debounce and flash timing.
- Power-loss and communication-loss behavior.
- Fault latching.
- Controlled power-down and discharge.

Do not use a live PSTN line or an unknown external telephone circuit as the initial load.

**Exit criteria:** every energized condition remains within the verified assembled-board limits, and every tested fault returns the line to a safe state.

## Stage 3 — Ringing and PCM audio

After successful DC-feed acceptance:

1. Validate ringing using a rated line simulator.
2. Measure waveform, frequency, cadence and load response.
3. Validate immediate ring trip on off-hook.
4. Verify that ringing cannot persist after userspace failure.
5. Confirm 8 kHz PCM with a known digital test signal.
6. Verify A-law and µ-law independently.
7. Confirm TX/RX lane ordering.
8. Test DTMF recognition and RTP telephone events.
9. Measure echo, clipping and latency.
10. Repeat with all physically populated ports.
11. Verify converter sharing and simultaneous ringing constraints.
12. Test reboot, daemon restart, network loss and suspend/resume.

The four-port G100P must have its own electrical acceptance matrix. A passing one-port Si32192 test cannot validate a dual-channel shared-battery design.

---

# 15. Verification performed this round

The following checks completed successfully using native LLVM inspection tools, Python ELF64 parsing, relocation decoding and Capstone disassembly:

```text
PASS provider checks across 44 kernel modules
PASS board descriptor capability-name relocations
PASS GPIO diagnostic jump-table decoding
PASS Silicon Labs identification jump table
PASS LCQC descriptor relocations
PASS LCQC MultiBOM configuration
PASS bin/voip driver selection cases 0 through 6
PASS LCQC patch terminator and SHA-256
PASS Si3226x patch terminator and SHA-256
PASS extraction of 9 DC-feed profiles
PASS extraction of 5 ringing profiles
PASS extraction of 4 PCM presets
PASS synthetic G.711 DMA mapping
PASS synthetic linear PCM DMA mapping
```

Not performed:

```text
NOT TESTED: physical G100P SLIC identification
NOT TESTED: physical G100S register readback this round
NOT TESTED: SSP1 ISI serializer operation
NOT TESTED: actual clock and IRQ measurement
NOT TESTED: energized DC feed or ringing
NOT TESTED: Linux 7.3.8 module compilation
NOT TESTED: ALSA playback or capture on hardware
NOT TESTED: SIP/IMS registration
```

# 16. Final engineering judgment

The existing `docs/HARDWARE_ROADMAP_ZH.md` should eventually be corrected in three places:

1. **TDM is not entirely hidden in the encrypted kernel.** Its operational register map, DMA submission, clock requests, interrupt handling, recovery and PCM packing are substantially present in `tdm.ko`.
2. **The Si3219x LCQC program is not missing.** The program, support tables, configuration and calibration implementation are present in `usrline.ko`.
3. **The remaining blockers must be identified separately:** SSP1 proprietary transport programming, board-specific runtime descriptors and actual high-voltage electrical qualification.

The highest-value next evidence is the **G100P original `/proc/capability/portinfo`, `/proc/capability/slicinfo`, loaded `usrline` module name, original DT nodes and SLIC package markings**. Those observations determine whether the four-port implementation should prioritize Si3226x or Le9642.

Meanwhile, development of the TDM loopback driver can proceed independently of that decision.

