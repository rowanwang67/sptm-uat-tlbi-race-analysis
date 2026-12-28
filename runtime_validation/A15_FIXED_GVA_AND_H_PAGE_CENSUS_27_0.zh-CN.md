# A15 iOS 27.0 运行时补充验证：沙盒固定 GVA 映射、稀疏 GVA 构造、1840 帧 H 页只读普查与 `SignalSharedEvent` 边界

> **状态声明**：本文记录 2026-12-29 在零售 iPhone 14（`iPhone14,7`，A15 / T8110，iOS 27.0 `24A437`）上的**新真机实测与离线交叉核对**。所有新测试均在**未开启内核 KRW 会话**（或严格 `unsafe_krw(false)` 白名单只读 H 页护栏）下完成，`BuildVersion` 前后均为 `24A437`，0 次 SPTM panic、0 次重启、0 次应用崩溃。
>
> **本文依然没有提供可用的 SPTM 绕过 PoC。** 固定 GVA 分配是**地址空间/页表控制工具能力的提升**（可用于后续稀疏页表构造与定向映射实验），它本身没有违反任何 SPTM 隔离规则；GPU 在池 `ctx`（1..63）ASID 下真实访存的载体（“第一块拼图”）**仍未证明打通**，非 panic 跨属主物理页污染实证次数仍为 **0**。

## 1. 沙盒内固定 GVA 映射参数的发现与真机实证（纯用户态，无需内核 KRW）

### 1.1 从 `IOGPUDevice::new_resource` 反汇编发现的被忽略参数

早期报告把 `IOGPUNewResourceArgs` 的 `+32`/`+40` 字段误当作“范围提示”而恒填 0。对 `24A437` `com.apple.iokit.IOGPUFamily` 逐指令机器码（`IOGPUDevice::new_resource` = `0xfffffff00992a010`，共 553 条指令）核对显示：

- 在资源工厂创建并 `initialize`（虚槽 `+136`）成功后，机器码 `0xfffffff00992a42c`–`0xfffffff00992a450` 检查本地暂存的 `inb+32` 与 `inb+40`：
  - **`x2`（`inb+40` 经页对齐规范化后的长度）== 0 则跳过**；**`x3`（`inb+32` 规范化后的请求地址）== 0 则跳过**。
  - 两者都非零时，调用资源对象虚表字节槽 **`+0xC8`（`+200`）= `IOGPUResource::mapAtAddressLength`（`0xfffffff009918d14`）**，失败时打印 `"%s: failed to create mapping at address 0x%llx with length 0x%llx.\n"` 并返回 `0xe00002bc`。参数传递寄存器已用原始反汇编核对：`x0 = resource`、`x1 = 映射标志字（vt+144 返回）`、`x2 = 长度`、`x3 = 请求地址`。
- `mapAtAddressLength`（`0x9918d14`）：若标志字 bit `0x10` 置位则拒绝（`"Can't pin global ro resources to fixed address"`）；按 `resType & 0xF` 分发（`0` 或 `2` 走建映射分支，即 `resType=0` 与 `resType=128` 的低半字节都满足），调后备 `IOGPUMemory` 虚槽 `+160` 建固定地址映射并保存映射对象到 `resource+32`。
- 底层 `IOGPUMemory::createGPUMappingInTaskAtAddressLengthAlignment`（`0xfffffff0099068e4`，`IOGPUMemory` 虚槽 `+232`）在地址 `a4` 与长度 `a5` 均非零时调 `IOGPUMemoryMap` 虚槽 **`+184` = `0xfffffff00994262c`（`mapAtAddress`）**（虚表实例指针 `0xfffffff007fe21d0` 经链式修复解码核对：`vt+152` = `0x99427d0` 返回 `map+40` 字段，`vt+176` = `0x99426c8` 为普通 `map`，`vt+200` = `0x9942d8c` 返回后备长度）：
  - 写 **`*(map+40) = 请求 GVA`**；
  - 写 **`*(u16*)(map+16) |= 0x40`（固定地址分配标志）**；
  - 调后备 GART 对象（`map+32`）虚槽 `+136`（`allocate(IOGPUMemoryMap*)`），**只有返回的 GVA 与请求 GVA 完全相等才算成功**（否则回滚返回 0）。
- `AGXGart::_allocate`（`0xfffffff0081dc328`）看到 `map+16` bit `0x40` 置位时，用 `map->vt+152` 返回的地址去对应池分配器调虚槽 **`+184`（固定地址预留）**；未置该位则调虚槽 `+176`（池内任意地址分配）。这也解释了它与早期已证 `mapWithAddress` 硬编码 `options`（见前文 `mapWithAddress` 从不产 Set A）在**地址分配阶段**的差异——至于固定 GVA 路径最终写出的 PTE `options`/`w`/`memattr` 类别，本次尚未抓取 `doMap` 日志确认，不能预先认定它是 Set A。

### 1.2 真机实测数据（普通沙盒自签 App 进程内 `IOServiceOpen("AGXAccelerator", clientType=1)` + `IOConnectCallMethod`）

使用参数契约严格对齐表 A `IOExternalMethod` 元数据（非 `-1` 字段严格相等）：`sel 8` `inSz=0x100`、`outSz=0x1000`；`sel 9` 删除 `in[0]=rid`。**特别强调 `sel 11`（map/wire/unmap 控制）：其表项 `scalarOutputCount` 字段为 `1`（`sIn=2, stIn=0, sOut=1, stOut=0`），必须传恰好 1 个标量输出的缓冲/计数（例如标量输出计数传 `0` 会直接返回 `0xe00002c2`）。**

实测记录（同一自建连接内执行，`sel 11` 均使用正确标量输出计数 `1`）：

| 测试项 | `inb` 关键字段（0 基偏移） | `sel 8` 返回 `kr` | `rid` | 返回 GVA（`outb+0`） | 后续 `sel 11` 与删除结果 |
|---|---|---|---|---|---|
| `P0` 基线 | `resType=0, inb+72=0x4000` | `0x0` | 1 | `0x1500000000` | `del9` = 0 |
| `P1` 固定 GVA A | `resType=0, inb+32=0x1510000000, inb+40=0x4000, inb+72=0x4000` | **`0x0`** | 1 | **`0x1510000000`（精确等于请求值）** | `mode 1` `kr=0 o0=2`；`mode 5` `kr=0 o0=2`；`mode 4` `kr=0 o0=2`；`del9` = 0 |
| `P2` 固定 GVA B | `resType=0, inb+32=0x2000000000`（128 GiB）, `inb+40=0x4000` | **`0x0`** | 1 | **`0x2000000000`（精确等于请求值）** | `del9` = 0 |
| `P7` `resType=64` 虚拟资源对照 | `inb+0=64, inb+56=0x40000`（虚拟大小）, `inb+80=0x4000`（`virtual_page_size`）, `inb+24=0` | `0x0` | 1 | `0x1500000000`（`out80=0x40000`） | `mode 5/1/6/2` 全部 `kr=0, o0=4`（与前文虚拟资源配方一致） |

### 1.3 稀疏固定 GVA 分布构造与卸载（U-03 前置能力的真机验证）

目标：验证沙盒内能否构造 **大于 32 MB（L3 页表覆盖跨度）间隔** 的稀疏 GVA 分布并干净释放（早期静态分析指出 32 MB 对齐块内所有叶 PTE 清空是触发页表页回收 `EP3` 的前提）。

实测参数：`base = 0x3000000000`（192 GiB，位于 64–448 GiB carveout 内），`i = 0..15`，请求 GVA `base + i * stride` 其中 `stride = 0x4000000`（64 MB），`chunk_sz = 0x100000`（1 MB），`inb+32/+40/+72` 按上法填写：

- **创建**：`ok_create = 16`、`fail = 0`；首项返回 GVA **`0x3000000000`**，第 16 项返回 GVA **`0x303c000000`**（全部精确等于各自请求 GVA）；创建与映射调用总耗时 **2.4 ms**。
- **卸载与释放**：对 16 个资源各调用 `sel 11` `{rid, mode=4}` 卸载，**16/16 返回 `kr = 0`**（循环耗时 **0.8 ms**），随后 `sel 9` 删除全部成功。
- **解释与边界**：结果证明沙盒用户态**无需任何内核读写权限或额外 entitlement**就能精确控制 GVA 落点与稀疏跨度。但本次**没有内核会话活动（调试掩码字节保持 0）**，所以**尚未确认这些映射的 PTE 类别，也未直接证实它们卸载时触发了 `EP3 UNMAP_TABLE`**（16 块 × 1 MB 分布在 32 MB 页表域内是否足以使某张子页表完全清空并满足释放条件，取决于页表分配器的池区间与 `EP3` 引用计数逻辑，需后续用只读观测或页表页复用证据确认）。后续不得在汇报中把本节数字直接说成“已触发 EP3”。

## 2. `resType=128` 与 IOKit 参数错误的精确排因（避免把参数错误误报成沙盒封锁）

本轮重新核对了早期“`resType=128` 返回 `0xe00002be`”的结论来源：

1. **错误码归属**：`0xe00002be`（十进制 `3758097086`）在 `new_resource` 中对应资源工厂返回 `NULL`（`v29 == 0`），不是沙盒 `IOServiceOpen` 拦截（沙盒拦截发生在 open 阶段，而 `sel 8` `resType=0` 同连接已成功）。
2. **早期返回 NULL 的部分原因是我们自己少填了内部必填参数**：
   - `resType=128` 默认分支调 `IOGPUResource::newResourceWithClientBuffer`（`0xfffffff0099163c4`），其内部硬校验 `size(args+72) != 0`、`cpuAddr(args+56) != 0`、`cpuLen(args+64) != 0`，任一为零打 `"invalid arguments"` 返回 NULL。早期测试这三项里的 `+56`/`+64` 填了 0。
   - `flags` 的区间分支位是 **bit `0x2000`**（`inb+22 & 0x20`），对应 `newResourceWithClientAddressRanges`（`0xfffffff0099176c0`），而早期测试写的是 **`0x200000`（bit 21）**，从未测过真正的 `0x2000`。
3. **修正参数后 `resType=128` 仍未成功（诚实记录新边界）**：
   - 本轮补测了 `flags=0x2000` 配 `inb+24(protectionOptions)=0`：按 `newResourceWithClientAddressRanges` 的参数语义，`inb+56` 放指向 `IOAddressRange {u64 address, u64 length}` 结构体的缓冲指针，`inb+64` 放数组项数 `count = 1`（不是字节长度）。实测仍返回 **`0xe00002be`**；`resType=128` 填普通共享内存地址/长度或配 `flags=0x8000` 也全部返回 `0xe00002be`。
   - `IOGPU::createResource`（`0xfffffff0099379d0`，虚槽 `+1456`）创建的是 `AGXResource` 子类实例并调用子类 `init`（虚槽 `+128`）/后续 `IOGPUSysMemory` 构造链；具体拒绝点仍需内核日志打印确认，但**`resType=128` 在当前已试合法参数组合下稳定返回工厂 NULL 是实测事实**。由于 `resType=0` + `inb+32/+40` 已直接实现固定 GVA，后续不再无依据盲刷 `resType=128` 参数排列。
4. **IOKit 用户态 `IOConnectCallMethod` 封装的缓冲指针习惯**：在本轮原生 C 探针封装中，当把 `scalarOutput` 传为 `NULL`（即使对应 count 值与表项一致）时，`sel 8` 返回 `0xe00002c2`；改为传**非 NULL 本地输出数组**并配精确 `scalarOutputCount` 后正常进入方法体返回 `kr=0`。给外部方法传 `inStruct` 非 NULL 但 `inSize=0` 也可能触发严格尺寸拒绝，零长度输入建议传 `NULL, 0` 或使用已校准的同表 ABI 封装。

## 3. 1840 帧全 H 页只读普查（严格 `unsafe_krw(false)` 白名单护栏）

测试方法：通过宿主桥只用 `OP_KREAD` 读取白名单内 `[H, H + 0x680)` 共 **1,840 个完整 H 页快照**（`0x20 + 24*65 = 0x638` 槽区恰好排到 `0x638`）。负载为：60 轮普通 Metal 缓冲分配/填充/释放，叠加前 40 轮新建池连接执行 `command_id=65540` 闸门 + `command_id=3` 事件信号并立即用选择子 `30`（CPU 侧给 LateEval 事件发信号）放行，随后分两批关闭这 40 条池连接。

安全指标：全程 `unsafe_krw(false)` 返回 `0`；调试掩码字节未做非零写入（并在收尾显式写 `0` 验证返回 `true`）；测试前后 `BuildVersion` 均为 `24A437`。

精确统计结果：

| 观测项 | 1840 帧统计值 | 说明 |
|---|---|---|
| `H+0x18`（`cur_slot`） | **`0xffffffff`：1840 / 1840 帧** | 与固件静态闭环完全一致 |
| `H[0]` == `H[8]` == `0x4B1D000000000002` | **1840 / 1840 帧成立** | magic 完好 |
| `powered_off`（`H+0x638`） | **`0`：1840 / 1840 帧** | 未出现 idle 上电标志翻转 |
| `H+0x640` 首字节 / `H[1608]`（`H+0x648`） | **`0`：1840 / 1840 帧** | 27.0 v2 协议下恒 0 |
| SPTM 方 Dekker 字节 `H+0x10`（`lock_ap`） | **`0`：1840 / 1840 帧** | 27.0 SPTM 不拿 H Dekker 锁 |
| 固件方 Dekker 字节 `H+0x11`（`lock_fw`） | **`=1` 共 2 帧（其余 1838 帧为 0）** | 该负载下直接拍到固件持 H Dekker 锁临界区 |
| `flush[64]` 槽 `state`（`H+0x620`） | `0` 有 1826 帧、**`1` 有 13 帧**、**`2` 有 1 帧** | 窗口 `ctx=64` 固件缓存刷新请求真实活跃 |
| `flush[0..63]`（非 64 全部 64 槽） | **全部 1840 帧 `state/addr/size` 全 0（非零帧数 0，`0xDEAD` 标记帧数 0）** | 当前普通负载未在池 `state` 上产生可观测的非 64 槽写入 |

对最后一项的解释（不夸大）：按 `EP7` 静态契约，池 `type=4` 若真产生 `byte56=1`（扫到 Set A PTE 且标 bit3），只会写 `state=2` + `0xDEAD` 并立即返回 `0`，随后 `EP9` 很快清槽。慢速跨 TCP 全页快照（每帧远长于微秒级瞬态）**即使发生了瞬态 `2`/`0xDEAD` 也可能完全漏采**；但结合普通缓冲映射 `options` 通常为普通类的静态证据，更直接的解释是普通 `mtl_buffer`（options 0/1）在该负载下并未在池 `type=4` 状态上制造 Set A 页。两种可能均未构成 SPTM 断言或越权证据。

## 4. `SignalSharedEvent`（`command_id=3`）配池搅动跨队列金丝雀阴性边界

为验证池 `ctx` 换绑（`EP11`→`EP10`）是否使其它 GPU 队列的信号写串到被复用 `ctx` 的旧地址，曾用 64 条自建队列各持一个共享事件（`MTLSharedEvent` 的 Mach 端口名 `_eventPort` 传给 `command_id=3`），每轮每个队列一次提交内含 200 条事件写命令（64 × 200 = **12,800 次信号写/轮**），同时用 80 条新连接做池挤兑搅动；共跑两轮（正序 ascending / 倒序 descending token 排序，两轮 writer 侧合计 **25,600 次信号写**）：

- 两轮后台实测分别 **160 次 `EP10` / 158 次 `EP11`** 与 **160 次 `EP10` / 160 次 `EP11`**（`taskDied=0`、0 panic、`24A437` 不变）。
- 两轮结果全部 **`exact=64, bad=0`**（64 个事件值与各自预期完全一致）。
- 归因：纯 `cmd3` 测试本身从不触发 `Setting CTXID`（不分配池 `context_id`），背景 `EP10/11` 全部来自另开的 `65540` 搅动连接；且事件信号写落点不受后台池 `TTBA[ctx]` 重绑影响。**因此 `command_id=3`（SignalSharedEvent）不能作为“在指定池 `ctx` ASID 下做跨属主访存”的载体，此组合不建议换皮重跑。**

## 5. 重打包原生实验工具的工程经验（供同行避坑）

- 在自定义原生封装里直接调 `IOConnectCallMethod` 抓包或探针时，保持与已验证封装一致的输出缓冲约定（非 NULL 栈数组）可避免 IOKit 用户态提前返回 `0xe00002c2`。
- 使用 Mach-O `__interpose` 时，仅靠普通 `section("__DATA,__interpose")` 变量在当前编译器下可能生成 `flags=0` 的普通段（dyld 不处理）；内联汇编 `.section __DATA,__interpose,interposing` 能生成 `S_INTERPOSING`（`loader.h` 中 `S_INTERPOSING = 0x0d`），但在开 `-dead_strip` 和 LTO 的 Release 工程里若该段没有从 C 代码引用的锚点符号，会被链接器死代码删除。我们已改用带 C 侧锚点引用的写法并在链接产物中核验段存在；另外实现了不依赖 dyld interpose 的 ObjC `method_setImplementation` 方法钩取路径作为备用（公开 ObjC runtime API，无需改 GOT/无需绕过只读页保护）。**以上抓包工具链效果仍属工程在途项，尚未声明已抓到 Metal 模板或完成池 `ctx` ASID 访存。**
- 本工具链默认启动宿主会话的路径在特定分支会使用 `zero64` ANE 探测模型（该模型在 A15 上历史就有不稳定记录），在无 ANE 资源可用时启动会报瞬时资源错误；正常 `initializeWithError`（不带 probe 模式标志）走普通初始化路径。本报告第 1 节的固定 GVA 结论不依赖内核读写会话，全部纯用户态完成。

## 6. 对当前研究位置的诚实小结

1. **已新增证明**：沙盒 `clientType=1` 下 `sel 8` 配 `inb+32/+40` 可精确建立请求 GVA 的固定地址资源映射并正常 wire/unwire/删除；16 路间隔 64 MB 的稀疏固定 GVA 分布构造与卸载可用；固件 `cur_slot` 与镜像恒 `-1` 是静态+动态双重闭环事实；`EP11` 在本机刷 `[64 GiB, 448 GiB)` 且与池合法 GVA 范围重合。
2. **仍未证明（按优先级）**：
   - **U-02（池 `ctx` ASID 访存载体）**：尚未证明能让 GPU 硬件在某个池化 `ctx`（1..63）的根表 `TTBA[k]`/ASID 下对指定 GVA 做读写。下一步工程方向是抓取 Metal 自身真实提交的命令流模板（其 S1/S2 已通过内核流校验器），在自有池队列上替换 GVA 后重放以验证访存落点，而不是继续手搓未知命令字。
   - 固定 GVA 映射的 PTE `options`/`w`/`memattr` 类别与能否在池 `state` 上产生 Set A 页。
   - `EP3` 页表页回收与 `sptm_retype` 非自伤触发器的实测标定。
   - 核心硬件同步性质（CPU `e1os` TLBI + `EP11`→`EP10` 换绑后 GMMU 是否残留旧 ASID 翻译）的真机二值验证。

---

## 7. English Executive Summary

- **Sandbox fixed-GVA mapping proven on retail A15 27.0 (`24A437`) with zero kernel KRW**: In `IOGPUDevice::new_resource` (`0xfffffff00992a010`), non-zero `inb+32` (requested GVA) and `inb+40` (length) after resource initialization dispatch to `IOGPUResource::mapAtAddressLength` (`0x9918d14`, vtable slot `+200`, PAC call salt verified at `0x992a44c` path). It reaches `IOGPUMemoryMap` `mapAtAddress` (`0x994262c`, slot `+184`), which stores the requested GVA at `map+40`, sets `map+16 |= 0x40`, and invokes the GART allocator's fixed-address reservation. On device, `resType=0` with requested GVAs `0x1510000000` and `0x2000000000` returned `kr=0` and returned GVA equal to the exact requested value. `sel 11` requires scalar output count `1` (returning `0xe00002c2` with `0`), and wire/unwire/delete returned cleanly. A sparse layout of 16 chunks spaced 64 MB apart (`0x3000000000` to `0x303c000000`, 1 MB each) achieved `16/16` exact GVA placements and `16/16` clean unmaps. This provides sandbox-reachable control over sparse GVA placement without kernel R/W; however, the resulting PTE `options` class and whether `EP3` fires during reclamation were not yet observed.
- **`resType=128` boundary clarified**: Earlier `0xe00002be` results partly stemmed from missing mandatory internal fields (`inb+56`/`inb+64` zero) and passing `flags=0x200000` instead of the client-address-ranges flag `0x2000`. Even after supplying a proper `IOAddressRange {addr,len}` array with `count=1` and `flags=0x2000` (and `inb+24=0`), `resType=128` still returned factory NULL (`0xe00002be`) across tested combinations. It is not required since `resType=0` already delivers fixed GVA placement.
- **1,840-frame read-only H census** (`unsafe_krw(false)=0`, debug byte `0`, `24A437` unchanged): `cur_slot` (`H+0x18`) = `0xffffffff` in 1840/1840 frames, `powered_off` and `H[1608]` = 0 throughout, `lock_ap` (`H+0x10`) = 0 throughout, firmware `lock_fw` (`H+0x11`) observed = 1 in 2 frames, and `flush[64]` state `1` in 13 frames and `2` in 1 frame. Non-64 slots (`0..63`) stayed all-zero in every snapshot.
- **`SignalSharedEvent` negative**: 25,600 `command_id=3` writes across 64 queues with concurrent background pool `EP10`/`EP11` churn (`160/158` and `160/160` SET/RM pairs) yielded `exact=64, bad=0` in both rounds (`taskDied=0`, no panic). Pure `cmd3` does not bind pool `ctx` and is not a cross-owner pool-ASID write carrier.
- **Unproven**: No working SPTM bypass or PoC. A GPU memory-access carrier that genuinely executes under a pool `ctx` ASID (`TTBA[k]`) (U-02) remains unproven; `cur_slot` race is ruled out on 27.0 A15 firmware (see companion static follow-up report).
