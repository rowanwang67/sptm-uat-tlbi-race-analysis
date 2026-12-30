# iOS 27.2 补丁差分全量补审与勘误（XNU 四版本全核 + 118/118 变化 kext 干净 Hex-Rays 差分）

- **日期**：2026-12-30
- **目标**：iPhone 14（`iPhone14,7`，A15 / T8110，`d27ap`），对比四个离线固件版本：iOS `27.0`（`24A437`）、`27.2 beta 1`（`24B5084k`）、`27.2 beta 2`（`24B5089g`）、`27.2 beta 3`（`24B5099f`）
- **性质声明**：本文是**纯离线静态补丁差分完整性审计与勘误**。本次补审**没有触碰手机、没有使用内核读写、没有做任何新上机压测**；仍然**没有可用的 SPTM 绕过 PoC，也没有跨属主物理内存读写原语**。
- **配套材料**（全部纯 Python 标准库、脱敏、可从任意目录独立运行）：
  - [脱敏证据 JSON](./patch_diff_full_audit/evidence_patch_diff_full_audit.json)：含 118 个变化 kext 的逐模块匹配/差异计数与全库 UAT 字符串集合比对标志、4 段 XNU 全核干净差分汇总、跨版本 `mnem_hash` 连续性表与精选非 UAT 安全加固清单。
  - [标准库自证脚本](./patch_diff_full_audit/verify_patch_diff_full_audit.py)：默认执行 **656/656** 项不变量与脱敏检查；`--self-test` 额外通过 **4/4** 项防篡改拒绝测试与合成 SQLite 差分引擎端到端冒烟测试。
  - [可复现干净差分引擎](./patch_diff_full_audit/pseudocode_db_clean_diff.py)：无任何硬编码本地路径，读取你自己导出的 IDA Hex-Rays `pseudocode.db`（SQLite）即可复算同一套指标。

---

## 0. 勘误与延续声明（必读）

这次补审的起因，是重新审视“我们对补丁差分到底做没做全”。核查原始数据库与差分缓存后的答案是：**SPTM 本体、DeviceTree 与固件 UAT 的差分此前确实做扎实了；但对 XNU 其它部分和其它 kext 的审阅并没有做全，且我们内部曾把局部抽样夸大成全局结论。**

需要把两件事分清楚：

1. **公开旧结论中被证实正确、且本次得到大幅加强的部分**：
   2026-12-29 发布的 [`runtime_validation/UAT_DEKKER_SINGLE_SIDED_MEASUREMENT_2026_12_29.zh-CN.md`](../runtime_validation/UAT_DEKKER_SINGLE_SIDED_MEASUREMENT_2026_12_29.zh-CN.md)（及其 `evidence_uat_dekker_xnu_diff.json`）公开核验的是 **8 个 XNU `IOUAT`/`pmap_iommu` 核心函数**与 **10 个 AGX `agxk_secure_mmu.cpp` 函数**在 27.0 与 b3 之间伪代码一致。这 8 个和 10 个函数的结论本身**是对的**。本次全量复核把它进一步推广为：
   - `IOUnifiedAddressTranslator.cpp` 相关的 **全部 17 个函数**、`t8110dart.c` 相关的 **9 个函数**、`pmap.c` / `pmap_data.c` 相关的 **88 个函数**，机器指令助记符序列哈希（`mnem_hash`）在 `27.0 → b1 → b2 → b3` **三段跳变中新增数全部为 0**；
   - `AGXG14P` `b2→b3` 干净伪代码差分的 `flow_diff` 中，引用 `secure_mmu` / `SecureGart` 字符串的函数为 **0 个**。
2. **错误并被正式撤回的部分（泛化过度，以及未完成的全量覆盖）**：
   我们内部工作台账曾把上述抽样结论过度泛化为“**XNU 全核零逻辑变化、其它所有变化 kext 均已排除，重跑属于重复劳动**”（内部台账标签 `A-37`/`D-21`；这组内部标签未作为结论写入公开证据 JSON）。这一泛化是**错误的，在此正式撤回**：
   - XNU 在 `b2→b3`（以及更早的 `27.0→b1`、`b1→b2`）确实有**上百个函数**发生了真实的机器指令或逻辑变化，其中包括一批**与 UAT 无关、但本身属于安全加固的改动**（见 §3.3），旧审阅因为只盯 `sptm/pmap/uat` 关键词或屏蔽调用目标而把它们漏掉了。
   - 全 kernelcache 哈希差分中有变化的 **119 个模块**（含 `com.apple.kernel`）里，除内核外 118 个 kext 中当时只有 **8 个**做过完整伪代码差分汇总，**110 个有函数哈希变化的 kext 未做完整伪代码差分审阅**。
   - XNU 早期两段 `27.0→b1` 与 `b1→b2` 的全核差分此前**从未运行过**（只做过 `b2→b3` 和 SPTM 单体的早期 Diaphora）。

**本次补审已经把这三大缺口全部补齐，最终结论不是推翻三件套，而是让“三件套”结论第一次建立在全量而非抽样的证据之上。**

---

## 1. 方法与为什么这次不会再“筛掉”改动

### 1.1 干净的 Hex-Rays `pseudocode.db` 差分（不屏蔽 `bl` 目标，不只按关键词挑函数）

我们对 IDA Pro 9.1 全量反编译导出的 `pseudocode.db`（表 `funcs` 含 `ea`、`insns`、`pseudo`、`mnem_hash`、`strings`）运行统一清洗引擎（`cache_version = 2`）：

- **调用目标不屏蔽成同一个哑元**：`bl sub_...` 在伪代码中的 `sub_<hex>` 会被映射为按配对关系确定的规范编号 `CP<函数索引>`（未配对/外部调用记为 `CEXT`）。这样**调换被调函数、新增调用端点都会暴露为差异**，不会像旧脚本那样把 `bl A` 改成 `bl B` 抹平。
- **归一化噪声**：去掉局部变量声明行、行尾注释、Apple 编译机临时目录 UUID 路径、`loc_`/`sub_`/`off_` 等符号名（统一为 `SYM`）与大地址常量，规范化局部变量命名顺序（`V1..`），并折叠 panic 宏里的源码行号。
- **四桶互斥且完备**，对每个模块严格满足以下可机验恒等式（校验脚本逐模块强制检查）：
  - `identical + imm_only + callee_only + flow_diff == matched`
  - `matched + unmatched_a == funcs_a` 且 `matched + unmatched_b == funcs_b`
- **特别说明 `imm_only` 桶的语义**：`imm_only` 是把行内数字令牌替换为 `N` 后骨架相同的函数。它既包含字段偏移平移和行号变化，也包含**真实的位掩码/立即数改动**（例如选项掩码 `0x4069 → 0x4169`、标志位检查变化等）。因此本文**绝不把 `imm_only` 当“纯噪声”一笔勾销**，而是单独列出 §3.3 的精选安全加固清单，并对所有 kext 做不依赖数字/配对的全库字符串扫描。
- **`mnem_hash` 连续性独立佐证**：`mnem_hash` 是机器码助记符序列的哈希（不含绝对地址/立即数位移）。对按源文件字符串标记出的 UAT/pmap/DART 函数集合，直接跨库统计 `b侧 mnem_hash 集合 − a侧 mnem_hash 集合` 的大小，不受伪代码排版差异影响。

### 1.2 配对局限与“全表字符串扫描”兜底（防止配对失败掩盖新增代码）

自动配对采用：① 唯一 `mnem_hash` 一对一配对；② 同 `mnem_hash` 等长组（≤50）按字符串重叠贪心配对；③ 有界伪代码相似度模糊配对（阈值 0.62）。在小型 getter/thunk 高度重复或带 MBA 混淆算术的模块（如 `ASIOKit`、`AppleBasebandPCI`）里，这种配对会产生较多交叉配对或未配对计数。

为防**配对漏配掩盖了 b3 新增的 UAT 函数**，我们额外做了一个完全不依赖配对的兜底检查：
> 直接用 SQLite 遍历全部 118 个 kext 各自 b2 与 b3 `pseudocode.db` 中的**每一行函数**（包含所有 `unmatched` 函数），提取匹配 `sptm`、独立词 `uat`、`tlbi`、`gmmu`、`IOUnifiedAddress`、`prepareFWUnmap`（大小写不敏感）的字符串集合与伪代码命中函数数。

结果：**118/118 个 kext 的 b2 与 b3 的上述 UAT 相关字符串集合完全相等（0 新增、0 减少），且伪代码/字符串命中该正则的函数数量逐一相等。** 换句话说，即使某些小函数没配上对，b3 也不可能悄悄多出任何带 UAT/SPTM/TLBI 标识的新代码而没被看到。

---

## 2. kext `b2→b3`：118/118 个函数哈希变化非内核 kext 全部跑完干净 Hex-Rays 差分

### 2.1 总体数字

在 251 个 kext 的函数哈希对比清单中：21 个无代码段，111 个非内核 kext 函数哈希零变化，**119 个模块有函数哈希变化**（`com.apple.kernel` + **118 个非内核 kext**）。本次这 **118 个非内核 kext 全部完成 `cv=2` 干净伪代码差分**（其中 8 个早年做过局部摘要但未过本干净引擎的模块，本次也利用已有 `pseudocode.db` 补算，未重复反编译）：

| 指标 | 数值 |
|---|---|
| 覆盖 kext 数 | **118 / 118**（100%） |
| A 侧函数总数（`funcs_a`） | 141,640 |
| 配对成功函数对（`matched`） | 140,009 |
| 归一化后完全一致（`identical`） | **137,108（占 `matched` 的 97.93%）** |
| `imm_only` | 2,093 |
| `flow_diff` | **808** |
| 未配对（`unmatched_a` / `unmatched_b`） | 1,631 / 1,361 |
| `flow_diff == 0` 的 kext 数 | **78** |
| `flow_diff ≤ 5` 的 kext 数 | **98** |
| `flow_diff > 50` 的 kext 数 | **仅 2 个**（`ASIOKit` 与 `AppleBasebandPCI`） |
| **b3 新增 UAT/SPTM/TLBI/GMMU 字符串** | **0（118/118 字符串集合完全相等）** |

### 2.2 差异集中在哪、具体是什么（人工逐类抽看结论）

808 条 `flow_diff` 高度集中在少数非图形/非 UAT 模块；其余模块大多只有 0～6 条，且内容主要是反编译器渲染差异和成员偏移平移：

| kext | `funcs_a → funcs_b` | `matched` | `identical` | `imm_only` | `flow_diff` | 人工核查定性 |
|---|---:|---:|---:|---:|---:|---|
| `com.apple.driver.ASIOKit` | 807 → 999 | 454 | 124 | 25 | 305 | 函数含 MBA 混淆算术（如 `(A1 ^ C1) + ((2*A1)&C2)`）与间接跳转表 `loc_` 偏移；未匹配函数字符串为空，无 UAT 特征。 |
| `com.apple.driver.AppleBasebandPCI` | 2,597 → 2,396 | 2,055 | 1,694 | 147 | 214 | 基带内部类/控制逻辑布局重构，原型与局部控制流重排；无 UAT/TLBI 字符串变化。 |
| `com.apple.driver.AppleBasebandPCIMAVControl` / `...MAVPDP` | — | 905 / 390 | — | 21 / 91 | 39 / 29 | 同属基带控制逻辑调整，无 UAT 命中。 |
| `com.apple.filesystems.apfs` | 2,952 → 2,954 | 2,944 | 2,802 | 116 | 26 | 格式化字符串多行参数拆行、行号（如 12571→12546）与空字符串字面量折叠；keybag/Namedstream 常规文件系统代码。 |
| `com.apple.driver.AppleH11ANEInterface` | 5,292 → 5,302 | 5,277 | 4,860 | 395 | 22 | 超时日志单位 `"ms"`→`"seconds"`、成员 `+8` 偏移平移、ANE↔AGX `SharedEventAgent` 共享事件栅栏/通知协同增强与电源过期 epoch 处理；**非 SPTM/UAT**。 |
| `com.apple.AGXG14P` | 3,223 → 3,223 | 3,215 | 2,600 | 609 | 6 | 类结构体单 8B 字段插入导致的统一 `+8` 偏移平移（如 `A1[40]→A1[41]`、`101232→101240`）与电源性能表一处 `>`→`>=`；`secure_mmu`/`SecureGart` 函数 `flow_diff` 为 0。 |
| `com.apple.iokit.IOGPUFamily` | 2,217 → 2,217 | 2,210 | 1,992 | 209 | 9 | `IOGPUEventMachine::waitForStamp` 超时/取消标志条件、`IOGPUWorkQueue` 停滞日志与调度器 `+8` 字段偏移/新增调度状态字节（`+401`）；`IOGPUSysMemory::wire` 内 `+8` 偏移与属性标记调用；**无 UAT/TLBI**。 |
| `com.apple.iokit.IOSurface` | 1,468 → 1,468 | 1,468 | 1,467 | 0 | 1 | 唯一一处 `flow` 为同一 3204 指令函数内成员指针偏移 `+1520 → +1008`；其余 1467/1468 完全一致。 |
| `com.apple.driver.AppleMobileFileIntegrity` | 1,164 → 1,164 | 1,164 | 1,158 | 2 | 4 | 两组结构相近函数（参数个数反编译推断略有不同）交叉配对造成的互反差异，实际逻辑等价。 |
| `com.apple.security.sandbox` | 908 → 908 | 905 | 857 | 28 | 20 | Sandbox profile 编译/标志位格式串（`%lu`→`0x%lx`）、变参函数原型恢复（`SYM(V1,...)` vs `SYM(V1)`）与 operation count 位打包表达式整理；与 UAT 无关。 |
| `com.apple.driver.AppleDCP` / `AppleMobileDispH14P-DCP` / `IOMobileGraphicsFamily-DCP` | — | — | — | — | 6 / 5 / 3 | DCP reset 期间拒绝 block 写入并打错误日志、电源退出死等诊断提示、显示模式回退日志与字段清零宽度差异（`*(_WORD*)` vs `*(_BYTE*)` 同值写 0）。 |
| `com.apple.kec.corecrypto` | 1,968 → 1,967 | 1,960 | 1,948 | 2 | 10 | 函数签名无符号类型修饰与交叉配对尾参差异。 |

加上其它小差异模块（`AppleAVE2` flow 16、`ApplePPMCPMS` flow 6 等），**没有任何一处 kext 改动指向新增 UAT 映射/卸载端点、TLBI 下发或页表所有权转换路径。**

---

## 3. XNU 主内核：四个版本全核干净差分与跨四版 `mnem_hash` 连续性

### 3.1 四库齐备、同一引擎、同一归一化口径的全核结果

本轮先用 IDA Pro 补做了 `b1` 主内核（`com.apple.kernel`）的反编译（20,838 个函数，成功导出 20,807 个伪代码），`kernel_27_0` / `kernel_b2` / `kernel_b3` 直接复用既有 `pseudocode.db`（未重复反编译）。四段差分全部由当前同一 `cv=2` 引擎（`SYM_HEX` 已含 `loc_`）计算：

| 对比段 | `funcs_a → funcs_b` | `matched` | `identical` | `imm_only` | `flow_diff` | `unmatched_a / b` |
|---|---:|---:|---:|---:|---:|---:|
| `27.0 (24A437) → b1 (24B5084k)` | 20,610 → 20,838 | 20,459 | 18,690（91.4%） | 455 | 1,314 | 151 / 379 |
| `b1 (24B5084k) → b2 (24B5089g)` | 20,838 → 20,841 | 20,819 | **20,428（98.12%）** | 114 | 277 | 19 / 22 |
| `b2 (24B5089g) → b3 (24B5099f)` | 20,841 → 20,843 | 20,797 | **20,438（98.27%）** | 220 | **139** | 44 / 46 |
| `27.0 (24A437) → b2 (24B5089g)`（跨两段参考） | 20,610 → 20,841 | 20,447 | 18,678 | 537 | 1,232 | 163 / 394 |

**口径说明**：
- 上表 `flow_diff` 仍是**伪代码行级**差异，里面还有两类非逻辑噪声：① 纯 `BTI` 跳转表汇编注释地址差异（例如 `b1→b2` 的 277 条里有 56 条纯 BTI）；② Hex-Rays 字面量折叠（`""` 与 `(const char *)SYM` 互换）、`TPIDR_EL1` 传参类型推导（`SYM()` 与 `SYM(StatusReg)`）、以及折行后夹在参数列表里的源码行号数字。
- 在 `b2→b3` 上，另做过一套独立机器码层面对齐（保留 `bl` callee 配对映射、去寄存器重命名后比对助记符序列），得出 **126 个函数真正改变助记符序列**；上表统一引擎给出 **139 个 `flow_diff`**，两者高度一致，共同证明 **b3 在 XNU 确有约 120～140 个真实非平凡代码变化**，只是它们不是 UAT。

### 3.2 跨四版 `mnem_hash` 机器指令连续性（最核心的“无隐藏 UAT 补丁”证据）

直接按源文件字符串标签把函数从 `kernel_27_0`、`kernel_b1`、`kernel_b2`、`kernel_b3` 四个 `pseudocode.db` 中筛出来，统计每一跳目标版本里“助记符序列哈希在源版本中不存在”的函数种数：

| 函数集合标签 | 四版本各自筛出的函数数 | `27.0→b1` 新 `mnem_hash` 种数 | `b1→b2` 新 `mnem_hash` 种数 | `b2→b3` 新 `mnem_hash` 种数 |
|---|---:|---:|---:|---:|
| `IOUnifiedAddressTranslator.cpp`（XNU IOUAT） | 17 / 17 / 17 / 17 | **0** | **0** | **0** |
| `t8110dart.c`（T8110 DART 驱动层） | 9 / 9 / 9 / 9 | **0** | **0** | **0** |
| `pmap.c` / `pmap_data.c` | 88 / 88 / 88 / 88 | **0** | **0** | **0** |
| `sptm.h` / `sptm.c` / `sptm_function` 字符串引用函数 | 29 / 29 / 29 / 29 | 5（见注） | **0** | **0** |

注：那 5 个在 `27.0→b1` 变化的引用函数里，4 个是 `vm_fault.c` / `vm_pageout.c` 调用 `sptm_get_frame_type` 的包装/内联位置发生行号与函数签名排版变化；第 5 个是 `arm_init_sptm.c` 的**开机阶段** `memsize` 解析处新增了 iBoot carveout 大小一致性检查（`"memsize=%u MB leaves no memory for XNU/SPTM to manage: the iBoot carveouts alone are %llu MB @%s:%d"`）。它只在开机内存布局校验阶段执行，**不是运行期 UAT/TLBI 端点**，且 `b1` 之后零变化。

### 3.3 旧关键词审阅漏掉的 XNU 独立安全加固（已逐项从机器码 diff 核准）

这就是为什么“只查 `IOUAT`/`pmap` 字符串没变”不等于“XNU 没变”。以下是本次补齐后确认的**与 UAT 无关、但属于真实安全/权限加固**的变化（地址为 A 侧静态内核地址；机器指令数来自机器码对齐 diff，并记录了它是否也出现在统一伪代码引擎的 `flow_diff` 桶中——部分位掩码或局部块重构在伪代码桶里落入 `imm_only` 或显示为等价重排）：

| 跳段 | 模块/位置（A 侧地址） | 机器指令数变化 | 干净伪代码 `flow_diff` 桶内？ | 改动实质 |
|---|---|---:|---|---|
| `b2→b3` | 异常端口策略 `0xfffffff00a2a4100`（`com.apple.private.set-exception-port`） | 81 → 86 | 是 | 在异常端口设置权限检查中新增放行 `com.apple.security.cs.debugger`。 |
| `b2→b3` | 异常端口策略重构 `0xfffffff00a2af398`（含 `only-one-exception-port`） | 166 → 170 | 否（机器码 diff 核准） | 策略位 `TST`/`UBFX` 位域判定重构。 |
| `b2→b3` | `thread_set_state` 权限策略 `0xfffffff00a30883c`（`com.apple.private.thread-set-state`） | 311 → 326 | 是 | 新增权限检查调用与条件分支。 |
| `b2→b3` | `memory_object.c` `0xfffffff00a35e53c` | 1086 → 1131 | 否（机器码 diff 核准） | 新增 `+0xE8` 计数器 `+1` 溢出保护 panic 分支（`LDR/ADD #1/LSL #31/STR/CMP ASR#31`）与 bit3 提取语义变化。 |
| `b2→b3` | `IOMemoryDescriptor.cpp` 两处 `0xfffffff00aa09880` / `0xfffffff00aa0a104` | 531→536 / 488→493 | 是 / 否 | 新增 `([R+0x20] & 0xF0) == 0x20` 与 `options & 0x400` 位检查，调用内部映射辅助函数前压入零化的栈输出参数。 |
| `b2→b3` | `IOLib.cpp`（`IOPageableMapForAddress` 包装，`0xfffffff00aa126d0`） | 143 → 144 | 否 | 同类标志检查与零化输出参数调整。 |
| `b2→b3` | `vm_map_remap` `0xfffffff00a379e80` | 435 → 439 | 是 | 选项掩码 `0x4069` → `0x4169`（新增 `0x100` 选项位）。 |
| `b2→b3` | `kern_fork.c` `0xfffffff00a7b273c` | 616 → 621 | 是 | `+0x450` 标志由普通字节读改为 `LDR`+`LDSET` 原子置位 bit4 并判 bit8。 |
| `b2→b3` | `tty_ptmx.c` 3 函数与 `kernel_map` 特判（`b2 0xfffffff00a368734` ↔ `b3 0xfffffff00a2e47c0`） | 小幅调整 | 部分否 | tty 空指针防护重构；对全局 `kernel_map` 的特定豁免分支。 |
| `b1→b2` | `0xfffffff00a2f4b50`（`com.apple.security.fatal-exceptions` 检查函数） | 49 → 63 | 是 | 新增 `com.apple.private.verified-jit-mode` 权限查询分支。 |

**早期两段的新增字符串证据**（剔除编译路径与 `loc_` 后的干净字符串集合差）：
- **`b1→b2`**：全核干净新增字符串**总共只有 7 条**——内核版本横幅、`com.apple.private.verified-jit-mode`（唯一新权限项）、两条 Skywalk 网络 `flow divert` 端口日志字符串、函数名串 `necp_set_socket_resolver_signature_from_parameters`，以及两条不可打印二进制字节噪声串。**没有任何 SPTM/UAT/TLBI/pmap 新字符串。**
- **`27.0→b1`**：干净新增字符串 319 条，安全相关主要是 coredump 权限项（`com.apple.private.coredump-encryption-key`、`com.apple.private.custom-coredump-location`、`com.apple.private.enable-coredump-on-panic-seed-privacy-approved`）、`com.apple.private.security.file-unencrypt-access`、`vm_map` 段索引溢出保护文案、`root memory device` 范围获取失败日志，以及 §3.2 提到的 `arm_init_sptm.c` 开机 carveout 尺寸检查。**同样没有新增 UAT/TLBI 运行期端点。**

---

## 4. 早期 kext（`27.0→b1` 与 `b1→b2`）覆盖范围与诚实边界

为了绝不把“部分做了”吹成“全做了”，这里明确写出早期两段非内核 kext 的覆盖边界：

- **已做的**：
  1. 从 Apple 官方 IPSW 提取并解压拆出了 **b1 全部 251 个 kext** 与 **27.0 全部 250 个 kext**。
  2. 对两段分别跑了全量 Capstone 机器码函数级差分（`27.0→b1` 249 对、`b1→b2` 250 对 kext 结果落盘），并用正确字段（`strs_a`/`strs_b`/`diff`，且覆盖 `flow`/`imm_only`/`added_b`/`removed_a`）扫描 `sptm`/`uat`/`tlbi`/`gmmu`/`iommu`/`dart`/`pmap`/`page table`：
     - `AppleT8110DART` 在两段的 `flow_change` 都是 **0**（`27.0→b1` 为 92 个立即数/偏移差异和 2 个未匹配小函数；`b1→b2` 为 40 个立即数差异和 8 个 `callee_only`）。
     - `IODARTFamily` 在 `b1→b2` 的 `flow_change` 仅 **1 条**，差异是分支标签编号重排与两条 `bl` 顺序交换，无新字符串。
  3. 全量扫描中唯一强命中 `kern.sptm.event_counters.SWWA_TLBI_ALL` 与 `agxk_uat.cpp`（`AGXUAT::allocPageTables`）字符串的是 `AGXG14P` 在 `b1→b2` 的两处函数。我们专门补反编译了 `b1` 的 `AGXG14P`（IDA 反编译 3,222/3,222 全成功）并跑干净 Hex-Rays 差分（结果已汇总进证据 JSON）：
     - `matched=3,222`（`funcs_a=3,222`，几乎全量配对），`identical=3,080`、`imm_only=129`、`flow_diff=13`、`unmatched_a=0`；
     - 那两个带 UAT 字符串的函数**根本没有进入 `flow_diff`**，只落在 `imm_only`（纯字段偏移 `+0x180→+0x198` 与 `+0xf68→+0xf80`）；
     - 13 条 `flow_diff` 全是 Hex-Rays 指针类型强转写法差异（`*(_QWORD **)` vs `*(_QWORD *)`）和 `__DATE__` 编译时间字符串（`Sep 4` → `Sep 13`）。
- **未做的边界**：早期 `27.0→b1` 与 `b1→b2` 两段，我们**没有对全部约 250 个非内核 kext 逐一反编译并做逐函数 Hex-Rays 干净差分**（b2→b3 那一段已做到 118/118 全量 Hex-Rays）。要补齐早期两段的全部 kext Hex-Rays，需要额外批量反编译数百个 b1/27.0 模块（约 1～1.5 小时机器时间）。就当前 SPTM UAT 补丁归属而言，SPTM 单体本身在早期两段已有 Diaphora 对比，XNU `IOUAT`/`pmap`/`t8110dart` 跨四版 `mnem_hash` 全为 0，早期 kext 全量机器码与字符串扫描及命中点 Hex-Rays 复核也均未发现任何 UAT 新端点信号。

---

## 5. 最终裁决：补丁三件套结论不变，且证据等级从抽样升到全量

1. **`b3` 针对 SPTM/UAT 的补丁面仍然且仅仅是已公开定位的三件套**：
   - **SPTM 6 个函数**：`EP3 UNMAP_TABLE`、`EP7 PREPARE_FW_UNMAP_CONTINUE`、`EP9 UNMAP_CONTINUE`、`EP11 REMOVE_CTX_ID`（这 4 个 UAT 端点内联 `uat_sync_outer_tlb_sapt_flush`：CPU TLBI `dsb` 后加 H 页 Dekker 参与者 0 同步锁 + 可选 GMMU `0x17038` bit16 核验）、`SPTM_FUNCTIONID_RETYPE`、`uat_bootstrap_parse_dt`。
   - **DeviceTree 新增 3 个属性**（`sgx` 节点）：`verify-gmmu-tlbis-at-sync = 1`、`gmmu-tlbi-verification-reg = 0x204017038`、`gmmu-tlbi-verification-bit = 16`。
   - **AGX GPU 固件 3 个 UAT 函数**：`__rtk_mmu_uat_flush_request`、`__rtk_mmu_uat_idle`、`__rtk_mmu_uat_wake` 删除旧的单边握手收尾序列，并对上下文指针加 `AUTDB` 认证。
2. **XNU 与所有 kext 的新增 UAT/TLBI 端点数 = 0**：XNU 的 17 个 `IOUnifiedAddressTranslator.cpp` 函数、88 个 `pmap.c/pmap_data.c` 函数和 9 个 `t8110dart.c` 函数跨四版机器指令助记符哈希 0 变化；118 个变化 kext 的 UAT 相关字符串集合 b2 与 b3 逐一全等、干净伪代码差分均为业务偏移/格式化/显示与调度小修。本次新识别出的 XNU 改动属于通用内核安全加固（异常端口/`thread_set_state` 权限、内存对象计数器与描述符标志检查、`vm_map_remap`/`fork` 细节、`verified-jit-mode` 等），与 UAT 卸载竞态无直接耦合。
3. **对主线漏洞研究的意义**：补丁定位本身不再是未闭合风险点。要继续在 27.0 `24A437` 上研究绕过，重点仍是已知的 27.0 单边同步模型本身（SPTM 侧卸载/释放页/释放 ctx 不拿 H-Dekker 锁、固件侧持锁的交错窗口与 `flush` 槽状态机语义），而不是继续寻找“是否还有另一个被漏审的补丁函数”。**目前仍未实现非自伤的跨属主物理内存越权或 SPTM 绕过。**

---

## 6. 自证与独立复现方法

不需要连接任何设备，也不需要任何私有文件：

```bash
# 1. 默认校验脱敏证据 JSON（656 项不变量与脱敏检查）
python3 static_model/patch_diff_full_audit/verify_patch_diff_full_audit.py

# 2. 自包含测试：验证 4 类数据篡改均被拒绝，并在临时目录跑合成 SQLite 差分引擎端到端测试
python3 static_model/patch_diff_full_audit/verify_patch_diff_full_audit.py --self-test
```

如果你有自己用 IDA Pro 反编译导出的 `pseudocode.db`（SQLite 表 `funcs(ea, name, size, insns, pseudo, mnem_hash, strings)`，其中 `mnem_hash` 为机器码助记符序列哈希），可用随附便携脚本直接复算任意两个模块：

```bash
python3 static_model/patch_diff_full_audit/pseudocode_db_clean_diff.py \
  my_module /path/to/old_pseudocode.db /path/to/new_pseudocode.db /tmp/out_diff.json
```

---

## 7. 脱敏与合规声明

- 未上传任何内部逐条工作台账原文；文中提及的内部条目编号仅用于指代被撤回的过度概括记录。
- 证据 JSON、脚本与报告不包含设备 UDID、本机 macOS 用户目录绝对路径、Apple 编译机临时目录 UUID、KASLR slide 或运行期堆地址。
- 本次全部为本地静态二进制分析；文中所引用的既有真机实验结果沿用仓库此前报告的边界声明（`unsafe_krw=false` 或借权沙盒实验，均非 SPTM 绕过）。
- 借权 `uid=0` 相关公开成果归属仍以 [`runtime_validation/A15_BORROWED_UID0_ROOTASSIST_24A437.zh-CN.md`](../runtime_validation/A15_BORROWED_UID0_ROOTASSIST_24A437.zh-CN.md) 的声明为准（属于 `Zichao-xu/ADAM` 及上游作者）；本差分报告与该 `uid=0` 成果相互独立，也未将 `uid=0` 等同于 SPTM 绕过。

---

## 8. English Executive Summary

**Status & scope.** Pure offline static patch-diff completeness audit and correction for iOS 27.2 beta 3 (`24B5099f`) on A15 (`iPhone14,7` / `d27ap`), comparing four builds: `27.0` (`24A437`), beta 1 (`24B5084k`), beta 2 (`24B5089g`), and beta 3 (`24B5099f`). **No device runs, no KRW, and still no working SPTM bypass PoC or cross-owner primitive.**

**Correction — what stands and what we retract.** Our public 2026-12-29 report verified that **8 specific XNU `IOUAT`/`pmap_iommu` functions** and **10 AGX `agxk_secure_mmu` functions** were unchanged. That sampled claim **stands and is now greatly strengthened**. However, an internal working-ledger generalization (internal labels `A-37`/`D-21`, not part of the public evidence JSON) wrongly extrapolated those samples into *"the entire XNU kernel has zero logic changes and all other changed kexts are excluded"*, and treated broader re-diffs as redundant. We formally **retract that overgeneralization**: XNU does contain roughly 120–140 genuinely changed functions per relevant hop, including real non-UAT security hardenings, 110 hash-changed kexts had not received full pseudocode review at the time, and full-kernel `27.0→b1` / `b1→b2` clean diffs had never been run. Those gaps are now closed offline.

**Full coverage & reproducible method.** We use a clean Hex-Rays `pseudocode.db` diff engine (`cv=2`, published here) that **does not blanket-mask `bl` call targets** (calls are canonicalized to matched-pair indices `CP<i>` so callee swaps surface) and satisfies exact accounting invariants per module (`identical + imm_only + callee_only + flow_diff == matched`). Because fuzzy pairing can be noisy on small duplicated thunks or MBA-obfuscated modules (`ASIOKit`, `AppleBasebandPCI`), we also run a **pairing-independent full-table SQLite scan** over every function (including unmatched ones) in all 118 kext pairs.

- **118/118 hash-changed non-kernel kexts (`b2→b3`)**: 141,640 A-side functions, 140,009 matched, **137,108 identical (97.93%)**, 2,093 `imm_only`, 808 `flow_diff` (78 kexts have `flow_diff=0`, 98 have `≤5`; only `ASIOKit` and `AppleBasebandPCI` exceed 50). **The set of UAT/SPTM/TLBI/GMMU-related string literals is byte-for-byte identical between b2 and b3 in every one of the 118 kexts (0 new strings, 0 removed)**, and tagged function counts match one-for-one. Manual review of AGX/IOGPU/IOSurface/AMFI/sandbox/ANE/DCP differences shows struct offsets (`+8`/`+16`), decompiler type/variadic rendering, log formats, and display/scheduler tweaks — no new UAT or TLBI endpoint.
- **XNU full-kernel clean diffs (4 uniform `cv=2` rows)**: `27.0→b1` (`matched=20,459`, `identical=18,690`), `b1→b2` (`matched=20,819`, `identical=20,428`, 98.12%), `b2→b3` (`matched=20,797`, `identical=20,438`, 98.27%, `flow_diff=139` vs 126 mnemonic-sequence changes in an independent machine-code pass), `27.0→b2` (`matched=20,447`, `identical=18,678`).
- **Machine-mnemonic hash (`mnem_hash`) continuity across all four builds**: tagged functions from `IOUnifiedAddressTranslator.cpp` (17), `t8110dart.c` (9), and `pmap.c`/`pmap_data.c` (88) have **zero new `mnem_hash` values at all three hops** (`27.0→b1`, `b1→b2`, `b2→b3`). Their machine instruction mnemonics never changed.
- **Non-UAT XNU security hardenings found by the full review**: exception-port policy allowing `cs.debugger` and policy refactor, `thread_set_state` entitlement check additions, `memory_object.c` `+0xE8` counter overflow guard and bit3 decode change, `IOMemoryDescriptor.cpp` (`0x20`/`0x400`) flag checks, `vm_map_remap` mask `0x4069→0x4169` (new `0x100` bit), `kern_fork` atomic `LDSET` flag inheritance, `tty_ptmx` NULL guards, and `kernel_map` special-case handling. New clean strings: `b1→b2` has only **7** (version banner, sole new entitlement `com.apple.private.verified-jit-mode`, two Skywalk flow-divert log strings, one function-name string, two binary artifacts); `27.0→b1` adds coredump/`file-unencrypt-access` entitlements and a **boot-only** `arm_init_sptm.c` iBoot carveout memory-size sanity check — none are runtime UAT/TLBI endpoints.
- **Early kext hops (`27.0→b1`, `b1→b2`) — explicit boundary**: full per-kext Hex-Rays diff on *all ~250* early kexts was **not** run. Coverage was full Capstone machine-code diffs (249/250 kexts) + string/diff scanning (`AppleT8110DART` `flow_change=0` on both hops; `IODARTFamily` 1 branch-label noise on `b1→b2`) plus targeted IDA Hex-Rays clean diff on the sole UAT-string hit `AGXG14P` `b1→b2` (`13` flow diffs, all pointer type-cast rendering and `__DATE__` strings; UAT-string functions are offset-only `imm_only`).

**Bottom line.** The beta 3 UAT fix surface remains confined to the known **three-piece set**: **SPTM (6 functions)** with post-TLBI `uat_sync_outer_tlb_sapt_flush` H-Dekker synchronization and optional GMMU `0x17038` bit16 verification, **DeviceTree (3 new `sgx` properties)** (`verify-gmmu-tlbis-at-sync=1`, `0x204017038`, bit `16`), and **GPU firmware UAT (3 functions)** removing the one-sided handshake tail plus `AUTDB`. Zero new UAT/TLBI endpoints exist in XNU or the changed kexts. **SPTM bypass on 27.0 remains unachieved.**

**Artifacts & verification.** Evidence JSON: `static_model/patch_diff_full_audit/evidence_patch_diff_full_audit.json`; verifier (`656/656` invariant & privacy checks by default, plus `4/4` tamper rejections and a synthetic SQLite engine smoke test under `--self-test`); portable diff engine `static_model/patch_diff_full_audit/pseudocode_db_clean_diff.py` (stdlib only, read-only on input DBs).
