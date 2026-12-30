# 跨组件补丁差异分析：iOS 27.2 Beta 3 SPTM UAT / TLB 失效竞态修复

> **🆕 2026-12-30（勘误与全量补审）— 补丁差分全量补审：118/118 变化非内核 kext 干净 Hex-Rays 差分 + XNU 四版本全核干净差分，并正式撤回内部“全核零逻辑变化”的过度泛化**：[`static_model/PATCH_DIFF_FULL_AUDIT_AND_CORRECTIONS.md`](./static_model/PATCH_DIFF_FULL_AUDIT_AND_CORRECTIONS.md)（[English summary §8](./static_model/PATCH_DIFF_FULL_AUDIT_AND_CORRECTIONS.md#8-english-executive-summary)） · [脱敏证据 JSON](./static_model/patch_diff_full_audit/evidence_patch_diff_full_audit.json) · [标准库自证脚本](./static_model/patch_diff_full_audit/verify_patch_diff_full_audit.py)（**656/656 PASS**；`--self-test` 另含 **4/4** 防篡改拒绝与合成库引擎测试） · [可复现差分引擎](./static_model/patch_diff_full_audit/pseudocode_db_clean_diff.py) — **延续并加强**：旧公开报告核对的 8 个 XNU `IOUAT`/`pmap_iommu` 与 10 个 AGX `secure_mmu` 函数未变仍然成立；现扩展证明 `IOUnifiedAddressTranslator.cpp`(17)、`t8110dart.c`(9)、`pmap.c/pmap_data.c`(88) 的 `mnem_hash` 在 `27.0→b1→b2→b3` 三段全部 **0 变化**。**正式勘误**：撤回我们内部把抽样夸大为“XNU 全核 0 逻辑变化 / 其它 kext 全排除”的错误泛化——XNU 确有约 120–140 个真实代码改动（含异常端口/`thread_set_state` 权限、`memory_object` 溢出保护、`IOMemoryDescriptor` 位检查、`vm_map_remap` 新 `0x100` 位、`verified-jit-mode` 等**非 UAT 独立安全加固**，均已逐项列出）。**118/118 变化非内核 kext 全量干净差分**中 `matched` 的 **97.93%** 完全一致，且逐库全表扫描证实 **b3 在 118 个 kext 中 0 新增 UAT/SPTM/TLBI/GMMU 字符串**（早期两段 kext 的逐函数 Hex-Rays 边界也已如实写明）。**最终结论**：b3 的 UAT 补丁面仍且仅是已知三件套（SPTM 6 函数 + DT 3 属性 + 固件 UAT 3 函数）；XNU/kext 新 UAT 端点为 **0**。**仍无 SPTM 绕过 PoC。**

> **🆕 2026-12-30 — 移植复现 ADAM 公开的借权 `uid=0` 到 A15 `24A437`（成果归属原作者，非我们原创拿下 root）**：[`runtime_validation/A15_BORROWED_UID0_ROOTASSIST_24A437.zh-CN.md`](./runtime_validation/A15_BORROWED_UID0_ROOTASSIST_24A437.zh-CN.md)（[English summary §9](./runtime_validation/A15_BORROWED_UID0_ROOTASSIST_24A437.zh-CN.md#9-english-executive-summary)）· [脱敏证据 JSON](./runtime_validation/evidence_uid0_rootassist.json) · [标准库自证脚本](./runtime_validation/verify_uid0_rootassist.py) · [GPL-3.0 移植源码子目录](./runtime_validation/rootassist_uid0/) — **归属声明**：借权 `uid=0` 的 RemoteCall 方法与 root 战果属于原作者 **[`Zichao-xu/ADAM`](https://github.com/Zichao-xu/ADAM)**（GPL-3.0）及上游（`Terminus`、`forcequit`、`Cyanide`、`darksword` 等），**这是别人的成果**；我们只是把它**移植适配到 A15 `24A437` 并做真机复现**。**复现结果**：在无沙盒根守护进程 **`dtappserviced`**（PID 693，`uid=0`）内远程 `getuid()=0`/`geteuid()=0`、root 写出 `/private/var/root/ra_uid0_proof.txt`；收官轮 **6.71s** 拿到 `ok=1`、本地 **`st_uid=0`/`st_gid=0`** 与新鲜 token 匹配、目标线程完整恢复（`restore_verified=True`）、`24A437` 零重启、`unsafe_krw=0`。**移植环境修正**：本机真实 DDI plist 证明 `devicectl device info processes` 的 `listprocesses` 由 `dtappserviced` 服务而非 `dtdeviceinfod`，把外部唤醒负载与注入目标统一到 `dtappserviced` 后首次候选即触发。**边界**：这仍是借无沙盒根守护进程身份执行且用完恢复，不改 `ucred`（SPTM 只读页），**不是 SPTM 绕过**（仍无 SPTM 绕过 PoC）。

> **🆕 2026-12-29（第二轮）— 干净池 `ctx` 偷换工具、代际 Token 边界与 `sptm_retype` 68 类矩阵审计**：[`runtime_validation/POOL_CTX_GEN_TOKEN_AND_RETYPE_AUDIT_2026_12_29.zh-CN.md`](./runtime_validation/POOL_CTX_GEN_TOKEN_AND_RETYPE_AUDIT_2026_12_29.zh-CN.md)（[English summary §7](./runtime_validation/POOL_CTX_GEN_TOKEN_AND_RETYPE_AUDIT_2026_12_29.zh-CN.md#7-english-executive-summary)）— **① 干净池绑定/偷换工具**：源码级证明预满足 `65540` 在 `当前值>=阈值` 直接早退（从未调 `pool_alloc`）、阈值 `-1` 因 GPU 等待超时自伤；新配方“步进阈值+即时 `sel 30` 信号”23,000+ 次提交 **0 Channel error、0 GPURestart**。**② 自证池偷换发生后的跨属主边界**：每轮慢重绑与驻留基线全达标下 2,880/2,880 GPU 读全中自己页、200 次交错写 0 落外部金丝雀页，与 `workitem+1648` **代际 token** 防护吻合。**③ 查清“驱逐假阳性”**：`mtl_raw_gva` 绕过 Metal 驻留追踪导致读已驱逐页为 0，模式 5 重驻留 100% 恢复。**④ `sptm_retype` 审计**：完整解码 68 类转换矩阵，页表/根表/IOMMU 页 retype 具备 FTE 独占锁+引用计数硬拒绝+TSD 擦除+参数白名单五层防护，无类型混淆缝（按纪律未上机盲压）。**仍无 SPTM 绕过与跨属主原语。**

> **🆕 2026-12-29（晚间）— 27.0 单边 H-Dekker 微秒实测、XNU 零改动差集证明与 `sel 11`/`sel 9` 卸载 ABI 勘误**：[`runtime_validation/UAT_DEKKER_SINGLE_SIDED_MEASUREMENT_2026_12_29.zh-CN.md`](./runtime_validation/UAT_DEKKER_SINGLE_SIDED_MEASUREMENT_2026_12_29.zh-CN.md)（[English summary §7](./runtime_validation/UAT_DEKKER_SINGLE_SIDED_MEASUREMENT_2026_12_29.zh-CN.md#7-english-executive-summary)）· [脱敏证据 JSON](./runtime_validation/evidence_uat_dekker_xnu_diff.json) · [标准库自证脚本](./runtime_validation/verify_uat_dekker_xnu_diff.py)（**50/50 PASS**）— **① 补丁面彻底收敛**：归一化伪代码证明 b3 对 XNU `IOUAT`/`pmap_iommu` 与 AGX `secure_mmu` **零代码改动**，补丁只在 SPTM TLBI 后 H-Dekker 同步+GMMU bit16 核验、固件去单边锁与 DT 开关。**② 单边锁硬件实证**（`unsafe_krw=false` 只读采样，最快 0.37µs/次）：`H[16]` 超 2,000 万样本恒 0，`sel 6`/`7` 队列建删驱动每秒约 8,800 次固件 `lock_fw` 和每 1.2s 6,073 次 `EP7` 预刷，`flush[64]` 严格 `1→2→0` 闭合——根因是 XNU `IOLock` 真互斥锁（GOT 解码实证）把窗口 `EP7` 串行化。**③ 重要工具 ABI 勘误**：`sel 11` 是 `set_resource_purgeable`（**模式 4 不卸载 GVA**，模式 5 才 make-resident 映射）；`sel 9` 只是**延迟入队卸载**（删后 500ms GPU 仍读原数据），单发模式 5 可精确引爆 `commitUnmaps` 统一提交；并纠正 `cmd 16` 裸连接 `o0=0` 假成功与“删源资源可致悬空映射”两处误判（实测 `V` 强持有源 backing）。**仍无 SPTM 绕过 PoC 与跨属主原语。**

> **🆕 2026-12-29 — 固件 `cur_slot`/`uPPL` 写者闭环、`EP11` carveout TLBI 精确修正与沙盒固定 GVA / H 页普查**：[`static_model/FIRMWARE_H_HANDOFF_AND_CARVEOUT_27_0.md`](./static_model/FIRMWARE_H_HANDOFF_AND_CARVEOUT_27_0.md) · [`runtime_validation/A15_FIXED_GVA_AND_H_PAGE_CENSUS_27_0.zh-CN.md`](./runtime_validation/A15_FIXED_GVA_AND_H_PAGE_CENSUS_27_0.zh-CN.md)（[English summary](./runtime_validation/A15_FIXED_GVA_AND_H_PAGE_CENSUS_27_0.zh-CN.md#7-english-executive-summary)） · [脱敏证据 JSON](./runtime_validation/evidence_fixed_gva_census.json) · [标准库自证](./runtime_validation/verify_fixed_gva_census.py) — **① 静态闭环收窄早期假说**：A15 固件唯一运行期 `cur_slot` setter 与 `uPPL` 间接派发通道全部不可达，`H+0x18` 与固件内部镜像运行期恒 `-1`（1840/1840 帧只读快照实测一致，`cur_slot` 竞争物理上不存在）；27.0 `EP11` 默认刷 `[64 GiB, 448 GiB)` 区间且与池合法 GVA 范围完全重合（无区间外躲避刷新的空子）；结合 Asahi Linux 驱动源码交叉验证 GMMU 听 CPU `e1os` TLBI 与非活跃上下文省缓存清理的协议规则。**② 新真机正向结果（纯用户态、无需内核 KRW）**：发现 `sel 8` `inb+32`（请求 GVA）与 `inb+40`（长度）非零触发 `IOGPUResource::mapAtAddressLength` 固定地址映射——沙盒 `clientType=1` 下指定 `0x1510000000`/`0x2000000000` 返回 `kr=0` 且 GVA 精确一致；16 个间隔 64 MB 的稀疏固定 GVA 全部精确分配并干净卸载（为后续构造稀疏页表释放 `EP3` 提供已标定地址分布工具，但 `EP3` 触发与 PTE `options` 类别尚未观测）。**③ 精确阴性补充**：修正参数后 `resType=128` 仍返回工厂 NULL；两轮 `SignalSharedEvent` 写（每轮 12,800、合计 25,600 次）配池 `EP10/11` 搅动两轮均 `exact=64 bad=0`（`cmd3` 不走池 `ctx` ASID）。附标准库自证脚本（全通过）。**依然没有 SPTM 绕过 PoC，非 panic 跨属主原语未实现。**

> **🆕 2026-12-28 — UAT 卸载交接与 `options` 配方深读（解释历史阴性边界）**: [`static_model/UAT_UNMAP_PTE_HANDOFF_AND_OPTIONS.md`](./static_model/UAT_UNMAP_PTE_HANDOFF_AND_OPTIONS.md) · [English summary](./static_model/UAT_UNMAP_PTE_HANDOFF_AND_OPTIONS.md#8-english-executive-summary) — 纯离线逐指令机器码 + Python 指令级位模拟（无新上机实验）：**① 从机器码证明“同批 VA 反复 `prepareFWUnmap` 撞不到 `2729`”的结构性根因（PTE bit 3 / AttrIndx 自标记）**——`EP7` 首次把 Set A PTE 写为 `pte |= 8` 持久回写页表，而 `EP7` 过滤条件要求 `pte & 0x1c == 0`，导致同一批 VA 从第 2 轮起 `byte56=0` 全部早退，为此前的 26s 5.6 万次及后续高频阴性边界提供代码级机理；**② 给出 `EP5` PTE 构造精确公式与 `options` 分类**（分类只依赖 `options & 0x30f`，Set A 规范代表恰为 `0x2/0x3/0x103/0x202/0x303`；非法索引与覆盖有效 PTE 分别在 `EP5` 行 727 / 2398 直接 panic）；**③ 用 PAC 调用盐追踪打通 `mapOptions`（`createGPUMapping` 入参 `x2`）→ `AGXSecureMemoryMap::init` → `doMap` 参数链**，证明 `mapWithAddress` 永不产 Set A（普通 VA `0x308` 与真机日志吻合）、给出窗口/非窗口 `mapInThisGart` Set A 静态配方（并明确 `3178` 是 panic 级断言 Oracle，非跨属主读写，用户态最后一跳未验证）；**④ 查明 `state->type` 来源解释真机为何只有 `flush[64]` 走固件请求**。附纯 Python 标准库自证脚本（无二进制可自测 **16/16 PASS**；配本地样本机器码与 DT **27/27 PASS**，`--check` 与证据 JSON 逐字节一致）。**仍无 SPTM 绕过 PoC。**

> **🆕 2026-12-27 (later) — A15 exact Socket KRW & microsecond UAT handoff tracing**: [`runtime_validation/A15_SOCKET_KRW_AND_UAT_DYNAMIC_27_0.md`](./runtime_validation/A15_SOCKET_KRW_AND_UAT_DYNAMIC_27_0.md) · [中文版](./runtime_validation/A15_SOCKET_KRW_AND_UAT_DYNAMIC_27_0.zh-CN.md) — 移植官方 Socket-mbuf 精确内核读写到 **iPhone14,7 `24A437`**（读均 **0.48 µs**、写均 **1.70 µs**、仅 1 次 ANE 初始化写、后续完全停 ANE；正常收尾 5/5 无 panic）；微秒采样直接拍到 **固件 Dekker `H+17` 每秒拉高约 1,200 次（87% 持锁 5–20 µs），而 27.0 SPTM 侧 `H+16` 全程为 0**（b3 正是给 SPTM 侧补上同一把 Dekker 与 GMMU `0x204017038` bit16 核验）。记录普通负载只走共享槽 `ctx=64`、App 空闲 20s 与 Metal 建删缓存层均无法触发独立上下文/`powered_off` 翻转等**阴性边界**，并诚实披露一次 App 后台超时退出导致的 socket `sbflush` 队列恢复前 panic（**非 SPTM panic**）。附 22/22 自证脚本。**仍无 SPTM 绕过 PoC。**

> **🆕 2026-12-27 — Runtime validation on retail A15 27.0 / 真机运行时验证**: [`runtime_validation/A15_RUNTIME_UAT_VALIDATION.md`](./runtime_validation/A15_RUNTIME_UAT_VALIDATION.md) · [中文版](./runtime_validation/A15_RUNTIME_UAT_VALIDATION.zh-CN.md) — 在**零售 iPhone 14（`iPhone14,7`）iOS 27.0（`24A437`）**上补齐真机实证：直读确认 `uat_mode=1`（Private Mode）、H 页 `micro_magic=0x4B1D...0002`、`powered_off=0`（不再只靠熔丝推断）；沙盒自签 App 实测 `clientType=1` 打通选择子 6/7/8/9（给出精确 `inSz`/`outSz` 与分发器假阴性规则）；借 XNU `IOUAT` 自带日志开关实测 `prepareFWUnmap` 落在 `0xFFFFFFA0C...` 窗口。单次 **26.646 秒**不中断压测记录到 **`prepareFWUnmap` 56,183 次、`doMap` 114,086 次、`doUnmap` 226,701 次、`commitUnmaps` 392,419 次**，同时 **SPTM 零断言、零 panic、`UAT PPL ioctl` 零失败**（排除单纯高频并发盲撞模型）。附不含 KRW 的可独立编译触发源码与 26/26 PASS 离线自证脚本。**依然无可用 SPTM 绕过 PoC。**

> **🆕 2026-12-26 静态模型推完与勘误**：新增 [`static_model/UAT_STATIC_MODEL_COMPLETE_27_0.md`](./static_model/UAT_STATIC_MODEL_COMPLETE_27_0.md)。**重要勘误**：旧 `reachability` 文档因端点表起始偏移错位 16B 读错名字配对；b3 实际新增门控核验的 UAT 端点是 **`ep3 UNMAP_TABLE`、`ep7 PREPARE_FW_UNMAP_CONTINUE`、`ep9 UNMAP_CONTINUE`、`ep11 REMOVE_CTX_ID`**（以及非 UAT `RETYPE`），不是 ep2/6/8/10，`REMOVE_CTX_ID` 在 b3 **已加**。同时补齐状态机与锁域（含 48864/48865 全局锁 `qword_AD84E98`）、`IOServiceOpen` `clientType=1`（`IOGPU` 服务）与 56 选择子权限、固件 24B 环到 GXF 33 完整消费链、3 组交错模型与 5 个精确 panic Oracle，附 9/9 PASS 的标准库自证脚本。仍为静态分析，无可用 PoC。

**English writeup: [README.md](README.md)**

> **范围与性质声明（必读）**
> 本仓库是对 **iOS 27.2 beta 3 (`24B5099f`)** 一次**横跨 SPTM、AGX GPU 固件与设备树（DeviceTree）三端联动**的运行期并发补丁的**跨组件静态补丁差异分析（Patch-Diff Analysis）**。
>
> **本仓库不包含可用漏洞利用（Not a working exploit）**，没有提供 PoC 触发代码、内核/SPTM 执行链或已验证的提权原语。该竞态能否被用户态可控触发、并打赢成陈旧 TLB / 越权物理内存访问原语，目前仍是**未证实的开放研究问题**。

---

## 一、核心结论：补丁是三件套联动，而 27.0 上漏洞代码原封不动

27.2 beta 3（`24B5099f`）引入 UAT **Dekker 门闩锁 / Dekker 互斥锁**与 **GMMU TLBI 硬件校验**的修复，并不是只改 SPTM 二进制：

1. **设备树（`DeviceTree.d27ap.im4p`，A15 / D27AP）**
   对比 27.2 beta 2 (`24B5089g`) 与 beta 3，全树 **344 个解析节点**、除 `device-tree-tag` 和 `time-stamp` 外的**唯一功能性属性变化**，就是 `/device-tree/arm-io/sgx` 新增三行：
   - `verify-gmmu-tlbis-at-sync = 1`（27.0/b2 缺失，b3 新增为 1）
   - `gmmu-tlbi-verification-reg = 0x204017038`（新增）
   - `gmmu-tlbi-verification-bit = 16`（新增）

   这三行就是 SPTM 里 `G+129` 新锁逻辑的开关：`uat_bootstrap_parse_dt` 在 b3 中检查 `verify-gmmu-tlbis-at-sync` 4 字节值赋给 `G+129`；**属性缺失时走 `LABEL_33` 把 `G+129 = 0`**——也就是说，即使只看 b3 二进制，`G+129` 关闭时这套 Dekker 握手块也不会执行。而 27.0/b2 二进制里连这段代码都没编译进去。

2. **SPTM（`sptm.t8110`）**
   b3 中有 **5 个运行期 UAT 函数**引用了新增字符串 `uat_sync_outer_tlb_sapt_flush`，每个函数增加约 95～153 条指令：TLBI 前后的上下文序号计数、`uat_dekker_gate_lock`（CAS 门闩 + `MSR DAIFSet, #7` 屏蔽中断 + 计数器超时 panic）、在共享内存结构 `H` 的 `+16`/`+17`/`+20` 字节上的 `uat_dekkerlock_lock`（Dekker 退让握手，200,000 tick 超时预算），以及读取 GMMU 校验寄存器指定位做硬件完成检查（失败报 `"Failed to verify TLBI"`）。第 6 个改动大函数是设备树解析器 `uat_bootstrap_parse_dt`。

3. **AGX GPU 固件（`armfw_g14p`）**
   版本从 `RTKit 3514.40.14` 升到 `3514.40.18`（编译日期 `Sep 13` → `Sep 27`）：`__rtk_mmu_uat_flush_request`、`__rtk_mmu_uat_idle`、`__rtk_mmu_uat_wake` 三个函数**删除了旧的握手收尾序列**（`ctx+0x10` 锁助手调用和 `dmb sy; str wzr,[ctx,#0x14]; strb wzr,[ctx,#0x11]`），并对 MMU 回调上下文参数指针增加 **`AUTDB` 数据指针认证（鉴别码 `0xf41b`）**。

**对 iOS 27.0 (`24A437`) 的意义（三层全部实证未修）：**
- **SPTM 层**：A15 27.0 里上述 5 个运行期函数加 DT 解析器，与未修的 27.2b2 **地址、指令条数、伪代码（归一化地址后）差异 0 行**。且 A15 27.0 与 27.0.1 的 SPTM 二进制 SHA-256 完全相同（`92f1f932d0a5bc8b…`）。
- **AGX 固件层**：A15 27.0 的 `a000` 里这三个 UAT 函数的符号跨度 SHA-256 与 b2 **完全相同**（逐字节一致）；M3 27.0 的 `armfw_g15g` 中符号跨度尺寸也是未修的 **328 / 200 / 68 字节**（M3 27.2 正式版变为已修的 **296 / 136 / 48 字节**）。
- **设备树与字符串层**：27.0/b1/b2 的 SPTM 里 `dekker` 字符串为 0（b3 才为 2），`VIOLATION_UAT` 在四个版本里全为 **36 次**、`sptm_uat_` 全为 **13 次**——**证明 UAT 代码在 27.0 里早已完整存在**。之前把“27.0 没有 `uat_dekker` 字符串”当成“27.0 没有 UAT 代码”是逻辑错误：那是新加的锁的名字，不是 UAT 代码本身。

---

## 二、与公开先行工作的关系（如实署名，不冒领首发）

- **`IvanIVGrozny/iOS27.0.1-SPTM-Research`**（2026-12-24 发表，T8150 / iPhone Air，94 星）：**公开首发**了对这类 UAT Dekker 锁与 GMMU TLBI 校验补丁的刻画，并比我们多分析了私有系统寄存器 `S3_3_C4_C2_1` 与 `hint #62`。原文明确写了**不提供可用漏洞利用**，并报告了一个**阴性可达性结果**：`AGXDeviceUserClient` 的 18 个 `externalMethod` selector 全是功耗/性能采样接口，够不到 UAT 映射变更。我们的分析与之独立收敛到同一竞态方向，并补充了设备树 diff、AGX 固件对端、27.0 同码对照和 iBoot 门控链。
- **`reyyanbereka2010-dotcom/sptm-dart-diff`**（2026-12-19）：纯文字 T8110 TOCTOU 假说（无代码），其中混入了 27.0 T8110 SPTM 里并不存在的 `allow_pte_remap`/`iommu_read_refcnt` 特征串，只能当参考猜测。
- **Lars Fröder（@opa334）** 2026-10-17 的公开帖子称：一个独立的软件 SPTM 绕过传闻在 **27.2 beta 3** 被修，且“据说极其邪门（incredibly cursed）、很难用 patch diff 还原”，与 Calif 演示（不使用 SPTM 绕过）无关。**我们没有原始私有 PoC，无法 100% 证明我们定位的这个 UAT 竞态就是那个私有绕过本体**，只能确认它符合时序与“跨域并发、易死机、跨组件难 diff”的特征。

### 我们相对公开先行资料多出来的增量贡献
1. **设备树铁证**：b2→b3 `d27ap` 全树唯一功能性属性 diff 就是那 3 个键（证明开关在 DT）。
2. **A15 27.0 同码铁证**：精确用 `__func__` 字符串锚定 + 地址配对，证明 5 个受保护函数在 27.0 与 b2 伪代码 0 差异。
3. **AGX 固件对端 diff 与 `H` 字节偏移闭环**（见下节）。
4. **UAT 运行时开启链路**（`uat_is_enabled` + SPTM 启动循环 + iBoot `gpu-iouat` 写入逻辑）：
   - **`uat_is_enabled()` 反汇编**（A15 27.0 `0xfffffff0270b04d8`，M3 27.0 `sptm.t8122` `0xfffffff0270b11e4`）逻辑一致：全局 DT 根存在 → 查 `/arm-io/sgx`（不存在返回 0）→ 查 `/chosen`（不存在 panic）→ 查 **`gpu-iouat`** 属性（宽度须为 4）：**属性查不到（`w0 != 1`）经 `b.ne` 跳到 `mov w0, #1` 返回 1**；属性存在且 `*value == 0` 经 `cbz` 跳到 `mov w0, #0` 返回 0（脚本已用精确分支目标地址断言验证这两条跳转）。
   - **谁调用它**：SPTM `__LATE_CONST` 有一张 **9 元素子系统表**（基址 `0xfffffff0270913a0`，每项 32 字节：`+0` enabled 字节、`+8` ops 指针）。`"uat"` 在 **索引 3**（`base + 3*32 + 8 = 0xfffffff027091408`），ops `+8` 指针就是 `uat_is_enabled`（链式 fixup 鉴别码 `0xa51f`）。启动循环（`0xfffffff0270e0f60`）用 `blraa`（`x17=0xa51f`）调它，把返回值写进 `enabled` 字节决定是否初始化 UAT。
   - **iBoot 27.0 写 `/chosen` 的 `gpu-iouat`**（两边 iBoot 均只有 1 处引用 `gpu-iouat` 字符串）：
     ```
     mov w0, #0xa
     bl  feature_fn            ; 编号 0xa 特性查询
     tbnz w0, #0, skip         ; bit0=1 -> 跳过不写（UAT 默认开）
     str wzr, [sp]             ; 值 0（机器码 0xb90003ff，证据 JSON 已验证在 xref 前一条）
     ... "gpu-iouat" ...
     bl  set_dt_prop
     ```
     - **M3（`iBoot.j607`）**：`feature_fn`（文件偏移 `0x464f4`）前两字为 `0x52800020`（`mov w0, #1`）与 `0xd65f03c0`（`ret`）——**硬编码恒返回 1**，永不写 0，**M3 27.0 UAT 确认开启**。
     - **A15（`iBoot.d27`）**：`feature_fn`（`0x3fd5c`）读物理地址 **`0x23d2c8510`** 熔丝字掩码 `0xc00000`（第 22、23 位）做 `bics`——只有两位都为 1 才返回 0 并写 `gpu-iouat=0`；熔丝未烧默认 0 时返回 1（默认开）。且苹果**专门给 A15 的 `DeviceTree.d27ap` 加了 UAT 校验键**，若 A15 UAT 在零售机被熔丝全关，给 A15 DT 加 UAT 校验就没有意义——强烈支持 A15 零售机 UAT 活跃（最终可用运行时 DT 读取一锤定音）。
   - `/arm-io/sgx` 的 `agx-address-space-mgmt-mode = 1` 赋给 `uat_instance->mode`（`G+16`），经 `uat_validation.c` 中 `uat_shared_mode_global_data` / `uat_private_mode_global_data` 断言交叉验证，`mode = 1` 是 **UAT Private Mode（私有模式）**，`mode = 0` 才是 Shared Mode。

---

## 三、共享交接结构 `H` 与为什么竞态“邪门”

`H` 在 27.0 中存于 `G+312`（b3 因 `G` 内部插入 16 字节移到 `G+328`，`G` 指针变量为 `qword_FFFFFFF0270921B8`），初始化时写入：
- `H+0` 魔数 `0x4B1D000000000002ULL`（**b3 改为 `0x4B1D000000000003ULL`**——这就是之前报告里看到但没解出含义的版本魔数，本质是共享交接协议格式版本号）；
- `H+24` = `0xFFFF`（当前活跃 `context_id`）；
- `H+1592 (0x638)` 字节 = 1；
- 从 `H+32` 开始清零 **65 项 × 24 字节**槽位（每项首 u32 即 `flush_state`）。

**AGX 固件侧偏移与之逐字节吻合**：AGX `uat_idle` 写的 `[x19,#0x638]` 正是 `H+1592`；b2 退出时清掉的 `[x19,#0x14]` 与 `[x19,#0x11]` 正是 `H+20`（状态字）和 `H+17`（对端标志），删掉的助手函数操作的正是 `H+0x10`（己方标志）。

`ttbat_lock` 只锁 SPTM 内部，**锁不住 GPU 固件**。27.0 的 `remove_ctx_id` 在 `TLBI + dsb` 后直接 `context_id = 0xFFFF` 并释放锁，没有与 GPU 固件的跨域互斥，也没有 GMMU 硬件失效确认；一旦 SPTM 多步 `UNMAP_CONTINUE` / `REMOVE_CTX_ID` 与 AGX 固件 UAT `idle/wake/flush` 并发改写共享标志，就可能交错推进。

**为什么“邪门”：**
1. 竞争双方分属不同特权域/处理器（SPTM GL2 与 GPU RTK 固件），时序受 GPU 电源状态转换影响；
2. 一旦交错方向不对，立刻触发 SPTM 内部断言（`flush_state` 非零、`TTBAT already contains invalid entries`、`state_guard_release` 或 UAT VIOLATION 枚举）→ **直接 SPTM panic 重启**，不会给你干净的可调试原语；
3. 补丁开关在 DT、对端在 AGX 固件，只看 SPTM 二进制 diff 很容易误判。

---

## 四、其它组件的全量反编译后 diff（都没找到运行期 SPTM 绕过）

严格遵循“先全量反编译完，再捞改动函数”：
- **TXM**（b2 1494/1494、b3 1493/1493 函数反编译，0 失败）：仅 1 处真实常数变化 `16→32`，位于 **ML-DSA-87 复合签名验签**路径（`COMPSIG-MLDSA87-RSA3072-PSS-SHA512`），加一对 44 指令 DER/缓冲区解析函数的清理逻辑替换——属签名验签加固，不是 SPTM 页表隔离。
- **PMP / ANSF / RANS 固件**：只改版本串（`40.14→40.18` / `0.3~39→0.3~493`）及连带字符串地址立即数，业务代码 0 变化。
- **DART/IOMMU/PM 内核驱动**：`AppleT8110DART`、`AppleSART`、`IODARTFamily`、`ApplePMGR`、`AppleT8110PMGR` 函数哈希 0 变化；`AppleARMPlatform`（2,437 函数全反编译）伪代码 **100% 零差异**；`IOPCIFamily`、`IOSurface` 及 7 个补充小模块（`AppleEffaceableBlockDevice` 等）真实逻辑 0 变化；`AMFI` 只有数字偏移平移。
- **`IONVMeFamily`**（3,759 函数全反编译，0 指令序列变化）：唯一真逻辑模式是 NVMe admin 命令缓冲区某字段从 `+80` 移到 `+76`（`+12` 是 admin 命令码，另一处拷 `kern.osversion` 给控制器），属 NVMe 管理/休眠版本握手结构微调。
- **XNU `com.apple.kernel` 整核**（全量反编译：b2 **20,810/20,841**、b3 **20,812/20,843**，失败 31 个有完整汇编兜底）：
  - 20,767 对同指令序列函数中 20,493 对归一化后完全一致；
  - 真实逻辑变化主要为：`com.apple.security.cs.debugger` 加入异常端口/线程状态权限判断；`vm_map_remap` 放开选项 `0x100` 并调整 VM entry flags；`vm_object_pl_req_begin/end` 上下溢断言；`IOMemoryDescriptor` 新分支；`kmem_io` 内核保留区从 **1 GB 扩到 6 GB**；`IOStateNotificationListener` 类大小从 **24→32**；以及 Skywalk/TCP/网络栈改动；
  - **SPTM/pmap 封装本身无改动**（43 个 SPTM/GXF 关键字函数有伪代码差异的 6 个全为行号或符号拼写差异）。

---

## 五、如何复现核验

脚本和证据 JSON 都在仓库里，苹果固件二进制不随仓库分发。IPSW 下载链接见 `evidence/source_samples.json`，提取与验证步骤详见英文主 [`README.md` 第 6 节](README.md#6-how-to-reproduce-and-verify)：

1. 用 `scripts/fetch_ipsw_entries.py "<ipsw_url>" --pattern ... -o <dir>` 直接从苹果 CDN 走 HTTP Range 只下几百 KB 的小包（不用下 11 GB 整包）；
2. 用 `ipsw img4 im4p extract ... -o ...` 解 SPTM/DT/iBoot，用 `ipsw fw gpu ... -o ...` 提取 AGX 固件 `a000.bin`；
3. 按 `scripts/verify_uat_claims.py` 文档里的文件名放进一个目录，执行：
   ```bash
   python3 scripts/verify_uat_claims.py --corpus /path/to/corpus
   ```
   本地实测 **9 项检查全部 PASS（`passed=9 failed=0`）**，任何一项数字被改动或样本不符都会报错退出。

全量反编译与 diff 脚本（`ida_fast_full.py`、`run_decomp_queue.py`、`module_diff.py`、`run_diaphora_diff.py`）也在 `scripts/` 下，可移植到任意目录运行。

## 六、下一步待解的核心问题

1. **触发可达性（静态链已闭合，见 `reachability/` 与 `static_model/`）**：`AGXDeviceUserClient`（`IOServiceOpen` 到 `IOGPU` 服务、`clientType=1`）继承 `IOGPUDeviceUserClient` 的选择子 6/7/8/25 可用；AGX 默认走 XNU `IOUAT`（`byte_ADE5928=1`），经 `pmap_iommu_map/unmap/ioctl` 直达 SPTM UAT 端点。窗口内 VA（`0xFFFFFFA0C0000000..0xFFFFFFA17FFFFFFF`）卸载还会触发 `AGXArmFirmwareASC` 24B 环同步与固件 GXF opcode 33 cache flush。剩余工作是在真机验证跨域竞争命中率与非 panic 陈旧状态。
2. **AGX 27.0 固件里 `H` 的其它写者**：找出 AGX 侧哪些函数写 `H+0x10/+0x11/+0x14` 和 `H+0x18`，确认对端与 SPTM 交错的具体时序序列。
3. **真机最小验证（Crash Oracle）**：优先在 27.0 真机（M3 iPad Air 优先）或带 SPTM 模拟的研究环境确认运行时 `/chosen/gpu-iouat` 与竞态可触发预言机（如稳定的特定 UAT 状态违规而非随机死机），再谈利用原语。**一切真机测试都有 SPTM panic 重启风险，切勿在主力机上试，切勿升级系统。**

---

## 七、许可与引用

- 代码采用 MIT License（见 `LICENSE`）；文字报告在署名前提下可自由转载引用。
- 引用或转载时请同时注明：**IvanIVGrozny 的先行公开分析**（2026-12-24）、`@opa334` 的公开背景说明，以及本仓库的跨组件增量发现。本仓库不含任何苹果版权固件二进制。
