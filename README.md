# iOS 27.2 Beta 3 SPTM 绕过补丁定位：跨组件（SPTM + AGX 固件 + DeviceTree）差异分析

> **🆕 2026-12-30 (audit & correction) — Full patch-diff completeness audit: clean Hex-Rays diff of all 118 changed non-kernel kexts + full-kernel XNU clean diffs across four builds, retracting our internal overgeneralization of "zero whole-kernel logic change"**: [`static_model/PATCH_DIFF_FULL_AUDIT_AND_CORRECTIONS.md`](./static_model/PATCH_DIFF_FULL_AUDIT_AND_CORRECTIONS.md) ([English summary §8](./static_model/PATCH_DIFF_FULL_AUDIT_AND_CORRECTIONS.md#8-english-executive-summary)) · [sanitized evidence JSON](./static_model/patch_diff_full_audit/evidence_patch_diff_full_audit.json) · [stdlib verifier](./static_model/patch_diff_full_audit/verify_patch_diff_full_audit.py) (**656/656 PASS**; `--self-test` adds **4/4** tamper rejections and a synthetic SQLite engine smoke test) · [portable diff engine](./static_model/patch_diff_full_audit/pseudocode_db_clean_diff.py) — **Confirmed & extended**: the earlier public check of 8 XNU `IOUAT`/`pmap_iommu` and 10 AGX `secure_mmu` functions unchanged remains valid; we now prove `mnem_hash` (machine-mnemonic-sequence hash) changes by **zero** across all three hops `27.0→b1→b2→b3` for all tagged `IOUnifiedAddressTranslator.cpp` (17), `t8110dart.c` (9), and `pmap.c/pmap_data.c` (88) functions. **Formal correction**: retracting an internal overgeneralization (labels `A-37`/`D-21`, not in the public evidence JSON) that samples implied "zero XNU logic changes / all other kexts ruled out." XNU does have ~120–140 genuinely changed functions (including non-UAT hardenings to exception-port/`thread_set_state` entitlements, `memory_object` counter overflow guard, `IOMemoryDescriptor` flag checks, `vm_map_remap` `0x100` mask bit, and `verified-jit-mode`, all itemized). Across **118/118 changed non-kernel kexts**, **97.93%** of matched functions are identical and full-database scans find **zero new UAT/SPTM/TLBI/GMMU strings in b3** (early-hop per-kext Hex-Rays boundary explicitly stated in §4). **Verdict**: b3 UAT patch surface remains solely the known three-piece set (SPTM 6 functions + DT 3 properties + firmware UAT 3 functions); **0 new UAT endpoints in XNU or kexts**. **Still no SPTM bypass PoC.**

> **🆕 2026-12-30 — Ported reproduction of Zichao-xu/ADAM's borrowed `uid=0` on A15 (`24A437`) — credit to original authors (NOT our original root result)**: [`runtime_validation/A15_BORROWED_UID0_ROOTASSIST_24A437.zh-CN.md`](./runtime_validation/A15_BORROWED_UID0_ROOTASSIST_24A437.zh-CN.md) ([English summary §9](./runtime_validation/A15_BORROWED_UID0_ROOTASSIST_24A437.zh-CN.md#9-english-executive-summary)) · [sanitized evidence JSON](./runtime_validation/evidence_uid0_rootassist.json) · [stdlib verifier](./runtime_validation/verify_uid0_rootassist.py) · [GPL-3.0 ported source](./runtime_validation/rootassist_uid0/) — **Attribution**: the borrowed-`uid=0` RemoteCall method and original root result belong to **[Zichao-xu/ADAM](https://github.com/Zichao-xu/ADAM)** (GPL-3.0) and its upstream authors (`Terminus`, `forcequit`, `Cyanide`, `darksword`); we only ported it to A15 `24A437` offsets and adapted the wake target. **Results**: in `dtappserviced` (PID 693, `uid=0`, `label->sandbox=-1`) remote `getuid()=0`/`geteuid()=0` and root write to `/private/var/root/ra_uid0_proof.txt`; full run `ok=1` in **6.71 s** with local **`st_uid=0`/`st_gid=0`** and fresh-token match, target thread cleanly restored (`restore_verified=True`), zero reboot (`24A437`), `unsafe_krw=0`. **Porting fix**: on this A15 unit `devicectl device info processes` corresponds to `listprocesses` served by **`dtappserviced`**, not `dtdeviceinfod` (verified from real device DDI launchd plists). **Scope**: borrowed root inside an unsandboxed root daemon with clean thread restore — **not** `ucred` modification and **not** an SPTM bypass; SPTM bypass PoC remains unachieved.

> **🆕 2026-12-29 (round 2) — Clean pool `ctx` steal tool, generation-token boundary & `sptm_retype` 68-type audit**: [`runtime_validation/POOL_CTX_GEN_TOKEN_AND_RETYPE_AUDIT_2026_12_29.zh-CN.md`](./runtime_validation/POOL_CTX_GEN_TOKEN_AND_RETYPE_AUDIT_2026_12_29.zh-CN.md) ([English summary §7](./runtime_validation/POOL_CTX_GEN_TOKEN_AND_RETYPE_AUDIT_2026_12_29.zh-CN.md#7-english-executive-summary)) — **① Clean pool `ctx` bind/steal tool**: proves pre-satisfied `65540` is a CPU no-op (`current >= threshold` early return, never calls `pool_alloc`), and threshold `-1` self-sabotages via GPU timeout; introduces **step-up threshold + immediate `sel 30` signal** (23,000+ submits, **0 Channel error / 0 GPURestart**). **② Verified pool-steal cross-owner negative boundary**: with proven per-round rebind spikes and residency baselines, **2,880/2,880** GPU compute reads hit own page, 200 interleaved writes hit **0** external canary pages — explained by AGX **generation tokens** at `workitem+1648`. **③ Residency-eviction false positive resolved** (`mtl_raw_gva` bypasses residency tracking; mode 5 restores 100%). **④ `sptm_retype` 68-type matrix decoded**: type 24 (`XNU_IOMMU`) can only retype to `XNU_DEFAULT` (11) under FTE exclusive lock + refcnt-zero assertions + TSD scrubbing + param whitelists — no type confusion, not blind-tested. **Still no SPTM bypass or cross-owner primitive.**

> **🆕 2026-12-29 (evening) — 27.0 one-sided H-Dekker µs measurement, XNU zero-diff proof & `sel 11`/`sel 9` unmap ABI corrections**: [`runtime_validation/UAT_DEKKER_SINGLE_SIDED_MEASUREMENT_2026_12_29.zh-CN.md`](./runtime_validation/UAT_DEKKER_SINGLE_SIDED_MEASUREMENT_2026_12_29.zh-CN.md) ([English summary §7](./runtime_validation/UAT_DEKKER_SINGLE_SIDED_MEASUREMENT_2026_12_29.zh-CN.md#7-english-executive-summary)) · [sanitized evidence JSON](./runtime_validation/evidence_uat_dekker_xnu_diff.json) · [stdlib verifier](./runtime_validation/verify_uat_dekker_xnu_diff.py) (**50/50 PASS**) — **① Patch surface narrowed**: normalized pseudocode proves b3 leaves XNU `IOUAT`/`pmap_iommu` and AGX `AGXSecureGart` `secure_mmu` code **100% unchanged**; the fix is purely SPTM post-TLBI H-Dekker + GMMU bit16 check, firmware Dekker removal, and DT flags. **② Hardware lock measurement** (`unsafe_krw=false`, 0.37 µs/sample lock mode): SPTM `H[16]` stays 0 over >20M samples while `sel 6`/`sel 7` queue churn drives **~8,800 firmware `lock_fw` acquisitions/s** and **6,073 `EP7` calls/1.2s** with cleanly closed `0→1→2→0` handshakes — because XNU `IOLock` mutexes (`qword_ADE3B38[64]`, `accel+72296`, GOT-decoded) already serialize window `EP7` against itself. **③ ABI corrections**: `sel 11` is `set_resource_purgeable` (**mode 4 does NOT unmap GVA**; mode 5 make-resident maps); `sel 9` queues **deferred unmaps** (mappings still GPU-readable 500 ms later) and a single `sel 11` mode 5 flushes `commitUnmaps` on demand; `cmd 16` on bare connections gives `o0=0` with zero IOUAT calls, and `IOGPUVirtualMemory` retains source backing so `sel 9` on source ID does not create dangling PTEs. **Still no SPTM bypass or cross-owner primitive.**

> **🆕 2026-12-29 (later) — 27.4 beta firmware cross-check & `sel 25` stream ABI / Compute replay boundary**: [`runtime_validation/SEL25_ABI_AND_27_4_FIRMWARE_UPDATE.zh-CN.md`](./runtime_validation/SEL25_ABI_AND_27_4_FIRMWARE_UPDATE.zh-CN.md) ([English summary §5](./runtime_validation/SEL25_ABI_AND_27_4_FIRMWARE_UPDATE.zh-CN.md#5-english-executive-summary)) — **① 27.4 beta (`24D5036h`) offline check**: SPTM compiles the exact same `uat_sync_outer_tlb_sapt_flush` code as b3 at **5 inline sites** (4 UAT endpoints + `sptm_retype` gated by `issue-gmmu-tlbis-at-retype`, default 0); 27.4 DT removes `verify-gmmu-tlbis-at-sync` so **only** the MMIO `0x17038` bit16 polling is skipped while **H-Dekker lock + CPU TLBI + `dsb sy` remain active**. **② `sel 25` ABI**: source-verified `o0 == queue->error_1312`, exact kind-1 kernel-command vs kind-0 32-byte segmentList formats, `sel 24` attach requirement, and 32KB alignment for `sel 8` fixed GVA. **③ Honest negative boundary**: Compute S1 passes CPU validation (`o0=0`) on a custom queue but triggers a recoverable **GPU channel restart** (not a kernel panic, no cross-owner write) due to cross-namespace pipeline ID collisions. **Still no working SPTM bypass or PoC.**

> **🆕 2026-12-29 — Firmware `cur_slot`/`uPPL` closure, `EP11` carveout TLBI correction & sandbox fixed-GVA mapping**: [`static_model/FIRMWARE_H_HANDOFF_AND_CARVEOUT_27_0.md`](./static_model/FIRMWARE_H_HANDOFF_AND_CARVEOUT_27_0.md) ([English summary](./static_model/FIRMWARE_H_HANDOFF_AND_CARVEOUT_27_0.md#4-english-executive-summary)) · [`runtime_validation/A15_FIXED_GVA_AND_H_PAGE_CENSUS_27_0.zh-CN.md`](./runtime_validation/A15_FIXED_GVA_AND_H_PAGE_CENSUS_27_0.zh-CN.md) ([English summary](./runtime_validation/A15_FIXED_GVA_AND_H_PAGE_CENSUS_27_0.zh-CN.md#7-english-executive-summary)) · [evidence JSON](./runtime_validation/evidence_fixed_gva_census.json) · [stdlib verifier](./runtime_validation/verify_fixed_gva_census.py) — **① Hypotheses narrowed by machine code**: the sole firmware `cur_slot` setter and the indirect `uPPL` client dispatch path on A15 `b000` are unreachable, leaving `H+0x18` and the firmware mirror permanently `-1` (confirmed in 1840/1840 read-only H snapshots, so `cur_slot` races do not exist); `EP11` flushes `[64 GiB, 448 GiB)` on this device, exactly matching the legal pool TTBR0 range (no out-of-range GVA escape). **② New positive userspace result (zero kernel R/W)**: non-zero `inb+32`/`inb+40` in selector 8 invokes `mapAtAddressLength` — in a sandbox `clientType=1` connection, requested GVAs `0x1510000000`/`0x2000000000` returned `kr=0` at the exact requested GVA, and 16 sparse mappings spaced 64 MB apart were all allocated and cleanly unwired (`EP3` triggering and PTE `options` class not yet observed). **③ Added negatives**: `resType=128` still returns factory NULL after parameter fixes; two rounds of `SignalSharedEvent` writes (12,800 per round, 25,600 total) under pool churn produced `exact=64 bad=0` each round. Stdlib verifier passes. **Still no working SPTM bypass or PoC.**

> **🆕 2026-12-28 — UAT unmap handoff, `EP5` PTE formula & `options` recipes (why same-batch hammering self-masks)**: [`static_model/UAT_UNMAP_PTE_HANDOFF_AND_OPTIONS.md`](./static_model/UAT_UNMAP_PTE_HANDOFF_AND_OPTIONS.md) ([English Executive Summary §8](./static_model/UAT_UNMAP_PTE_HANDOFF_AND_OPTIONS.md#8-english-executive-summary)) — Offline machine-code + bit-exact simulation (no new on-device runs): **① proves at code level why repeatedly calling `prepareFWUnmap` on the same VA batch can never hit `EP7` `2729`** — `EP7` persists `pte |= 8` (AttrIndx = 2) into the page table while its own filter requires `pte & 0x1c == 0`, so every later pass sees `byte56 = 0` and exits early without touching `flush[ctx]`, giving a code-level explanation for our 26 s 56k-run negative boundary; **② exact `EP5` PTE construction formula and `options` classes** (classification depends only on `options & 0x30f`; canonical Set A representatives are exactly `0x2/0x3/0x103/0x202/0x303`; invalid indices panic at line 727 and overwriting a valid PTE panics at line 2398); **③ PAC-salt call tracing closes `mapOptions` (`x2` of `IOGPUMemory::createGPUMapping...`) → `AGXSecureMemoryMap::init` → `doMap` options**, proving `mapWithAddress` never yields Set A (ordinary VA `0x308` matches device logs) and deriving `mapInThisGart` Set A recipes (explicitly marked unverified at the user-space selector step and noting `3178` is a panic oracle, not cross-owner R/W); **④ traces `state->type` assignments to explain why only global `ctx=64` uses the firmware ring path**. Stdlib-only verifier (`--self-test` **16/16 PASS** anywhere; binary/DT checks **27/27 PASS** against `evidence_uat_unmap_pte_handoff.json`). **Still no working SPTM bypass or PoC.**

> **🆕 2026-12-27 (later) — A15 exact Socket KRW & microsecond UAT handoff tracing**: [`runtime_validation/A15_SOCKET_KRW_AND_UAT_DYNAMIC_27_0.md`](./runtime_validation/A15_SOCKET_KRW_AND_UAT_DYNAMIC_27_0.md) · [中文版](./runtime_validation/A15_SOCKET_KRW_AND_UAT_DYNAMIC_27_0.zh-CN.md) — 移植官方 Socket-mbuf 精确内核读写到 **iPhone14,7 `24A437`**（读均 **0.48 µs**、写均 **1.70 µs**、仅 1 次 ANE 初始化写、后续完全停 ANE；正常收尾 5/5 无 panic）；微秒采样直接拍到 **固件 Dekker `H+17` 每秒拉高约 1,200 次（87% 持锁 5–20 µs），而 27.0 SPTM 侧 `H+16` 全程为 0**（b3 正是给 SPTM 侧补上同一把 Dekker 与 GMMU `0x204017038` bit16 核验）。记录普通负载只走共享槽 `ctx=64`、App 空闲 20s 与 Metal 建删缓存层均无法触发独立上下文/`powered_off` 翻转等**阴性边界**，并诚实披露一次 App 后台超时退出导致的 socket `sbflush` 队列恢复前 panic（**非 SPTM panic**）。附 22/22 自证脚本。**仍无 SPTM 绕过 PoC。**

> **🆕 2026-12-27 — Runtime validation on retail A15 27.0 / 真机运行时验证**: [`runtime_validation/A15_RUNTIME_UAT_VALIDATION.md`](./runtime_validation/A15_RUNTIME_UAT_VALIDATION.md) · [中文版](./runtime_validation/A15_RUNTIME_UAT_VALIDATION.zh-CN.md) — 在**零售 iPhone 14（`iPhone14,7`）iOS 27.0（`24A437`）**上补齐真机实证：直读确认 `uat_mode=1`（Private Mode）、H 页 `micro_magic=0x4B1D...0002`、`powered_off=0`（不再只靠熔丝推断）；沙盒自签 App 实测 `clientType=1` 打通选择子 6/7/8/9（给出精确 `inSz`/`outSz` 与分发器假阴性规则）；借 XNU `IOUAT` 自带日志开关实测 `prepareFWUnmap` 落在 `0xFFFFFFA0C...` 窗口。单次 **26.646 秒**不中断压测记录到 **`prepareFWUnmap` 56,183 次、`doMap` 114,086 次、`doUnmap` 226,701 次、`commitUnmaps` 392,419 次**，同时 **SPTM 零断言、零 panic、`UAT PPL ioctl` 零失败**（排除单纯高频并发盲撞模型）。附不含 KRW 的可独立编译触发源码与 26/26 PASS 离线自证脚本。**依然无可用 SPTM 绕过 PoC。**

> **🆕 New (2026-12-26) — Full static race model, permissions & correction / 静态模型与勘误**: [`static_model/UAT_STATIC_MODEL_COMPLETE_27_0.md`](./static_model/UAT_STATIC_MODEL_COMPLETE_27_0.md) — **勘误并闭合静态模型**：先前 `reachability/` 文档误把 SPTM UAT 表项错位 16 字节读取，b3 真正加新门控核验的 4 个 UAT 端点是 **`ep3 UNMAP_TABLE`、`ep7 PREPARE_FW_UNMAP_CONTINUE`、`ep9 UNMAP_CONTINUE`、`ep11 REMOVE_CTX_ID`**（外加非 UAT `RETYPE`），而非 ep2/6/8/10；`REMOVE_CTX_ID` 在 b3 **已加**。新报告给出 `state+26` CAS 状态机与全部锁域（含 `pmap_iommu_ioctl` 仅 48864/48865 持全局锁 `qword_AD84E98`）、b3 核验块在 **TLBI 之后** 的精确插入位置与 `verify-gmmu-tlbis-at-sync` DT 门控真相、完整固件 24B 环 → GXF opcode 33 消费链、3 组交错模型与 5 个特征 panic Oracle，以及 `IOServiceOpen` `clientType=1`（`IOGPU` 服务）与 56 选择子权限表。附纯 Python 标准库验证脚本（**9/9 PASS**）。**仍为静态模型，无可用绕过 PoC。**

> **🆕 New (2026-12-26) — Reachability re-check / 可达性复核**: [`reachability/AGX_UserClient_UAT_Reachability.md`](./reachability/AGX_UserClient_UAT_Reachability.md) — Re-examining the claim "AGX user client excluded" (`IvanIVGrozny` §11). Verified on official iPhone18,4 (T8150) 27.0.1 and A15 27.0 binaries: the 18-branch `pre_sample_idx` switch belongs to **`AGXArmFirmwareASC`**, not `AGXDeviceUserClient`; the real `AGXDeviceUserClient` inherits **`IOGPUDeviceUserClient`** and exposes selectors 0–55 (incl. 6 `s_new_command_queue`, 8 `s_new_resource`, 25 `s_submit_command_buffers`). Includes a standalone Python verifier (**20/20 checks PASS**) and evidence JSON. See [`reachability/`](./reachability/). *Static reachability analysis only — still no working exploit / PoC.*

---

**English summary** → jump to [English Executive Summary](#english-executive-summary) below.

> **状态声明 / Status**: 本文是**跨组件静态补丁差异分析报告（Cross-component static patch-diff analysis）**，定位了 iOS 27.2 beta 3 (`24B5099f`) 一处横跨 SPTM、AGX GPU 固件与设备树的并发竞态修复三件套，并证实其未加锁代码在 iOS 27.0 (`24A437`) 中原样存在（M3 iPad Air 上 UAT 默认开启）。
> **本仓库/本文不包含可用漏洞利用（Not a working exploit / No PoC included）**：目前未证明从用户态可控触发该竞态、也未证明能赢得提权原语。本文是对补丁位置与机制的定位分析，供社区进一步研究验证。
>
> **Prior work credit（先行工作致谢）**：UAT Dekker 锁与 GMMU TLBI 校验修复方向的公开先行刻画属于 [IvanIVGrozny 的 *Anatomy of an SPTM TLB-Invalidation Race Fix*（2026-12-24）](https://github.com/IvanIVGrozny/iOS27.0.1-SPTM-Research)（同样明确声明无可用 PoC）。本文的增量在于补齐 **DeviceTree b2→b3 唯一功能开关 diff、AGX 固件对端代码改动与偏移闭环、A15 27.0 与 b2 同码证明、以及 `uat_is_enabled()` 与 iBoot `/chosen` `gpu-iouat` 运行时开启链路**。背景说明参考 Lars Fröder（@opa334）2026-10-17 关于 27.2b3 修补独立软件 SPTM 绕过的公开帖子。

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

- **`IvanIVGrozny/iOS27.0.1-SPTM-Research`**（2026-12-24 发表，T8150 / iPhone Air，94 星）：**公开首发**了对这类 UAT Dekker 锁与 GMMU TLBI 校验补丁的刻画，并比我们多分析了私有系统寄存器 `S3_3_C4_C2_1` 与 `hint #62`。原文明确写了**不提供可用漏洞利用**。其报告的“18 个 `pre_sample_idx` selector”阴性可达性判断，经我们用官方 IPSW 复核已证明所分析的函数属于 **`AGXArmFirmwareASC`** 而非 `AGXDeviceUserClient`（详见 `reachability/` 及 20/20 PASS 验证脚本）；真正的 `AGXDeviceUserClient` 继承 `IOGPUDeviceUserClient` 的 0..55 选择子表。我们的分析在补丁方向上与 Ivan 独立收敛，并补充了设备树 diff、AGX 固件对端、27.0 同码对照、iBoot 门控链与完整静态竞争模型。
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

1. **触发可达性（静态链已闭合，见 `reachability/` 与 `static_model/`）**：`AGXDeviceUserClient`（`IOServiceOpen` 到 `IOGPU` 服务、`clientType=1`）继承 `IOGPUDeviceUserClient` 的选择子 6/7/8/25 可用；AGX 默认走 XNU `IOUAT`（`byte_ADE5928=1`），经 `pmap_iommu_map/unmap/ioctl` 直达 SPTM UAT 端点。窗口内 VA（`0xFFFFFFA0C0000000..0xFFFFFFA17FFFFFFF`）卸载还会触发 `AGXArmFirmwareASC` 24B 环同步与固件 GXF opcode 33 cache flush。剩余工作不再是“找入口”（入口已在 A15 27.0 真机沙盒实测打通并跑出高并发 UAT 调用，见顶部 2026-12-27 更新），而是**驱动 `powered_off` / 跨上下文 GART 的 EP10-11 / 页表页回收等未覆盖维度，验证跨域竞争命中率与非 panic 陈旧状态**。
2. **AGX 27.0 固件里 `H` 的其它写者**：找出 AGX 侧哪些函数写 `H+0x10/+0x11/+0x14` 和 `H+0x18`，确认对端与 SPTM 交错的具体时序序列。
3. **真机最小验证（Crash Oracle）**：优先在 27.0 真机（M3 iPad Air 优先）或带 SPTM 模拟的研究环境确认运行时 `/chosen/gpu-iouat` 与竞态可触发预言机（如稳定的特定 UAT 状态违规而非随机死机），再谈利用原语。**一切真机测试都有 SPTM panic 重启风险，切勿在主力机上试，切勿升级系统。**

---

## 七、许可与引用

- 代码采用 MIT License（见 `LICENSE`）；文字报告在署名前提下可自由转载引用。
- 引用或转载时请同时注明：**IvanIVGrozny 的先行公开分析**（2026-12-24）、`@opa334` 的公开背景说明，以及本仓库的跨组件增量发现。本仓库不含任何苹果版权固件二进制。

---

## English Executive Summary

**Title**: Cross-Component Patch Analysis of the iOS 27.2 Beta 3 SPTM UAT / TLB-Invalidation Race Fix  
**Status**: Static patch localization & mechanism analysis only — **no working exploit or PoC trigger** is included. Credit to IvanIVGrozny for the prior public characterization of the UAT Dekker/TLBI verification fix on T8150 (2026-12-24); our contribution adds the missing cross-component (DeviceTree, AGX firmware, 27.0 same-code, and iBoot/UAT enablement) pieces.

**Three-part fix shipped in iOS 27.2 beta 3 (`24B5099f`):**
1. **DeviceTree** (`DeviceTree.d27ap.im4p`): full-tree diff of 344 nodes between 27.2b2 (`24B5089g`) and b3 shows the **only functional property change** (besides version/timestamp) is on `/device-tree/arm-io/sgx`: adding `verify-gmmu-tlbis-at-sync = 1`, `gmmu-tlbi-verification-reg = 0x204017038`, and `gmmu-tlbi-verification-bit = 16`. In b3's `uat_bootstrap_parse_dt`, absence of `verify-gmmu-tlbis-at-sync` sets `G+129 = 0` (disabling the new Dekker lock block).
2. **SPTM** (`sptm.t8110`): 5 runtime UAT functions referencing the new string `uat_sync_outer_tlb_sapt_flush` each gain ~95–153 instructions (`uat_dekker_gate_lock` CAS gate with `DAIFSet` masking and bounded spin; `uat_dekkerlock_lock` Dekker handshake over shared handoff flags `H+16`/`H+17`/`H+20`; and GMMU register-bit drain verification `"Failed to verify TLBI"`). A 6th changed function is `uat_bootstrap_parse_dt` (936→1069 insns).
3. **AGX GPU firmware** (`armfw_g14p`): `__rtk_mmu_uat_flush_request` / `idle` / `wake` remove the old `ctx+0x10` helper call and trailing `dmb sy; str wzr,[ctx,#0x14]; strb wzr,[ctx,#0x11]` (clearing `H+20` state and `H+17` flag) and add `AUTDB` data-pointer authentication (discriminator `0xf41b`) on a callback context pointer.

**Unpatched in iOS 27.0 (`24A437`) — verified on all three layers:**
- All 5 guarded UAT functions (and DT parser) are at identical VAs with identical instruction counts and **0 normalized pseudocode diff lines between 27.0 and unpatched 27.2b2** on A15. A15 27.0 and 27.0.1 SPTM are byte-identical (`sha256 92f1f932d0a5bc8b...`). `dekker` string count is `0` in 27.0/b1/b2 and `2` in b3 (`VIOLATION_UAT` = 36 and `sptm_uat_` = 13 in all versions — UAT code is present in 27.0).
- **AGX firmware**: A15 27.0 `a000` UAT handler spans have **identical SHA-256 to b2**; M3 27.0 (`armfw_g15g`) spans are **328/200/68 B** (unpatched sizes; 27.2 release becomes 296/136/48 B).
- **Shared handoff struct `H`** (`gfx-shared-region`): header magic `0x4B1D000000000002` in 27.0/b2 (bumped to `...0003` in b3), active `context_id` at `H+24` (`0xFFFF`), per-context `flush_state` 24-byte slots at `H+32` (65 entries), flag byte at `H+0x638` (1592, also written by AGX `uat_idle`), handshake bytes `H+0x10/+0x11/+0x14`. `ttbat_lock` only serializes SPTM internally, not the GPU firmware.
- **UAT runtime enablement**: `uat_is_enabled()` checks `/arm-io/sgx` exists and reads `gpu-iouat` on `/chosen`; **missing property branches (`b.ne`) to `mov w0,#1` (enabled by default)**; only 4-byte `0` disables it. It sits at index 3 (`"uat"`) of a 9-entry subsystem table (`__LATE_CONST` base `0xfffffff0270913a0`, stride 32B), called by the init loop (`0xfffffff0270e0f60`) via `blraa` with PAC disc `0xa51f` matching the pointer's chained-fixup discriminator. In **iBoot 27.0**, `gpu-iouat` is written to `/chosen` as 0 unless `feature_check(0xa)` returns bit 0 = 1: **M3's feature function is literally `mov w0,#1; ret` (`0x52800020, 0xd65f03c0`) so M3 UAT is enabled by default**; A15 reads fuse word `0x23d2c8510` mask `0xc00000` (`bics`). `/arm-io/sgx` `agx-address-space-mgmt-mode = 1` sets `uat_instance->mode = 1` = UAT **Private Mode** (verified via `uat_validation.c` shared/private mode assertions).

**Five guarded UAT functions on A15 (27.0 vs b2 vs b3):**

| Function anchor | 27.0 VA (insns) | b2 VA (insns) | b3 VA (insns) | 27.0↔b2 diff |
|---|---|---|---|---|
| `sptm_uat_remove_ctx_id` | `0xfffffff0270abc74` (224) | `0xfffffff0270abc74` (224) | `0xfffffff0270abc74` (318) | 0 lines |
| `sptm_uat_unmap_continue` | `0xfffffff0270ac614` (142) | `0xfffffff0270ac614` (142) | `0xfffffff0270ac7b8` (237) | 0 lines |
| `sptm_uat_prepare_fw_unmap_continue` | `0xfffffff0270ad5a4` (178) | `0xfffffff0270ad5a4` (178) | `0xfffffff0270ad8f0` (272) | 0 lines |
| TTBR/root getter (refs `uat_state_get_root_table_paddr`) | `0xfffffff0270ae534` (164) | `0xfffffff0270ae534` (164) | `0xfffffff0270aea24` (258) | 0 lines |
| UAT validation/sync helper (refs `validate_managed_page`) | `0xfffffff0270e8d9c` (557) | `0xfffffff0270e8d9c` (557) | `0xfffffff0270e96f8` (710) | 0 lines |
| `uat_bootstrap_parse_dt` (DT init parser) | `0xfffffff0270af4d4` (936) | `0xfffffff0270af4d4` (936) | `0xfffffff0270afb68` (1069) | 0 lines |

**Open problem — dynamic interleaving verification (static reachability closed; see `static_model/`)**: Static analysis on native 27.0 A15 binaries confirms that `AGXDeviceUserClient` inherits `IOGPUDeviceUserClient` selectors 0–55 (selectors 6, 7, 8, 25 are enabled in both selector tables, and ordinary clients without `gpu-restricted` entitlements get full Table A), reachable via `IOServiceOpen` on `IOGPU` with `clientType=1`. AGX defaults to XNU `IOUAT` and reaches SPTM table-7 GENTER endpoints; mappings in `[0xFFFFFFA0C0000000, 0xFFFFFFA17FFFFFFF]` additionally exercise the `AGXArmFirmwareASC` 24-byte ring handshake and firmware GXF opcode 33 cache flush. Corrected b3 mitigation endpoints: UAT **ep3 (`UNMAP_TABLE`), ep7 (`PREPARE_FW_UNMAP_CONTINUE`), ep9 (`UNMAP_CONTINUE`), ep11 (`REMOVE_CTX_ID`)** plus **`RETYPE`** (post-`TLBI` GMMU verification block, DT-gated by `verify-gmmu-tlbis-at-sync`). What remains unproven on hardware is cross-domain race win rate, silent stale-GMMU/cache state, and any controllable primitive. Other b2→b3 changes (TXM ML-DSA `16→32` parameter; `IONVMeFamily` admin struct `+80→+76`; DART `allow_pte_remap` boot-time property parser; hibernation-only flags) do not appear to be a general runtime SPTM bypass present on 27.0.

---

## Appendix: Machine-generated evidence (JSON)


<details>
<summary><strong>Click to expand: evidence JSON files (generated from real binaries)</strong></summary>


**`sptm_strings_timeline.json`**

```json
{
  "27_0": {
    "size": 1196064,
    "sha256": "92f1f932d0a5bc8b2c47c2b7764f319f9575a04ccb387cc70c3a4d28a2f196e8",
    "strings": {
      "VIOLATION_UAT": 36,
      "sptm_uat_": 13,
      "dekker": 0,
      "Dekker": 0,
      "allow_pte_remap": 0,
      "relaxed_rw_protections": 0
    }
  },
  "b1": {
    "size": 1196064,
    "sha256": "63e81aa3afe503e085100cbf3f6cc261b616bbed02017ca53436eca54ce25321",
    "strings": {
      "VIOLATION_UAT": 36,
      "sptm_uat_": 13,
      "dekker": 0,
      "Dekker": 0,
      "allow_pte_remap": 0,
      "relaxed_rw_protections": 0
    }
  },
  "b2": {
    "size": 1196064,
    "sha256": "6159c6db4fa9e0bf1dd349a761e3606caca8abbc5ec72cedae44780e1a39b4c9",
    "strings": {
      "VIOLATION_UAT": 36,
      "sptm_uat_": 13,
      "dekker": 0,
      "Dekker": 0,
      "allow_pte_remap": 0,
      "relaxed_rw_protections": 0
    }
  },
  "b3": {
    "size": 1212448,
    "sha256": "6286607ca0b2d24e7c4f7b3cc0e3e7382df508250c2d1226f973289056640359",
    "strings": {
      "VIOLATION_UAT": 36,
      "sptm_uat_": 13,
      "dekker": 2,
      "Dekker": 2,
      "allow_pte_remap": 1,
      "relaxed_rw_protections": 1
    }
  },
  "m3_27_0": {
    "size": 1212448,
    "sha256": "057ebf185f43c6eee453f868cee4791a1ae2076497d1bc4bf73c0f837ca0e839",
    "strings": {
      "VIOLATION_UAT": 36,
      "sptm_uat_": 13,
      "dekker": 0,
      "Dekker": 0,
      "allow_pte_remap": 0,
      "relaxed_rw_protections": 0
    }
  }
}
```


**`guarded_uat_functions_a15.json`**

```json
[
  {
    "name_anchor": "sptm_uat_remove_ctx_id",
    "sptm_27_0_va": "0xfffffff0270abc74",
    "sptm_27_0_insns": 224,
    "sptm_27_2b2_va": "0xfffffff0270abc74",
    "sptm_27_2b2_insns": 224,
    "sptm_27_2b3_va": "0xfffffff0270abc74",
    "sptm_27_2b3_insns": 318,
    "pseudocode_changed_lines_27_0_vs_27_2b2_addr_normalized": 0
  },
  {
    "name_anchor": "sptm_uat_unmap_continue",
    "sptm_27_0_va": "0xfffffff0270ac614",
    "sptm_27_0_insns": 142,
    "sptm_27_2b2_va": "0xfffffff0270ac614",
    "sptm_27_2b2_insns": 142,
    "sptm_27_2b3_va": "0xfffffff0270ac7b8",
    "sptm_27_2b3_insns": 237,
    "pseudocode_changed_lines_27_0_vs_27_2b2_addr_normalized": 0
  },
  {
    "name_anchor": "sptm_uat_prepare_fw_unmap_continue",
    "sptm_27_0_va": "0xfffffff0270ad5a4",
    "sptm_27_0_insns": 178,
    "sptm_27_2b2_va": "0xfffffff0270ad5a4",
    "sptm_27_2b2_insns": 178,
    "sptm_27_2b3_va": "0xfffffff0270ad8f0",
    "sptm_27_2b3_insns": 272,
    "pseudocode_changed_lines_27_0_vs_27_2b2_addr_normalized": 0
  },
  {
    "name_anchor": "UAT TTBR/root-table getter (refs uat_state_get_root_table_paddr assert anchor; 1 of 9 funcs sharing it)",
    "sptm_27_0_va": "0xfffffff0270ae534",
    "sptm_27_0_insns": 164,
    "sptm_27_2b2_va": "0xfffffff0270ae534",
    "sptm_27_2b2_insns": 164,
    "sptm_27_2b3_va": "0xfffffff0270aea24",
    "sptm_27_2b3_insns": 258,
    "pseudocode_changed_lines_27_0_vs_27_2b2_addr_normalized": 0
  },
  {
    "name_anchor": "UAT validation/sync helper (refs validate_managed_page, sptm_validation.h, sptm_last_phys)",
    "sptm_27_0_va": "0xfffffff0270e8d9c",
    "sptm_27_0_insns": 557,
    "sptm_27_2b2_va": "0xfffffff0270e8d9c",
    "sptm_27_2b2_insns": 557,
    "sptm_27_2b3_va": "0xfffffff0270e96f8",
    "sptm_27_2b3_insns": 710,
    "pseudocode_changed_lines_27_0_vs_27_2b2_addr_normalized": 0
  },
  {
    "name_anchor": "uat_bootstrap_parse_dt (UAT DT config parser, refs UAT Global, /arm-io/sgx, agx-address-space-mgmt-mode)",
    "sptm_27_0_va": "0xfffffff0270af4d4",
    "sptm_27_0_insns": 936,
    "sptm_27_2b2_va": "0xfffffff0270af4d4",
    "sptm_27_2b2_insns": 936,
    "sptm_27_2b3_va": "0xfffffff0270afb68",
    "sptm_27_2b3_insns": 1069,
    "pseudocode_changed_lines_27_0_vs_27_2b2_addr_normalized": 0,
    "note": "DT init parser; adds parsing of verify-gmmu-tlbis-at-sync / gmmu-tlbi-verification-* in b3 (the 5 runtime functions above reference new uat_sync_outer_tlb_sapt_flush in b3)."
  }
]
```


**`dt_d27ap_b2_b3_diff.json`**

```json
{
  "bytes1_parsed": 254952,
  "bytes2_parsed": 255080,
  "nodes1": 344,
  "nodes2": 344,
  "diffs": [
    {
      "node": "/device-tree",
      "prop": "device-tree-tag",
      "change": "prop_diff",
      "b1": {
        "str": "EmbeddedDeviceTrees-12661.40.119",
        "hex": "456d62656464656444657669636554726565732d31323636312e34302e31313900"
      },
      "b2": {
        "str": "EmbeddedDeviceTrees-12661.40.134.0.4",
        "hex": "456d62656464656444657669636554726565732d31323636312e34302e3133342e302e3400"
      }
    },
    {
      "node": "/device-tree",
      "prop": "time-stamp",
      "change": "prop_diff",
      "b1": {
        "str": "Sun Sep 13 19:31:15 PDT 2026",
        "hex": "53756e205365702031332031393a33313a313520504454203230323600"
      },
      "b2": {
        "str": "Sat Sep 26 02:51:53 PDT 2026",
        "hex": "536174205365702032362030323a35313a353320504454203230323600"
      }
    },
    {
      "node": "/device-tree/arm-io/sgx",
      "prop": "gmmu-tlbi-verification-bit",
      "change": "prop_diff",
      "b1": null,
      "b2": {
        "u32": 16,
        "hex": "10000000"
      }
    },
    {
      "node": "/device-tree/arm-io/sgx",
      "prop": "gmmu-tlbi-verification-reg",
      "change": "prop_diff",
      "b1": null,
      "b2": {
        "u64_le": 8657137720,
        "hex": "3870010402000000"
      }
    },
    {
      "node": "/device-tree/arm-io/sgx",
      "prop": "verify-gmmu-tlbis-at-sync",
      "change": "prop_diff",
      "b1": null,
      "b2": {
        "u32": 1,
        "hex": "01000000"
      }
    }
  ],
  "dt_b2_parsed_end_equals_filesize": true,
  "dt_b3_parsed_end_equals_filesize": true
}
```


**`agx_uat_firmware_spans.json`**

```json
{
  "a15_27_0": {
    "size": 1039720,
    "sha256": "92c09d0260bf33d4a8c7cf2c5397e13284a0bb74351b65851417f3eba40280d9",
    "uat_symbols": {
      "__rtk_mmu_uat_flush_request": {
        "va": "0xffffff800004865c",
        "span_to_next_text_sym_bytes": 328,
        "span_sha256": "c9020b3326c8fae09a06be9c0d621f267964e026b46949ed8e346e52064da8c4"
      },
      "__rtk_mmu_uat_idle": {
        "va": "0xffffff80000487a4",
        "span_to_next_text_sym_bytes": 200,
        "span_sha256": "97ed4607c1a2b6ba2e3949434302567be01c7440a49ddfbbfd49627bdfa06f78"
      },
      "__rtk_mmu_uat_wake": {
        "va": "0xffffff800004886c",
        "span_to_next_text_sym_bytes": 68,
        "span_sha256": "728f7f984064aa7d6a71626d23ac18daaf794783f88642a624bda4491ae63026"
      },
      "_flush_through_idle_before_wake": {
        "byte_len": 528,
        "sha256": "2c996f62d9cc0bdc8dbe45e3949d943043273a6dd24856fb5654ba5f2a09781d",
        "raw_bytes_hex_sha256_only": true
      }
    }
  },
  "a15_b2": {
    "size": 1039720,
    "sha256": "2b4bc7047df72b4dca9c6e41420c9d91888969813b0053f3e3286174780aa05f",
    "uat_symbols": {
      "__rtk_mmu_uat_flush_request": {
        "va": "0xffffff800004865c",
        "span_to_next_text_sym_bytes": 328,
        "span_sha256": "c9020b3326c8fae09a06be9c0d621f267964e026b46949ed8e346e52064da8c4"
      },
      "__rtk_mmu_uat_idle": {
        "va": "0xffffff80000487a4",
        "span_to_next_text_sym_bytes": 200,
        "span_sha256": "97ed4607c1a2b6ba2e3949434302567be01c7440a49ddfbbfd49627bdfa06f78"
      },
      "__rtk_mmu_uat_wake": {
        "va": "0xffffff800004886c",
        "span_to_next_text_sym_bytes": 68,
        "span_sha256": "728f7f984064aa7d6a71626d23ac18daaf794783f88642a624bda4491ae63026"
      },
      "_flush_through_idle_before_wake": {
        "byte_len": 528,
        "sha256": "2c996f62d9cc0bdc8dbe45e3949d943043273a6dd24856fb5654ba5f2a09781d",
        "raw_bytes_hex_sha256_only": true
      }
    }
  },
  "a15_b3": {
    "size": 1039720,
    "sha256": "ebb461ece91943c4902d3bf870b08d9decb23a470332e0c1eec1eeb32437e1eb",
    "uat_symbols": {
      "__rtk_mmu_uat_flush_request": {
        "va": "0xffffff800004865c",
        "span_to_next_text_sym_bytes": 296,
        "span_sha256": "7ea75b1f347d20efdc391d04b5a922c00f5816b9816016ec894d17edaa15638c"
      },
      "__rtk_mmu_uat_idle": {
        "va": "0xffffff8000048784",
        "span_to_next_text_sym_bytes": 136,
        "span_sha256": "e207f2d3c4ec2128af94f48305bcfbe087ecee7c64b52afc46225535a931dbea"
      },
      "__rtk_mmu_uat_wake": {
        "va": "0xffffff800004880c",
        "span_to_next_text_sym_bytes": 48,
        "span_sha256": "eb1b6919e28ed2ba59e052a68d95309a091040782015ba70ab0e43586e535e79"
      },
      "_flush_through_idle_before_wake": {
        "byte_len": 432,
        "sha256": "c6aad377e8de047965b91128baea15061b63f3baef493b96fb4ee6680d4dd12e",
        "raw_bytes_hex_sha256_only": true
      }
    }
  },
  "m3_27_0": {
    "size": 1170832,
    "sha256": "ffbca37c03a7afff1663722b1b3942aea2f64113f29b4d4f670f6ff3d7970a10",
    "uat_symbols": {
      "__rtk_mmu_uat_flush_request": {
        "va": "0xfffffc000005065c",
        "span_to_next_text_sym_bytes": 328,
        "span_sha256": "c9020b3326c8fae09a06be9c0d621f267964e026b46949ed8e346e52064da8c4"
      },
      "__rtk_mmu_uat_idle": {
        "va": "0xfffffc00000507a4",
        "span_to_next_text_sym_bytes": 200,
        "span_sha256": "97ed4607c1a2b6ba2e3949434302567be01c7440a49ddfbbfd49627bdfa06f78"
      },
      "__rtk_mmu_uat_wake": {
        "va": "0xfffffc000005086c",
        "span_to_next_text_sym_bytes": 68,
        "span_sha256": "728f7f984064aa7d6a71626d23ac18daaf794783f88642a624bda4491ae63026"
      },
      "_flush_through_idle_before_wake": {
        "byte_len": 528,
        "sha256": "2c996f62d9cc0bdc8dbe45e3949d943043273a6dd24856fb5654ba5f2a09781d",
        "raw_bytes_hex_sha256_only": true
      }
    }
  },
  "m3_27_2": {
    "size": 1170832,
    "sha256": "5590b0193a1f5ec49b2181cfe257b9b6d12ed459d661dc980ff0690024b37230",
    "uat_symbols": {
      "__rtk_mmu_uat_flush_request": {
        "va": "0xfffffc000005065c",
        "span_to_next_text_sym_bytes": 296,
        "span_sha256": "7ea75b1f347d20efdc391d04b5a922c00f5816b9816016ec894d17edaa15638c"
      },
      "__rtk_mmu_uat_idle": {
        "va": "0xfffffc0000050784",
        "span_to_next_text_sym_bytes": 136,
        "span_sha256": "e207f2d3c4ec2128af94f48305bcfbe087ecee7c64b52afc46225535a931dbea"
      },
      "__rtk_mmu_uat_wake": {
        "va": "0xfffffc000005080c",
        "span_to_next_text_sym_bytes": 48,
        "span_sha256": "eb1b6919e28ed2ba59e052a68d95309a091040782015ba70ab0e43586e535e79"
      },
      "_flush_through_idle_before_wake": {
        "byte_len": 432,
        "sha256": "c6aad377e8de047965b91128baea15061b63f3baef493b96fb4ee6680d4dd12e",
        "raw_bytes_hex_sha256_only": true
      }
    }
  },
  "compare_a15_27_0_vs_b2_flush_region_512B_equal": true
}
```


**`sptm_uat_is_enabled_disasm_checks.json`**

```json
{
  "27_0": {
    "func_va": "0xfffffff0270b04d8",
    "mov_w0_1_rel_off": "0xa8",
    "mov_w0_0_rel_off": "0xb0",
    "bne_to_mov1_branch_verified": true,
    "cbz_to_mov0_branch_verified": true,
    "uat_is_enabled_string_xref_vas": [
      "0xfffffff0270b059c",
      "0xfffffff0270b05b4",
      "0xfffffff0270b05d0"
    ]
  },
  "b3": {
    "func_va": "0xfffffff0270b0da4",
    "mov_w0_1_rel_off": "0xa8",
    "mov_w0_0_rel_off": "0xb0",
    "bne_to_mov1_branch_verified": true,
    "cbz_to_mov0_branch_verified": true,
    "uat_is_enabled_string_xref_vas": [
      "0xfffffff0270b0e68",
      "0xfffffff0270b0e80",
      "0xfffffff0270b0e9c"
    ]
  },
  "m3_27_0": {
    "func_va": "0xfffffff0270b11e4",
    "mov_w0_1_rel_off": "0xa8",
    "mov_w0_0_rel_off": "0xb0",
    "bne_to_mov1_branch_verified": true,
    "cbz_to_mov0_branch_verified": true,
    "uat_is_enabled_string_xref_vas": [
      "0xfffffff0270b12a8",
      "0xfffffff0270b12c0",
      "0xfffffff0270b12dc"
    ]
  }
}
```


**`iboot_gpu_iouat_write_checks.json`**

```json
{
  "a15_27_0": {
    "str_off": "0x1a50d2",
    "xref_off": "0x29d50",
    "feature_call_target_off": "0x3fd5c",
    "feature_fn_first_two_words_hex_le": [
      "0xd290a189",
      "0xf2a7a589"
    ],
    "word_at_xref_minus_4_hex": "0xb90003ff",
    "tbnz_off": "0x29d18"
  },
  "m3_27_0": {
    "str_off": "0x1dce52",
    "xref_off": "0x2dbd8",
    "feature_call_target_off": "0x464f4",
    "feature_fn_first_two_words_hex_le": [
      "0x52800020",
      "0xd65f03c0"
    ],
    "word_at_xref_minus_4_hex": "0xb90003ff",
    "tbnz_off": "0x2dba0"
  }
}
```


**`source_samples.json`**

```json
{
  "ipsw_sources": {
    "iPhone14,7_27.0_24A437_Restore.ipsw": "https://updates.cdn-apple.com/2026FallFCS/e4a67306-78fb-47a5-9c47-0f467c62caf4/iPhone14,7_27.0_24A437_Restore.ipsw",
    "iPhone14,7_27.0.1_24A446_Restore.ipsw": "https://updates.cdn-apple.com/2026FallFCS/b2b657db-7f4c-42ab-8937-9138a3a23362/iPhone14,7_27.0.1_24A446_Restore.ipsw",
    "iPhone14,7_27.2beta1_24B5084k_Restore.ipsw": "https://updates.cdn-apple.com/2026FallSeed/21b76df0-ae20-419b-8dfd-555050616e58/iPhone14,7_27.2_24B5084k_Restore.ipsw",
    "iPhone14,7_27.2beta2_24B5089g_Restore.ipsw": "https://updates.cdn-apple.com/2026FallSeed/a974446d-09ff-43d0-99ea-1c562cf9e513/iPhone14,7_27.2_24B5089g_Restore.ipsw",
    "iPhone14,7_27.2beta3_24B5099f_Restore.ipsw": "https://updates.cdn-apple.com/2026FallSeed/6588e6ca-43c3-40b8-b16a-237d068a33f9/iPhone14,7_27.2_24B5099f_Restore.ipsw",
    "iPad15,3_iPad15,4_iPad15,5_iPad15,6_27.0_24A437_Restore.ipsw": "https://updates.cdn-apple.com/2026FallFCS/0b0970ac-f84c-4323-82ab-f153c69c89b7/iPad15,3,iPad15,4,iPad15,5,iPad15,6_27.0_24A437_Restore.ipsw",
    "iPad15,3_M3_iPadAir_27.2_24B119_Restore.ipsw": "https://updates.cdn-apple.com/2026FallFCS/e9922d41-a093-496f-86f4-b73e161b1c2b/iPad15,3,iPad15,4,iPad15,5,iPad15,6_27.2_24B119_Restore.ipsw"
  },
  "note": "Download via scripts/fetch_ipsw_entries.py (HTTP Range ZIP64 partial fetch, no need to download 11GB IPSW). Apple firmware binaries are not redistributed here."
}
```


</details>


<details>
<summary><strong>Click to expand: standalone verification scripts (Python 3 stdlib, read-only)</strong></summary>

Save the two files below in the same folder and run `python3 verify_uat_claims.py --corpus <dir>` on extracted IPSW entries (`ipsw img4 im4p extract ... -o ...` for IM4P and DeviceTree payloads; `ipsw fw gpu ... -o ...` for AGX `a000.bin`; filenames expected by the script are in its docstring).

**`dt_tool.py`**

```python
#!/usr/bin/env python3
"""Minimal parser and differ for Apple iBoot binary DeviceTree (IMG4-unwrapped DT) blobs.

Format (verified byte-exact on D27AP and J607AP DeviceTree IM4P payloads):
  Node:  uint32_le property_count, uint32_le child_count
  Prop:  char name[32] (NUL-padded), uint32_le length_flags (length = raw & 0x7fffffff),
         uint8 value[length], padded with zeros to 4-byte alignment
  Children follow recursively immediately after all properties.

CLI:
  python3 dt_tool.py path1.dt path2.dt      # diff two DeviceTrees
  python3 dt_tool.py path1.dt --find sgx    # list nodes whose name contains 'sgx'
"""
import json
import struct
import sys


def align4(x):
    return (x + 3) & ~3


def parse_apple_dt(buf, offset=0):
    def parse_node(pos):
        np, nc = struct.unpack_from('<II', buf, pos)
        pos += 8
        if np > 4096 or nc > 4096:
            raise ValueError(f"Implausible node header (np={np}, nc={nc}) at offset {pos - 8:#x}")
        props = {}
        for _ in range(np):
            name = buf[pos:pos + 32].split(b'\0')[0].decode('latin1')
            pos += 32
            raw_len = struct.unpack_from('<I', buf, pos)[0]
            pos += 4
            length = raw_len & 0x7FFFFFFF
            if pos + length > len(buf):
                raise ValueError(f"Property {name} overruns buffer at {pos:#x}")
            props[name] = buf[pos:pos + length]
            pos += align4(length)
        children = []
        for _ in range(nc):
            child, pos = parse_node(pos)
            children.append(child)
        nm = props.get('name', b'').split(b'\0')[0].decode('latin1')
        return (nm, props, children), pos

    root, end = parse_node(offset)
    return root, end


def flatten_tree(root):
    out = {}

    def walk(n, path=''):
        nm = n[0] or '?'
        p = f"{path}/{nm}"
        out[p] = {k: v for k, v in n[1].items() if k != 'name'}
        for c in n[2]:
            walk(c, p)
    walk(root)
    return out


def fmt_val(v):
    if v is None:
        return None
    if len(v) == 4:
        return {'u32': struct.unpack('<I', v)[0], 'hex': v.hex()}
    if len(v) == 8:
        return {'u64_le': struct.unpack('<Q', v)[0], 'hex': v.hex()}
    if v.endswith(b'\0'):
        return {'str': v[:-1].decode('latin1', errors='replace'), 'hex': v.hex()}
    return {'hex': v.hex()}


def diff_trees(buf1, buf2):
    r1, e1 = parse_apple_dt(buf1)
    r2, e2 = parse_apple_dt(buf2)
    f1 = flatten_tree(r1)
    f2 = flatten_tree(r2)
    diffs = []
    for p in sorted(set(f1) | set(f2)):
        if p not in f1:
            diffs.append({'node': p, 'change': 'node_added'})
            continue
        if p not in f2:
            diffs.append({'node': p, 'change': 'node_removed'})
            continue
        for k in sorted(set(f1[p]) | set(f2[p])):
            if f1[p].get(k) != f2[p].get(k):
                diffs.append({
                    'node': p, 'prop': k, 'change': 'prop_diff',
                    'b1': fmt_val(f1[p].get(k)), 'b2': fmt_val(f2[p].get(k)),
                })
    return {'bytes1_parsed': e1, 'bytes2_parsed': e2, 'nodes1': len(f1), 'nodes2': len(f2), 'diffs': diffs}


if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    d1 = open(sys.argv[1], 'rb').read()
    if len(sys.argv) >= 3 and sys.argv[2] == '--find':
        root, end = parse_apple_dt(d1)
        assert end == len(d1), (end, len(d1))
        term = sys.argv[3].lower() if len(sys.argv) > 3 else ''
        f = flatten_tree(root)
        for p, props in sorted(f.items()):
            if term in p.lower():
                print(p, {k: fmt_val(v) for k, v in props.items() if k != 'reg'})
    elif len(sys.argv) >= 3:
        d2 = open(sys.argv[2], 'rb').read()
        print(json.dumps(diff_trees(d1, d2), indent=2, ensure_ascii=False))
    else:
        print(__doc__)

```

**`verify_uat_claims.py`**

```python
#!/usr/bin/env python3
"""Read-only reproducibility verifier for the cross-component SPTM UAT patch analysis.

Recomputes every number in evidence/*.json from your own extracted IPSW corpus
(Apple firmware binaries are NOT redistributed in this repository).

Usage:
  # Minimal check (A15 SPTM versions + b2/b3 DeviceTree payloads):
  python3 scripts/verify_uat_claims.py --corpus /path/to/corpus

  # With --write-evidence (maintainer mode) it regenerates evidence/*.json from a corpus.
Corpus layout under --corpus (download via scripts/fetch_ipsw_entries.py and extract):
  sptm_27_0.macho        sptm.t8110.release from iPhone14,7 27.0 (24A437)
  sptm_b1.macho          sptm.t8110.release from iPhone14,7 27.2 beta 1 (24B5084k)
  sptm_b2.macho          sptm.t8110.release from iPhone14,7 27.2 beta 2 (24B5089g)
  sptm_b3.macho          sptm.t8110.release from iPhone14,7 27.2 beta 3 (24B5099f)
  sptm_m3_27_0.macho     sptm.t8122.release from M3 iPad Air 27.0 (24A437)
  dt_b2.payload          Firmware/all_flash/DeviceTree.d27ap.im4p payload (b2 24B5089g)
  dt_b3.payload          Firmware/all_flash/DeviceTree.d27ap.im4p payload (b3 24B5099f)
  iboot_a15_27_0.bin     iBoot.d27 RELEASE payload (raw ARM64 image) (27.0)
  iboot_m3_27_0.bin      iBoot.j607 RELEASE payload (raw ARM64 image) (27.0)

  agx_a15_27_0_a000.bin  a000.bin dumped from armfw_g14p (27.0) via `ipsw fw gpu`
  agx_a15_b2_a000.bin    a000.bin from armfw_g14p (27.2b2)
  agx_a15_b3_a000.bin    a000.bin from armfw_g14p (27.2b3)
  agx_m3_27_0_a000.bin   a000.bin from armfw_g15g (27.0) via `ipsw fw gpu`
  agx_m3_27_2_a000.bin   a000.bin from armfw_g15g (27.2 release 24B119)
"""
import argparse
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dt_tool import parse_apple_dt, flatten_tree, fmt_val, diff_trees  # noqa: E402


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def macho_segments_and_syms(d):
    if struct.unpack_from('<I', d, 0)[0] != 0xFEEDFACF:
        raise ValueError('Not a 64-bit Mach-O')
    ncmds = struct.unpack_from('<I', d, 16)[0]
    off = 32
    segs = []
    syms = []
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from('<II', d, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            sg = d[off + 8:off + 24].rstrip(b'\0').decode('latin1')
            va, vs, fo, fs = struct.unpack_from('<QQQQ', d, off + 24)
            segs.append((sg, va, vs, fo, fs))
        elif cmd == 2:  # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack_from('<IIII', d, off + 8)
            for i in range(nsyms):
                no, nt, ns, nd = struct.unpack_from('<IBBH', d, symoff + i * 16)
                val = struct.unpack_from('<Q', d, symoff + i * 16 + 8)[0]
                nm = ''
                if no < strsize:
                    end = d.index(b'\0', stroff + no)
                    nm = d[stroff + no:end].decode('latin1', errors='replace')
                syms.append((val, nt, nm))
        off += csz
    return segs, syms


def agx_uat_spans(d):
    segs, syms = macho_segments_and_syms(d)
    tseg = next(s for s in segs if s[0] == '__TEXT' and s[4] > 0)
    tva, tvs, tfo, _ = tseg[1], tseg[2], tseg[3], tseg[4]
    tnames = {n for v, t, n in syms if (t & 0x0E) == 0x0E and tva <= v < tva + tvs}
    uniq = sorted(set(v for v, t, n in syms if n in tnames and (t & 0x0E) == 0x0E and tva <= v < tva + tvs))
    vmap = {}
    for v in uniq:
        for vv, t, n in syms:
            if vv == v and n in tnames:
                vmap.setdefault(v, n)
    wanted = ['__rtk_mmu_uat_flush_request', '__rtk_mmu_uat_idle', '__rtk_mmu_uat_wake']
    pos = {v: i for i, v in enumerate(uniq)}
    spans = {}
    for w in wanted:
        # find address of symbol w
        addr = next((v for v, n in vmap.items() if n == w), None)
        if addr is None:
            raise ValueError(f'Symbol {w} not found')
        i = pos[addr]
        nxt = uniq[i + 1] if i + 1 < len(uniq) else addr
        off = tfo + (addr - tva)
        spans[w] = {
            'va': hex(addr), 'span_to_next_text_sym_bytes': nxt - addr,
            'span_sha256': sha256(d[off:off + (nxt - addr)]),
        }
    # exact span covering flush_request through start of uat_wake (continuous UAT entry block)
    f_addr = next(v for v, n in vmap.items() if n == '__rtk_mmu_uat_flush_request')
    w_addr = next(v for v, n in vmap.items() if n == '__rtk_mmu_uat_wake')
    b0 = tfo + (f_addr - tva)
    b1 = tfo + (w_addr - tva)
    spans['_flush_through_idle_before_wake'] = {
        'byte_len': b1 - b0, 'sha256': sha256(d[b0:b1]), 'raw_bytes_hex_sha256_only': True,
    }
    return spans


def adrp_add_xrefs(code_bytes, base_va, target_va, max_add_dist=32):
    hits = []
    for i in range(0, len(code_bytes) - 8, 4):
        w = struct.unpack_from('<I', code_bytes, i)[0]
        if (w & 0x9F000000) == 0x90000000:
            rd = w & 0x1F
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm & (1 << 20):
                imm -= (1 << 21)
            page = ((base_va + i) & ~0xFFF) + (imm << 12)
            for j in range(i + 4, min(i + max_add_dist, len(code_bytes) - 4), 4):
                w2 = struct.unpack_from('<I', code_bytes, j)[0]
                if (w2 & 0xFFC00000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                    if page + ((w2 >> 10) & 0xFFF) == target_va:
                        hits.append(base_va + i)
                    break
    return hits


def sptm_uat_is_enabled_full(d):
    """Locate uat_is_enabled via its panic-string xrefs, verify exact branch targets to mov w0,#1 / #0."""
    segs, _ = macho_segments_and_syms(d)
    soff = d.find(b'uat_is_enabled\x00')
    assert soff >= 0, 'uat_is_enabled string not found'
    sva = next(s[1] + (soff - s[3]) for s in segs if s[3] <= soff < s[3] + s[4])
    ex = next(s for s in segs if s[0] == '__TEXT_EXEC')
    exva, exfo, exfs = ex[1], ex[3], ex[4]
    xrefs = adrp_add_xrefs(d[exfo:exfo + exfs], exva, sva)
    assert len(xrefs) == 3, f'expected 3 xrefs to uat_is_enabled panic string, got {len(xrefs)}'
    fo_x = exfo + (xrefs[0] - exva)
    pb = d.rfind(b'\x7f\x23\x03\xd5', fo_x - 0x1000, fo_x)  # nearest preceding pacibsp
    assert pb > 0
    body = d[pb:pb + 0x120]
    words = [(i, struct.unpack_from('<I', body, i)[0]) for i in range(0, len(body) - 4, 4)]
    mov1_offs = [i for i, w in words if w == 0x52800020]   # mov w0, #1
    mov0_offs = [i for i, w in words if w == 0x52800000]   # mov w0, #0
    assert len(mov1_offs) == 1 and len(mov0_offs) == 1, (mov1_offs, mov0_offs)
    mov1_off, mov0_off = mov1_offs[0], mov0_offs[0]

    def bcond_target(i, w):
        imm19 = (w >> 5) & 0x7FFFF
        if imm19 & (1 << 18):
            imm19 -= (1 << 19)
        return i + (imm19 << 2)

    bne_to_mov1 = False
    cbz_to_mov0 = False
    for i, w in words:
        if i > mov1_off:
            break
        # B.cond with cond == NE (0x1): (w & 0xFF00001F) == 0x54000001
        if (w & 0xFF00001F) == 0x54000001 and bcond_target(i, w) == mov1_off:
            bne_to_mov1 = True
        # CBZ Wn: (w & 0xFF000000) == 0x34000000
        if (w & 0xFF000000) == 0x34000000 and bcond_target(i, w) == mov0_off:
            cbz_to_mov0 = True
    assert bne_to_mov1 and cbz_to_mov0, (bne_to_mov1, cbz_to_mov0)

    for s in [b'/arm-io/sgx\x00', b'/chosen\x00', b'gpu-iouat\x00',
              b'The /chosen devicetree node should always exist', b'gpu-iouat` property should be']:
        assert s in d, f'missing expected string {s!r}'

    return {
        'func_va': hex(exva + (pb - exfo)),
        'mov_w0_1_rel_off': hex(mov1_off),
        'mov_w0_0_rel_off': hex(mov0_off),
        'bne_to_mov1_branch_verified': bne_to_mov1,
        'cbz_to_mov0_branch_verified': cbz_to_mov0,
        'uat_is_enabled_string_xref_vas': [hex(x) for x in xrefs],
    }


def iboot_uat_write_check(d):
    # raw image: file offsets serve as PC base for ADRP calculations in this unwrapped image
    spos = d.find(b'gpu-iouat\x00')
    assert spos > 0
    xrefs = []
    for i in range(0, len(d) - 12, 4):
        w = struct.unpack_from('<I', d, i)[0]
        if (w & 0x9F000000) == 0x90000000:
            rd = w & 0x1F
            imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if imm & (1 << 20):
                imm -= (1 << 21)
            page = (i & ~0xFFF) + (imm << 12)
            for j in range(i + 4, min(i + 32, len(d)), 4):
                w2 = struct.unpack_from('<I', d, j)[0]
                if (w2 & 0xFFC00000) == 0x91000000 and ((w2 >> 5) & 0x1F) == rd:
                    if page + ((w2 >> 10) & 0xFFF) == spos:
                        xrefs.append(i)
                    break
    assert len(xrefs) == 1, f'expected 1 xref to gpu-iouat in iBoot, got {len(xrefs)}'
    x = xrefs[0]
    # Backtrack 16 instructions from ADRP to locate feature query `mov w0, #0xa` + `bl` + `tbnz`
    win_words = [struct.unpack_from('<I', d, x + k * 4)[0] for k in range(-20, 12)]
    has_mov_0xa = (0x52800140 in win_words)  # mov w0, #0xa (0x52800140)
    assert has_mov_0xa, 'expected mov w0, #0xa before feature check'
    # check that a `bl` follows mov w0,#0xa, then adrp+add (chosen string), then tbnz w0,#0
    mov_idx = win_words.index(0x52800140) - 20
    mov_off = x + mov_idx * 4
    bl_feat = struct.unpack_from('<I', d, mov_off + 4)[0]
    assert (bl_feat & 0xFC000000) == 0x94000000
    # find feature fn target from bl at mov_off+4
    imm26 = bl_feat & 0x3FFFFFF
    if imm26 & (1 << 25):
        imm26 -= (1 << 26)
    bl_src = mov_off + 4
    feat_va = bl_src + (imm26 << 2)
    # also find tbnz w0, #0 shortly after feature call before xref
    tbnz_off = None
    for off in range(bl_src + 4, x, 4):
        w = struct.unpack_from('<I', d, off)[0]
        if (w & 0xFF80001F) == 0x37000000:  # TBNZ W0, #0
            tbnz_off = off
            break
    assert tbnz_off is not None
    # word right before ADRP of gpu-iouat (x-4) should be str wzr,[sp]
    str_wzr_sp = struct.unpack_from('<I', d, x - 4)[0]
    feat_head = [hex(struct.unpack_from('<I', d, feat_va + k * 4)[0]) for k in range(2)]
    return {
        'str_off': hex(spos), 'xref_off': hex(x),
        'feature_call_target_off': hex(feat_va),
        'feature_fn_first_two_words_hex_le': feat_head,
        'word_at_xref_minus_4_hex': hex(str_wzr_sp),
        'tbnz_off': hex(tbnz_off),
    }


def compute_evidence(c):
    ev = {}
    spaths = {
        '27_0': os.path.join(c, 'sptm_27_0.macho'),
        'b1': os.path.join(c, 'sptm_b1.macho'),
        'b2': os.path.join(c, 'sptm_b2.macho'),
        'b3': os.path.join(c, 'sptm_b3.macho'),
        'm3_27_0': os.path.join(c, 'sptm_m3_27_0.macho'),
    }
    strkeys = [b'VIOLATION_UAT', b'sptm_uat_', b'dekker', b'Dekker', b'allow_pte_remap', b'relaxed_rw_protections']
    tl = {}
    raw_sptm = {}
    for k, p in spaths.items():
        if os.path.exists(p):
            d = open(p, 'rb').read()
            raw_sptm[k] = d
            tl[k] = {'size': len(d), 'sha256': sha256(d), 'strings': {s.decode(): d.count(s) for s in strkeys}}
    ev['sptm_strings_timeline.json'] = tl

    p2, p3 = os.path.join(c, 'dt_b2.payload'), os.path.join(c, 'dt_b3.payload')
    if os.path.exists(p2) and os.path.exists(p3):
        raw2, raw3 = open(p2, 'rb').read(), open(p3, 'rb').read()
        r = diff_trees(raw2, raw3)
        _, e2 = parse_apple_dt(raw2)
        _, e3 = parse_apple_dt(raw3)
        r['dt_b2_parsed_end_equals_filesize'] = (e2 == len(raw2))
        r['dt_b3_parsed_end_equals_filesize'] = (e3 == len(raw3))
        ev['dt_d27ap_b2_b3_diff.json'] = r

    agx_files = [
        ('a15_27_0', 'agx_a15_27_0_a000.bin'), ('a15_b2', 'agx_a15_b2_a000.bin'), ('a15_b3', 'agx_a15_b3_a000.bin'),
        ('m3_27_0', 'agx_m3_27_0_a000.bin'), ('m3_27_2', 'agx_m3_27_2_a000.bin'),
    ]
    ag = {}
    ag_raw = {}
    for lbl, fn in agx_files:
        p = os.path.join(c, fn)
        if os.path.exists(p):
            d = open(p, 'rb').read()
            ag_raw[lbl] = d
            ag[lbl] = {'size': len(d), 'sha256': sha256(d), 'uat_symbols': agx_uat_spans(d)}
    if 'a15_27_0' in ag_raw and 'a15_b2' in ag_raw:
        # compare first 512 bytes starting at flush_request (covers flush_request span = 328B + 184B into idle)
        spans = ag['a15_27_0']['uat_symbols']
        d27 = ag_raw['a15_27_0']
        segs27, _ = macho_segments_and_syms(d27)
        tseg = next(s for s in segs27 if s[0] == '__TEXT')
        va_f = int(spans['__rtk_mmu_uat_flush_request']['va'], 16)
        o27 = tseg[3] + (va_f - tseg[1])
        db2 = ag_raw['a15_b2']
        segs2, _ = macho_segments_and_syms(db2)
        tseg2 = next(s for s in segs2 if s[0] == '__TEXT')
        va_fb2 = int(ag['a15_b2']['uat_symbols']['__rtk_mmu_uat_flush_request']['va'], 16)
        ob2 = tseg2[3] + (va_fb2 - tseg2[1])
        ag['compare_a15_27_0_vs_b2_flush_region_512B_equal'] = (d27[o27:o27 + 512] == db2[ob2:ob2 + 512])
    if ag:
        ev['agx_uat_firmware_spans.json'] = ag

    uat_en = {}
    for k in ('27_0', 'b3', 'm3_27_0'):
        if k in raw_sptm:
            uat_en[k] = sptm_uat_is_enabled_full(raw_sptm[k])
    if uat_en:
        ev['sptm_uat_is_enabled_disasm_checks.json'] = uat_en

    ib = {}
    for lbl, fn in [('a15_27_0', 'iboot_a15_27_0.bin'), ('m3_27_0', 'iboot_m3_27_0.bin')]:
        p = os.path.join(c, fn)
        if os.path.exists(p):
            ib[lbl] = iboot_uat_write_check(open(p, 'rb').read())
    if ib:
        ev['iboot_gpu_iouat_write_checks.json'] = ib
    return ev


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--corpus', required=True, help='Directory containing extracted corpus files')
    ap.add_argument('--write-evidence', action='store_true', help='Write computed JSONs to evidence/')
    args = ap.parse_args()

    ev = compute_evidence(args.corpus)
    evdir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'evidence')
    os.makedirs(evdir, exist_ok=True)

    failures = []
    passed = 0
    for name, data in sorted(ev.items()):
        outp = os.path.join(evdir, name)
        if args.write_evidence:
            with open(outp, 'w') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            print(f'[WROTE] {outp}')
            continue
        if not os.path.exists(outp):
            failures.append(f'Missing reference evidence file {outp}')
            continue
        ref = json.load(open(outp))
        if ref == data:
            passed += 1
            print(f'[PASS] {name}')
        else:
            failures.append(name)
            print(f'[FAIL] {name} differs from committed evidence')
            # print first differing key
            if isinstance(ref, dict) and isinstance(data, dict):
                for k in sorted(set(ref) | set(data)):
                    if ref.get(k) != data.get(k):
                        print(f'   first key mismatch: {k!r} -> ref={str(ref.get(k))[:160]} got={str(data.get(k))[:160]}')
                        break

    # Extra hard assertions on specific invariants if the relevant reference files exist
    def check(name, cond, detail=''):
        nonlocal passed
        if cond:
            passed += 1
            print(f'[PASS] invariant: {name}')
        else:
            failures.append(f'invariant {name}: {detail}')
            print(f'[FAIL] invariant: {name} ({detail})')

    sptm_ev = os.path.join(evdir, 'sptm_strings_timeline.json')
    if not args.write_evidence and os.path.exists(sptm_ev) and 'sptm_strings_timeline.json' in ev:
        ref = json.load(open(sptm_ev))
        cur = ev['sptm_strings_timeline.json']
        check('27.0 and b1 and b2 have zero dekker strings', all(cur[k]['strings']['dekker'] == 0 for k in ('27_0', 'b1', 'b2') if k in cur))
        if 'b3' in cur:
            check('b3 has 2 dekker strings', cur['b3']['strings']['dekker'] == 2)
        if '27_0' in cur:
            check('27.0 has 36 VIOLATION_UAT strings', cur['27_0']['strings']['VIOLATION_UAT'] == 36)
            check('27.0 SPTM sha256 matches published value', cur['27_0']['sha256'] == ref['27_0']['sha256'])

    print(f'\nSummary: passed={passed} failed={len(failures)}')
    if failures:
        sys.exit(1)


if __name__ == '__main__':
    main()

```

**`fetch_ipsw_entries.py`**

```python
#!/usr/bin/env python3
"""Fetch specific entries from a remote IPSW over HTTP Range without downloading the whole IPSW."""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import zlib


def fetch_range(url: str, start: int, end: int) -> bytes:
    assert end >= start
    cmd = [
        "curl", "-sS", "--fail", "--connect-timeout", "15", "--max-time", "180",
        "--retry", "3", "-H", f"Range: bytes={start}-{end}", url,
    ]
    data = subprocess.check_output(cmd)
    expected = end - start + 1
    if len(data) != expected:
        raise RuntimeError(f"Range {start}-{end}: expected {expected} bytes, got {len(data)}")
    return data


def head_info(url: str):
    out = subprocess.check_output(["curl", "-sSI", "--connect-timeout", "15", url]).decode("utf-8", "replace")
    info = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip().lower()] = v.strip()
    length = int(info["content-length"])
    return length, info


def read_eocd(tail: bytes, total_len: int, url: str):
    sig = b"PK\x05\x06"
    pos = tail.rfind(sig)
    if pos < 0:
        raise RuntimeError("EOCD not found in tail window")
    disk, cd_disk, entries_disk, entries_total, cd_size, cd_offset, comment_len = struct.unpack_from(
        "<HHHHIIH", tail, pos + 4
    )
    if cd_offset == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:
        loc_pos = tail.rfind(b"PK\x06\x07", 0, pos)
        if loc_pos < 0:
            raise RuntimeError("ZIP64 EOCD locator not found")
        z64_offset = struct.unpack_from("<Q", tail, loc_pos + 8)[0]
        z64_hdr = fetch_range(url, z64_offset, z64_offset + 55)
        if z64_hdr[:4] != b"PK\x06\x06":
            raise RuntimeError(f"Bad ZIP64 EOCD sig at {z64_offset}: {z64_hdr[:4]!r}")
        entries_total = struct.unpack_from("<Q", z64_hdr, 32)[0]
        cd_size = struct.unpack_from("<Q", z64_hdr, 40)[0]
        cd_offset = struct.unpack_from("<Q", z64_hdr, 48)[0]
    print(f"[+] CD offset={cd_offset:,} size={cd_size:,} entries={entries_total}", flush=True)
    return cd_offset, cd_size, entries_total


def parse_cd(buf: bytes):
    entries = []
    pos = 0
    while pos + 46 <= len(buf):
        sig = buf[pos:pos + 4]
        if sig != b"PK\x01\x02":
            break
        fields = struct.unpack_from("<HHHHHHIIIHHHHHII", buf, pos + 4)
        (ver_made, ver_need, flags, method, mtime, mdate, crc,
         csize, usize, fn_len, ex_len, cm_len, disk_start, iattr, eattr, lho) = fields
        fn = buf[pos + 46: pos + 46 + fn_len].decode("utf-8", "replace")
        # Parse ZIP64 extended information extra field (tag 0x0001)
        if usize == 0xFFFFFFFF or csize == 0xFFFFFFFF or lho == 0xFFFFFFFF:
            ex = buf[pos + 46 + fn_len: pos + 46 + fn_len + ex_len]
            ep = 0
            while ep + 4 <= len(ex):
                tag, dsize = struct.unpack_from("<HH", ex, ep)
                edata = ex[ep + 4: ep + 4 + dsize]
                if tag == 0x0001:
                    dp = 0
                    if usize == 0xFFFFFFFF:
                        usize = struct.unpack_from("<Q", edata, dp)[0]; dp += 8
                    if csize == 0xFFFFFFFF:
                        csize = struct.unpack_from("<Q", edata, dp)[0]; dp += 8
                    if lho == 0xFFFFFFFF:
                        lho = struct.unpack_from("<Q", edata, dp)[0]; dp += 8
                    break
                ep += 4 + dsize
        entries.append({
            "filename": fn, "method": method, "flags": flags, "crc32": crc,
            "csize": csize, "usize": usize, "lho": lho,
        })
        pos += 46 + fn_len + ex_len + cm_len
    return entries


def extract_entry(url: str, ent: dict, dest_dir: str):
    lho = ent["lho"]
    hdr = fetch_range(url, lho, lho + 30 + 512)
    if hdr[:4] != b"PK\x03\x04":
        raise RuntimeError(f"Bad local header sig at {lho}: {hdr[:4]!r}")
    lh = struct.unpack_from("<HHHHHIIIHH", hdr, 4)
    fn_len, ex_len = lh[-2], lh[-1]
    data_start = lho + 30 + fn_len + ex_len
    cdata = fetch_range(url, data_start, data_start + ent["csize"] - 1) if ent["csize"] > 0 else b""
    if ent["method"] == 0:
        raw = cdata
    elif ent["method"] == 8:
        raw = zlib.decompress(cdata, -15)
    else:
        raise RuntimeError(f"Unsupported compression method {ent['method']} for {ent['filename']}")
    if len(raw) != ent["usize"]:
        raise RuntimeError(f"Size mismatch for {ent['filename']}: {len(raw)} != {ent['usize']}")
    crc = zlib.crc32(raw) & 0xFFFFFFFF
    if crc != ent["crc32"]:
        raise RuntimeError(f"CRC32 mismatch for {ent['filename']}: {crc:08x} != {ent['crc32']:08x}")
    out_path = os.path.join(dest_dir, ent["filename"])
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(raw)
    return out_path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--pattern", required=True, help="Regex on entry filename")
    ap.add_argument("-o", "--outdir", required=True)
    ap.add_argument("--label", default="")
    args = ap.parse_args()

    os.makedirs(args.outdir, exist_ok=True)
    total_len, headers = head_info(args.url)
    print(f"[+] Remote size: {total_len:,} bytes ({args.label or args.url})", flush=True)

    tail_len = min(2 * 1024 * 1024, total_len)
    tail_start = total_len - tail_len
    tail = fetch_range(args.url, tail_start, total_len - 1)
    cd_offset, cd_size, entries_total = read_eocd(tail, total_len, args.url)
    if cd_offset >= tail_start and cd_offset + cd_size <= total_len:
        cd_buf = tail[(cd_offset - tail_start): (cd_offset - tail_start + cd_size)]
    else:
        cd_buf = fetch_range(args.url, cd_offset, cd_offset + cd_size - 1)

    entries = parse_cd(cd_buf)
    print(f"[+] Central directory: {len(entries)} entries (expected {entries_total})", flush=True)
    rx = re.compile(args.pattern)
    matched = [e for e in entries if rx.search(e["filename"])]
    if not matched:
        print("[-] No entries matched! Firmware/ entries sample:", flush=True)
        for e in entries:
            if e["filename"].startswith("Firmware/") and not e["filename"].endswith("/"):
                print("    ", e["filename"], flush=True)
        sys.exit(2)

    results = []
    for e in matched:
        print(f"[+] Fetching {e['filename']} ({e['usize']:,} bytes)...", flush=True)
        p = extract_entry(args.url, e, args.outdir)
        results.append({"entry": e, "path": p})
        print(f"    saved -> {p}", flush=True)

    meta = {
        "label": args.label,
        "url": args.url,
        "remote_size": total_len,
        "head_headers": headers,
        "downloaded_entries": results,
    }
    with open(os.path.join(args.outdir, "fetch_meta.json"), "w") as f:
        json.dump(meta, f, indent=2)
    print("[+] Done.", flush=True)


if __name__ == "__main__":
    main()

```

</details>
