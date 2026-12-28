# iOS 27.0 UAT 固件交接页（H）、`cur_slot`/`uPPL` 写者全闭环与 `EP11` TLBI 精确修正

> **状态声明**：本文是 iOS 27.0 (`24A437`, A15 `iPhone14,7` / `d27ap`) 上的纯离线机器码补充与交叉验证报告，并含对 Asahi Linux 开源 AGX 驱动源码的协议比对。**不包含 SPTM 绕过 PoC，也未证明任何非 panic 跨属主原语。** 本文修正并收窄本仓库早期文档中的两处简化描述（`EP11` 默认 TLBI 类型、`cur_slot` 与固件镜像的关系）。

## 0. 结论速览（新增已证事实 vs 对早期假说的收窄）

1. **`EP11`（`sptm_uat_remove_ctx_id`，27.0 `0xfffffff0270abc74`）在本机默认配置下不走全 ASID `TLBI ASIDE1OS`，而是做固定 carveout 区间 TLBI**：
   - 先读 `G+0x1A0`（`+416` = 设备树 `uat-enforce-gpu-carveout`；本机 DT 无此键，bootstrap 缺省写 `1`）。为 `1` 时调 `issue_tlbi_by_addr`（`0xfffffff0270ac080`），硬编码实参 `x1 = 0x1000000000`（64 GiB 起点）、`x2 = 0x6000000000`（384 GiB 字节长度）、`w3 = 0`，ASID 取自 `[state+0x18]`（`ctx << 48`），只刷 **`VA ∈ [0x1000000000, 0x7000000000)` = `[64 GiB, 448 GiB)`** 区间。只有 `G+0x1A0 == 0` 分支才执行 `TLBI ASIDE1OS`（`0x270abdc0`）。`EP11` 传 `w3=0`，而 `EP7`（`0x270ad6f0`）/`EP9`（`0x270ac6cc`）调同一 `issue_tlbi_by_addr` 时传 `w3=1`。
   - **区间无躲避空子**：`validate_uat_vaddr_range` 对池化 `type=4` `state` 的 TTBR0 上下界 `G+32/G+48` 由 bootstrap 写为 `0x1000000000` / `0x6FFFFFFFFF`，TTBR1 `G+40/G+56` 为 `1/0`（禁用），即合法 GVA 恰好是 `[64 GiB, 448 GiB)`，与 `EP11` 刷新区间**完全重合**。常见 GPU GVA（`0x15...` ≈ 84 GiB、`0x6FFFFF8000` ≈ 448 GiB 顶端内）均在区间内——**“把映射放到 `EP11` 刷新区间之外躲避 TLBI”在静态上判死**。早期 `UAT_STATIC_MODEL_COMPLETE` 里把 `EP11` TLBI 简写为按 ASID 刷的行为描述不够精确，以此处机器码为准。
2. **`cur_slot`（`H+0x18`）的运行期竞争在物理上不存在**：本机 27.0 固件里唯一运行期 `cur_slot` setter（`b000` VA 偏移 `0x54810`）所有静态与间接通道全部不通；另一个共享给 SPTM 的字段 `H+0x18` 与固件 GXF 内部活跃槽镜像（`[0x641f8]`）在运行期**同步恒为 `0xFFFFFFFF`（-1）**。因此早期 GitHub 文档中围绕 `H+24` 翻转或 `I1` 镜像变化的交错假设（`I1`/`I3` 的 `cur_slot` 变化分支）在本机 A15 27.0 上封闭。
3. **`H[1608]`（`H+0x648`）在 27.0 不仅 SPTM 不读，27.0 固件也不写**：`b000` 全二进制对 `H+0x640`/`H+0x648` 没有任何 `STR` 写指令。在 27.0 上翻这个字节不会让 SPTM 做任何新动作（b3 的 `Failed to verify TLBI` 代码 27.0 根本没有）。
4. **跨域竞争的真正活对手是固件独立事件线程的异步 flush 环消费与 `powered_off`/`idle/wake` 路径，而非 `cur_slot`**：
   - 固件异步 flush 环消费函数（`b000` `0x2922c`，`a000` `0x29230`）在 3 个事件驱动循环（`b000` 调用点 `0x364d8`、`0x36cac`、`0x3e300`）中被唤醒执行，按内部 24B 环项调 GXF `flush_request(ctx)`（opcode `0x21`），内部持有 H Dekker 锁（`H+0x11` 侧），与 SPTM 端点并发。
   - 由于镜像恒 `-1`，固件 `flush_request` 中对 `ctx==64 || ctx==mirror` 的判断：只有 `ctx==64` 会执行 `_rtk_cache_clean_invalidate`（`0x58134`），`ctx ∈ 0..63` 恒跳过缓存清理但仍写 `flush_state = 2` 返回 `2`（被 drain 循环接受为正常返回）。
   - `idle`/`wake`（GXF opcode 2/3）确实能写 `powered_off`（`H+0x638`），但它们只在固件电源状态机的特定状态路径被调用（见 §2），普通用户负载、App 停止提交、锁屏均实测未使其置 `1`。
5. **Asahi Linux 开源驱动源码交叉验证（公开源码）**：GMMU 确实由 CPU `tlbi ...e1os` 指令管理（与 SPTM `issue_tlbi_by_addr` 同源），Linux 使用更强的 `dsb sy`；PTE `0x1c` 是 `memattr`（`0=CACHED`、`1=DEV`、`2=UNCACHED`），`EP7` 的 `pte |= 8` 等价于把映射原地改成 uncached；Linux 对**非活跃上下文**跳过 FwCtl 固件缓存清理并认为是合法设计（上下文切换时 ASC 自刷缓存），源码注释里另有显式 `FIXME: There is a race here`（指 `cur_slot` 检查与固件执行之间的 TOCTOU）。**这既给跨域缓存维护竞争提供了协议层面的存在依据，也构成对“普通池上下文跳过缓存清理必然产生脏行污染”与“简单 TLB 残留”假说的反向约束。**

---

## 1. 精确 SPTM 偏移与机器码补充（`24A437` SPTM-820.0.22）

### 1.1 端点内部名称精确对应（以函数内 `__func__` 断言字符串为准）

| 槽位 | 官方 `__func__` 字符串 | 27.0 VA | 说明 |
|---|---|---|---|
| `EP7` | `sptm_uat_prepare_fw_unmap_continue` | `0xfffffff0270ad5a4` | 早期部分笔记把 `0x270ad5a4` 口语简称 `prepare_fw_unmap_begin`；`EP6`（`0x270ad8a4`）才是 `PREPARE_FW_UNMAP_BEGIN`（尾部直接调 EP7） |
| `EP9` | `sptm_uat_unmap_continue` | `0xfffffff0270ac614` | `EP8`（`0x270ad28c`）是 `sptm_uat_unmap_begin` |

### 1.2 `EP9` phase 3 对 `powered_off` 的分支（`0xfffffff0270ac700`–`0x270ac780`）

机器码顺序（逐指令核对）：
```
0x270ac708: ldrh w8, [x19, #0x18]        ; ctx = u16[state+0x18]
0x270ac70c: cmp  x8, #0x41               ; ctx >= 65 断言分支
0x270ac71c: ldr  x10, [x9, #0x138]       ; H 指针
0x270ac72c: ldrb w11, [x10, #0x638]      ; powered_off（无锁读）
0x270ac730: tbnz w11, #0, #0x270ac740    ; powered_off & 1 != 0 -> 直接清槽放行
0x270ac734: ldr  w11, [x9]               ; flush[ctx].state
0x270ac738: cmp  w11, #1
0x270ac73c: b.eq #0x270ac818             ; powered_off==0 且 state==1 -> panic 3460 (0xd84)
0x270ac740: str  wzr, [x9]               ; flush[ctx].state = 0 + dmb osh，进入后续释放
```
这精确证实：phase 3 只拒绝 `powered_off==0 && flush_state==1`；`powered_off` 的 bit0 一旦为 1 会**跳过 `state==1` 检查并清 0 放行**。但由于 `powered_off` 在沙盒可触发负载下无法被拉到 1（§2），该跳检分支在常规路径上无法激活。

### 1.3 `EP7` 写 `flush[ctx]` 分流（`0x270ad6fc`–`0x270ad77c`）与 `EP11` 3705 分支

- `EP7`（`0x270ad5a4`）在 CPU TLBI + `dsb osh` 后检查 `ctx = u16[state+0x18] <= 0x40` 且 `flush[ctx].state == 0`，写 `addr/size`，然后在 `0x270ad72c` 无锁读 `cur_slot`（`H+0x18`）、`0x270ad730` 无锁读 `powered_off`（`H+0x638`）：
  - `powered_off & 1 != 0` → 跳 `0x270ad758` 快路径；
  - `state->byte0 & 5 == 0`（非池类型）→ 写 `state=1`（固件请求路径）；
  - `state->byte0 & 5 != 0`（池 `type=4`）：比较 `cur_slot == ctx`——相等才写 `1`，不等走快路径（打 `addr |= 0xDEAD000000000000` 标记、`flush_state=2`、返回 `0`）。
- `EP11` 在 CPU 区间 TLBI + `dsb osh`（`0x270abdc4`）之后于 `0x270abdf4` 读 `H+0x18`：`cmp w8, w20`（`w20` 为旧 `context_id`），`b.eq 0x270abf58` → 在 `uat.c` 行 `0xe79`（`3705`）走断言 panic（打印 `sptm_uat_remove_ctx_id` / `state_object->context_id`）。因 `H+0x18` 恒 `-1` 而 `EP11` 要求 `ctx < 0x40`，此分支永不触发。

---

## 2. A15 固件（`b000.bin`）`cur_slot`/`uPPL`/`H` 全写者闭环

分析对象：`24A437` IPSW `armfw_g14p.bin` 提取出的 `b000.bin`（含完整 RTKit 运行时与 `__gxf_code` 段 `0x54000..0x550c8`；`a000.bin` 同名函数偏移比 `b000` 低 `0xC000`，如 `a000` 的 `0x48810` 对应 `b000` 的 `0x54810`）。

### 2.1 段、符号与 GXF 进入机制

- `LC_SYMTAB`（`symoff=0x108000, nsyms=196`）核准官方外部符号（VA 偏移基于 `b000` `__TEXT` vmaddr `0xffffff8000000000`）：
  `__mmu_gxf_enter=0xa90`、`__mmu_gxf_enter_client=0xa9c`、`__rtk_mmu_gxf_config=0xaa8`、`__rtk_mmu_gxf_dispatcher_entry=0xadc`、`__rtk_mmu_gxf_dispatcher=0x54444`、`__rtk_mmu_uat_flush_request=0x5465c`、`__rtk_mmu_uat_idle=0x547a4`、`__rtk_mmu_uat_wake=0x5486c`、`_dekkerlock_lock=0x548b0`、`__rtk_uppl_client_dispatcher=0x54910`；数据符号 `__rtk_uppl_client_dispatch=0x64148`、`H` VA 指针槽 `=0x641f0`、固件内部活跃槽镜像 `dword = 0x641f8`。无名函数 `0x54810` **不在 `LC_SYMTAB` 中**。
- `__mmu_gxf_enter`（`0xa90`）设 `w1=1`、`__mmu_gxf_enter_client`（`0xa9c`）设 `w1=2` 后执行 Apple 自定义 32 位字 `0x00201421`（GXF 陷阱进入，返回指令字 `0x00201400`）。`__rtk_mmu_gxf_config`（`0xaa8`）把 `0xadc` 写入 `s3_6_c15_c8_1`。入口 `0xadc`：`tbnz w1,#0` → `gxf_dispatcher`（opcode 支持 `{1,2,3,0x10,0x11,0x12,0x21}`）；`tbnz w1,#1` → `uppl_client_dispatcher`。AP 侧 SPTM 自己的 `0x00201400` 陷阱进入的是 SPTM 的 GXF 入口，不是 GPU `b000` 入口。

### 2.2 `cur_slot` 全部写者与为何恒 `-1`

1. **SPTM `sptm_uat_init` 初始化段（`0xfffffff0270b01dc`–`0x270b022c`）**：写 `H[0] = 0x4B1D000000000002`、`H+0x18 (u32) = 0x0000FFFF`、`H+0x640` 8B 清 0、`H+0x638 = 1`，清零 `flush[0..64]` 并把 H 指针存至 `[G+0x138]`（`G = [0xfffffff0270921b8]`）。
2. **固件一次性引导映射（`b000` `0x3f450`–`0x3f490`）**：把补丁槽附近读出的 H 物理页映射后，将 H VA 存入 `[0x641f0]`，把固件内部镜像 `[0x641f8]` 写为 `0xFFFFFFFF`，在 H Dekker 锁内写 `H[8] = 0x4B1D000000000002`、`H+0x638 = 0`、**`H+0x18 = 0xFFFFFFFF`**（把 SPTM 写的 `0x0000FFFF` 覆写为全 1 `-1`），释放锁。
3. **唯一运行期 setter `0x54810`**（位于 `idle` 与 `wake` 之间）：拿 H Dekker 锁同时写 `H+0x18` 和镜像 `[0x641f8]`。但它：
   - 不在 `LC_SYMTAB`（按名解析不可达）；
   - 0 直接 `BL/B` 调用者、0 函数指针表项、0 `__gxf_code` 相对偏移表项、0 ADR/ADRP 取地址引用；
   - 不在 GXF dispatcher 任何 opcode 分支里；
   - **唯一的间接框架 `uPPL` 也死寂**：`__rtk_uppl_client_dispatcher`（`0x54910`）读 `__rtk_uppl_client_dispatch`（`0x64148` 处 `u64 count` 与 `0x64150` 处 `table_ptr`），若 `req_id < count` 且表项非空则加载 5 个参数 `braaz table[req_id]`。但该表在文件中初值为 `{0, 0}`，在 `b000`（含唯一 `__mod_init_func`）、`24A437` SPTM、`com.apple.kernel`、`AGXG14P` 中均无任何写入代码，SPTM/XNU 二进制里连该符号名字符串都不存在（排除 RTBuddy 按名填表）；唯一能设 `w1=2` 进该派发器的 `__mmu_gxf_enter_client`（`0xa9c`）也是 0 直接调用者、0 指针引用。故 `count` 恒 0，派发器恒返回 `0x80000003`。
- **结论**：运行期 `H+0x18` 与镜像 `[0x641f8]` 同步恒为 `0xFFFFFFFF`。`cur_slot` 既不翻转，`cur_slot == ctx` 也不成立（`ctx ∈ 0..63`），池 `type=4` 在 `EP7` 恒走 `0xDEAD` 快路径。

### 2.3 `idle`/`wake` 锁外 GMMU 操作与异步 flush 环消费者

- `idle`（`0x547a4`，GXF op 2）：在拿 H Dekker 锁（`0x547d0`）**之前**调用 `__rtk_mmu_disable_shared_region`（`0x545e8`：清零共享区描述符并执行 `clean_whole_dcache` + `tlbi vmalle1is` + `dsb sy` + `isb`）和 `__rtk_mmu_region_disable(0)`（`0x54f9c`），锁内才写 `H+0x638 = 1`；`wake`（`0x5486c`，GXF op 3）同样在拿锁之前调 `set_shared_region`（`0x54630`），锁内清 `powered_off = 0`。
- 真实调用源在电源状态机 `0x4c768`（唯一上游 `0x4c428`）：`state_id == 8` 且 `[obj+0x64] == 2` 时背靠背执行 `idle` → 休眠辅助 → `wake`；其它分支经 `0x3ea3c` 调 `idle` 后休眠。普通沙盒负载、`150ms/400ms` 忙闲间隔、20s App 全停线程均实测 `powered_off = 0`。
- 异步 flush 环消费 `0x2922c`：锁保护下遍历 24B 项环（控制结构指针 `+0x4be0`、环基址 `+0x4be8`、项 `+0xc` 为 `ctx` u32），当开关 `+0x1088` 非零时调 opcode `0x21` 包装调 `flush_request(ctx)`。接受返回 `0`/`2` 推进头索引。

---

## 3. Asahi Linux 开源 AGX 驱动源码交叉验证（公开代码）

对照 `AsahiLinux/linux`（`drivers/gpu/drm/asahi/`，`mem.rs`/`mmu.rs`/`pgtable.rs`/`regs.rs`/`microseq.rs`/`alloc.rs`）：

1. **GMMU 听 CPU `e1os` TLBI**（`mem.rs` 注释明确说明该 GPU 用 CPU 侧 outer-shareable `tlbi` 管理其 TLB）：全刷 `tlbi vmalle1os`、按 ASID `tlbi aside1os, (asid<<48)`、区间 `rvae1os`（编码与 SPTM `issue_tlbi_by_addr` 同源）；完成屏障用 **`dsb sy`**（强于 SPTM 27.0 常用的 `dsb osh`）。驱动仍保留保守全刷调试开关。
2. **`memattr` 与 `pte |= 8` 含义**：`pgtable.rs` 中 `UAT_MEMATTR_SHIFT = 2`、掩码 `0x1c`：`0=MEMATTR_CACHED`、`1=MEMATTR_DEV`、`2=MEMATTR_UNCACHED`。SPTM `EP7` 的 `(pte & 0x1c) == 0` 即筛“当前为 cached 映射”，写 `pte |= 8` 把 `memattr` 改成 `2`（uncached）。
3. **卸载 5 步协议与“非活跃上下文省固件清理”规则**（`mmu.rs`）：uncached 映射清 PTE+刷 TLB 即可；cached 非一致映射需改 uncached → 刷 TLB → **仅当固件交接的当前槽等于该槽且 TTBAT 项匹配时**经 FwCtl 发固件 cache flush → 清 PTE → 再刷 TLB。源码明确允许非活跃上下文省掉固件缓存清理（注释说明上下文切换时 ASC 会处理缓存维护），并在 `cur_slot` 检查处留有上游作者的 `FIXME: There is a race here` 注释（承认检查与固件实际执行之间存在 TOCTOU）。
4. **TTBAT 槽切换**：Linux 写 TTBAT 槽项后立即执行 `tlbi_asid(idx)` 与 `dsb sy`（而 SPTM 27.0 `EP10` 写 TTBA 只有屏障、没有 TLBI，`EP11` 做区间 TLBI + `dsb osh` 后清 `context_id`）。
5. **对本课题假说的双向约束**：`cur_slot` 竞争在 27.0 A15 固件里无写者，故 Linux 注释中的 `cur_slot` TOCTOU 形态不能直接套用到本机；同时 Linux 代码提示真正需要防的是**活跃上下文/在飞 GMMU 缓存维护与页释放之间的同步缺口**，而 CPU `e1os` TLBI 本身是硬件认可的 GMMU TLB 管理手段——任何“TLB 残留”假说都必须在指定 ASID 下经过真机可归因验证，不能先验假定成立。

---

## 4. English Executive Summary

- On retail A15 iOS 27.0 (`24A437`), `EP11` (`sptm_uat_remove_ctx_id`, `0xfffffff0270abc74`) defaults (DT `uat-enforce-gpu-carveout` defaulting to 1) to an address-range CPU TLBI over `[0x1000000000, 0x7000000000)` (64–448 GiB, `w3=0`) rather than `TLBI ASIDE1OS`; `TLBI ASIDE1OS` only runs when `G+0x1A0 == 0`. The pool `type=4` legal TTBR0 range (`[0x1000000000, 0x6FFFFFFFFF]`, TTBR1 disabled) coincides exactly with that flush range, eliminating any "map outside the flush window" escape.
- Full static audit of A15 `b000.bin` closes `cur_slot` (`H+0x18`) and the firmware internal slot mirror (`[0x641f8]`): the only runtime setter (`0x54810`) has zero direct/table/opcode reachability, and the indirect uPPL client dispatch table (`__rtk_uppl_client_dispatch` at `0x64148`) is `{0,0}` with no writer anywhere in firmware/SPTM/XNU and no caller for the `w1=2` GXF client entry stub (`0xa9c`). Both `H+0x18` and the internal mirror therefore stay `0xFFFFFFFF` (-1), making the `cur_slot == ctx` (`3705`) branch mathematically unreachable and structurally forcing pool `type=4` `EP7` onto the `0xDEAD` fast path.
- `powered_off` (`H+0x638`) is written only by firmware `idle`/`wake` (GXF op 2/3) inside the H Dekker lock, but their GMMU shared-region changes and `tlbi vmalle1is` run **before** lock acquisition. Real callers sit in GPU power-state machine paths not triggered by user workload pauses or lockscreen (consistent with all on-device `powered_off == 0` measurements). The live cross-domain actor is the firmware event-loop-driven flush ring consumer (`0x2922c`), which calls `flush_request` holding the H lock; with mirror `-1`, only `ctx==64` performs dcache clean/invalidate. Firmware `b000` has zero stores to `H+0x640`/`H+0x648` (`H[1608]`).
- Asahi Linux `drivers/gpu/drm/asahi` source confirms GMMU TLB management via CPU outer-shareable `tlbi` (`e1os`), `memattr` bits (`0x1c`, `pte|=8` -> `MEMATTR_UNCACHED=2`), and by-design omission of firmware cache flush for non-active contexts (while keeping a `FIXME` TOCTOU note on active-slot checks). These facts narrow earlier speculative `cur_slot`/I1 hypotheses and require any stale-TLB or cache hypothesis to be tested under controlled, attributable conditions.

**No working SPTM bypass or PoC is claimed.**
