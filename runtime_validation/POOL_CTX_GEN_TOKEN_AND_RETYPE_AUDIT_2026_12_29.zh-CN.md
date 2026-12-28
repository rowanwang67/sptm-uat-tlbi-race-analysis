# 池 `ctx` 干净绑定/偷换工具、代际 Token 边界与 `sptm_retype` 静态审计（2026-12-29 第二轮）

> **日期**：2026-12-29  
> **环境**：A15 / T8110（`iPhone14,7` / `d27ap`），iOS 27.0 `24A437`，UAT Private Mode。  
> **状态声明（必读）**：**依然没有 SPTM 绕过或跨属主物理页读写原语**。本文记录第二轮经严格自证得出的工具方法、阴性边界和 `retype` 审计结论；全程 `unsafe_krw = false`、BuildVersion 恒 `24A437`、无内核 panic。不含 UDID、KASLR slide 或运行期 H 页/堆内核地址。

## 1. 池 `ctx` 绑定/偷换的干净触发配方（纠正预满足空操作与 `-1` 超时自伤）

### 1.1 为什么以前的两种池压测都没真正打到池偷换

在 27.0 AGX kext 的流命令解析处理器（静态偏移 `0x8184030`，函数内对队列 `+1312` 写入错误码，即 `o0`）中，`command == 65540` 分支解析出 `{event_handle, u64 threshold}` 后调用事件等待提交函数 `sub_17F224(queue, event_obj, threshold, timeout_ms, ...)`。该函数开头的精确逻辑为：

```c
if ( current_event_value >= threshold ) {
    unlock_event();
    return 1;   // 立即早退：不创建事件跟踪对象、不创建命令描述符、不入队、不调 pool_alloc
}
// 只有 current_event_value < threshold 才创建描述符并走提交流程
```

由此一次性解释两个历史现象：
- **预满足阈值（`sel 30` 预置事件值等于阈值）**：恰好满足 `current_value >= threshold`，直接早退返回空操作。实测预满足 `65540` 首次提交耗时 11–41 µs、二次提交仅 4–10 µs（对照真触发 `EP10` `setClientContextID` 的首提为 127–375 µs）。因此以往把预满足 `65540` 的 `kr=0, o0=0` 计数当“池 `ctx` 绑定/偷换次数”属于**假压力源**，相应的 0 跨属主结果不能用来否定池偷换假说。
- **阈值 `0xffffffffffffffff`（`-1`）**：虽然进入完整描述符与 `pool_alloc` 路径，但事件永远不可能满足，GPU 等待到超时（秒级预算）后报 `Channel error` 并触发 GPU 通道重启；若在 `OP_IO_BATCH` 紧循环中跨多连接无间隔连发，55 次提交内即可触发 `GPURestart` 与 AGX `Deny submissions` 黑名单（作废记录 `X-21`/`D-46`）。

### 1.2 干净非自伤配方：步进阈值 + 即时信号

对每个自有普通 `io_open("AGXAccelerator", 1)` 连接（`sel 28` 建 `eid` 并先用 `sel 30 {eid, 0}` 置初值 0，`sel 6` 建队列 `qid` 并 `sel 24` 绑定，`sel 12` 建 shmem，`S2` kind-1 固定为 `{1,0,1,0xC0000001,0,24}`）：

1. 维护该连接严格递增计数 `k`（每次加 1），令 `T = k * 0x1000`，用 `umem_write` 只更新 S1 shmem 偏移 `+16` 处的 8B 阈值字段为 `T`（保证 `当前事件值 < T`，必走完整描述符创建与 `pool_alloc` 路径）。
2. `io_call(conn, 25, {qid, 0, 1, 64}, item, 0, 1)` 提交。
3. 立即在 CPU 调 `io_call(conn, 30, {eid, T})` 把事件值推到 `T`，使 GPU 端等待在微秒级内满足，不超时、不报 `Channel error`。

**实测数据**：连续 264 次及后续 23,320 次提交，`kr=0, o0=0` 全成功，`Channel error = 0`、`GPURestart = 0`、`Deny submissions = 0`。耗时呈双峰并跨轮漂移（快簇 8–17 µs，慢簇 50–180 µs；例如某连接第 2 轮 17 µs、第 3 轮变 173 µs），符合 `pool_alloc` 中“`Gart+488` 非 `-1` 快路径 vs 被在线偷换后重置为 `-1` 重新走 SPTM `EP10` 绑定慢路径”的机制。

## 2. 池 `ctx` 在线偷换跨属主交叉测试结果（负载与驻留双重自证）

- **测试布局**：`p_uc` 在固定 GVA `X` 映射自身物理页（填 `0xAAAA0000`），88 个自有外部连接在各自 GART 上映射**同一个固定 GVA `X`** 到各自的物理页（各填不同 `0xB0000000 + j*0x100` 金丝雀魔数），同时所有连接运行上述干净步进池绑定/偷换（外加 `p_uc` 自有 `sel 6` 队列参与池分配）。
- **防假阴性硬门**：
  - 每轮前置对 `p_uc` 目标资源调用 `sel 11` 模式 5（make-resident）确保驻留，并重验 GPU 读为 `0xaaaa0000`（见 §3 的驱逐假阳性教训）；
  - 每轮内部必须有实测慢速重绑提交（单次 >60 µs）才计为有效轮：40/40 轮全部达标（每轮 31–104 次慢提交/528，累计近 3,000 次慢重绑）。
- **结果**：
  - 2,880 次与池偷换交错执行的 GPU compute 读 **2,880/2,880 全部读回 `p_uc` 自身的 `0xAAAA` 页**；`B_ext = 0`（0 次读到外部连接的物理页数据）、`other = 0`、`z = 0`（无驱逐干扰）。
  - 交叉写入测试（25 轮重绑交错，`slow` 样本 323/2,200）中从 `p_uc` GPU compute 发出 200 次写 `0xDEADBEEF` 到 `X`，随后扫描全部 88 个外部物理页的 CPU 内存：`ext_alive = 88`、`ext_touched = 0`（0 个外部页被写脏）。
- **静态机制解释**：`pool_alloc`（`0x1909FC`）为每个池 `ctx` 在管理结构 `+40` 数组维护一个**每次换绑递增的 epoch/代数 token**（`((old & mask)+1) & mask | (ctx << shift)`），写入描述符 `desc+480`，并在通道命令构造时拷入工作项 `workitem+1648`（`context_id` 写入 `workitem+12`）。池偷换重绑 `ctx` 时 token 代数递增，携带旧代数的工作项不会误用已重绑到新根表的新属主 `ctx`。
- **口径**：普通用户态经标准 `sel 25` 与 Metal compute 的池 `ctx` 偷换直接串台方向被闭环为隔离有效（代际 token 防护）。这不排除其它未走该 token 校验的微架构/固件内部瞬态路径，但不再在此方向盲目换皮重跑。

## 3. 假阳性教训：AGX 空闲驻留驱逐 + 裸 GVA 读取器绕过驻留追踪

在测试过程中曾观察到一组固定 GVA 地址在 GPU 读下“同时从正确魔数变成持续读 `0`、而 CPU 读 backing 仍为原魔数、VA 仍被地址分配器占用”，一度看似 GMMU 静默丢映射。经对照实验彻底查明：

- Terminus 的裸 GVA compute 读工具源码明确标注 **`bypasses Metal residency tracking on target GVA`**（不向 Metal/AGX 登记目标资源驻留）。
- `sel 8` 固定 GVA 资源经 `sel 11` 模式 5 映射后，若不经常规 Metal 提交持有驻留，会被 **AGX 后台驻留驱逐器**在数秒内**按批异步卸载**（同批资源在同一读取轮次一起变 `0`）。
- 铁证对照：从未与任何外部连接共享、只建在 `p_uc` 上的固定 GVA（如 `Y`/`Z2`）在静置后同样变 `0`；随后对保存的 `rid` 只发一次 `sel 11 {rid, 5}`（make-resident），GPU 立即 **100% 恢复原魔数**（如 `0xc1c1c1c1`）。

结论：这是正常的空闲驻留驱逐而非 GMMU 损坏，更不是跨属主原语。同时提醒 `sel 11` 是 `set_resource_purgeable`（模式 `1..4` 不拆 GVA，模式 `5` 为 make-resident），卸载时机应以 GPU 实读或 IOUAT 提交日志确认。

## 4. `sptm_retype` 帧类型转换保护静态审计（68 类类型表与转换矩阵完整解码）

### 4.1 表结构与入口定位

- 27.0 SPTM 68 类帧类型描述符表（静态基址 `0xfffffff027092200`，每项 **144 字节**）字段布局经机器码核实：`+0` owner_domain（1=XNU、2=TXM、3=SK），`+1` class（1=根表、2=页表、3=CPU 页、4=tag storage、5=IOMMU 页表页、6=特殊、7=子页根表），`+6` 映射属性字节，`+49` 标志位，`+64/+72` 128 位允许 `new_type` 转换位图，`+96` u16 跨 retype TSD 字段保留掩码，`+56` 尾部回调，`+104` `retype_in` 回调，`+112` `retype_out` 回调。
- 核心入口 `sptm_retype` 静态地址 `0xfffffff0270e8d9c`（`SPTM_FUNCTIONID_RETYPE`）。XNU PPL 门调用号 `x16` 高 32 位为组号（`0`=核心 SPTM，`7`=UAT 14 端点），低 32 位为组内 ID：`RETYPE` 为 group 0 / ID 1，唯一内核 PPL 包装在静态偏移 `0xfffffff00aa02ee4`，全内核共 25 处调用，全部位于 XNU `pmap` 页表/根表/帧生命周期代码内，**无沙盒直接可控传参的包装函数**。

### 4.2 关键转换白名单与五层 fail-closed 防护

- **转换矩阵（行=当前 FTE 类型，列=允许的 new_type）**：
  - `XNU_IOMMU = 24`（class 5，UAT 页表物理帧类型）出边**只有 `11`（`XNU_DEFAULT`）**；
  - `XNU_PAGE_TABLE = 20`、`XNU_PAGE_TABLE_SHARED = 21`、`XNU_STAGE2_PAGE_TABLE = 34` 出边也**只有 `11`**；
  - `XNU_USER_ROOT_TABLE = 18` 出边 `[11, 19]`（`19 = XNU_SHARED_ROOT_TABLE`），`XNU_SHARED_ROOT_TABLE = 19` 出边 `[11]`；
  - `XNU_DEFAULT = 11` 可转入多种类型，但仍须逐一通过下方所有检查。
- **五层防护**：
  1. **FTE 独占原子锁**：进入即对 FTE 首 u16 做 CAS `0→1` 并全程持有到函数最后才释放，同一物理帧不能并发双 retype。
  2. **按真实类型查位图**：转换位图永远以 FTE 内的实际 `type` 索引；调用者传 `current_type = 0` 只能跳过 owner_domain 一致性检查，**不能绕过转换位图**。
  3. **`retype_out` 引用计数硬拒绝**：页表类型查 `mapping_refcnt` 与 `nested_refcnt` 均为 0（`sptm_types.c:4220`），根表查 `mapping_refcnt == 0`，`XNU_IOMMU` 查 `iommu_refcnt == 0`（`:4132`）后才调 UAT 的 `uat_retype_out`（强制目标为 `11` 且 `*tsd ∈ {0,3,4,5}`）。
  4. **TSD 字段擦除**：按旧类型 `+96` 保留掩码把不保留的元数据字节清零后再进入新类型。
  5. **`retype_in` 参数白名单与固定映射属性**：`level` 限定 `0..3`，`iommu_id` 限定 `0..8`，UAT `retype_params.type` 限定在 `{0,1,4,5}`（掩码 `0x33`）；写入 `fte->type = new_type` 后更新 SPTM 地址映射（PAPT）的属性取自类型描述符表而非调用者输入。
- **与 GMMU TLBI 的先后关系**：`sptm_retype` 内的 `perform_gmmu_tlbi_if_needed` 受 DT 键 `issue-gmmu-tlbis-at-retype`（`G+128`）门控（A15 默认为 0），且该函数只处理 class 3 的 CPU 页。UAT 页表物理帧的 GMMU TLB 清理在上游 `EP3` 断表时已完成（`*ttep = 0` → `DSB OSHST` → `TLBI` → `DSB OSH`，然后才减引用释放帧）；XNU 侧释放封装 `pmap_unmark_page_as_iommu`（`0xfffffff00a345e08`）在 PVH 检查通过后以 `current_type=0x18(24), new_type=0xb(11)` 调用 retype，再将页归还普通分配器。

**审计结论**：`retype` 不存在沙盒可影响的类型混淆或重入窗口，按“静态闭合后再上机”的纪律**不上机盲试**。

## 5. 公开 SPTM 绕过生态交叉核对（为什么公开路线都不能直接用在 A15 27.0）

- **momentarius**（`github.com/staturnzz/momentarius`，2026-08-07 由 staturnz 与 TheRealClarity 披露）：代码公开的**硬件级 PPL/SPTM 绕过**，通过 GPU 物理内存访问通路（`IOMobileFramebuffer` / IOGPU 通道）临时改写受保护页的内核 PTE 指向目标物理页、写入后恢复并刷 TLB。The Apple Wiki 与 Dopamine `Info.plist` 均明确限定 **仅 A12 与 A13 SoC**；Apple Wiki 同时指出 iOS 27.0 起 SPTM 已下探覆盖到 A13（A14/A15 更早从 iOS 17 起就是 SPTM），A15 上该硬件路线不成立。Slopamine（Terminus KRW + momentarius）演示也因此只限 A12/A13，Johnny（@0xjohnny）当场声明 **A14+ 目前没有公开 SPTM 绕过**。
- **Dopamine 4.0 的 A14 iOS 18.1 PPL/SPTM 绕过**（staturnz，2026 年 12 月截图演示）：公开材料只有截图，**没有 writeup、代码或漏洞类别细节**；社区汇总预计适用 iOS 17.4–18.3.2（A14–A17/M1–M3），且已在 iOS 18.4 beta 1 修补，与 iOS 27.0 不同分支。
- **iOS 27.2 beta 3 修补的软件 SPTM 绕过**（opa334 评论其“极其邪门、难以靠 patch-diff 重建”）：确实在本分支 27.0 未修，公开仅有补丁分析（含 `SlGJNF` 与 `leinn32` 的静态 diff），没有公开可用 PoC。

## 6. 下一轮静态已定位但未闭合的新线索坐标（诚实记录为未完成）

交叉核对 `leinn32/ios-research-ext1` 的静态报告后，在**我们自己的 A15 `b3`（`24B5099f`）与 `27.0`（`24A437`）二进制**上核实到以下真实差异点（留作后续静态闭合入口，当前均**未**上机、未闭合）：
1. **T8110 DART `UNGANG_GAPF` 相关竞争**：字符串 `VIOLATION_T8110_DART_UNGANG_GAPF_RACE` 在 27.0 二进制计数为 **0**、在 b3 二进制计数为 **1**。b3 中该字符串通过指针表项 VA `0xfffffff02701f348` 引用（待查所属违规码表索引与抛出点）；27.0 中 `slice+0xbf7` 单字节 `CASAB` 无外围切片锁的样本位置在 `0xfffffff0270c0f38` 与 `0xfffffff0270c1798`（相邻状态字节 `+0xbf8`）。注意核对 DT：我们的 `d27ap` DeviceTree 有 20 个 `dart,t8110` 节点，但 `gapf`/`ungang`/`dart-clock-protection` 属性字符串计数均为 0，须先读 b3 `t8110dart_bootstrap`（`0x270cbf1c` 附近）确认这些键缺失时 `gapf-ungang` 默认是否关闭，再判断可达性。
2. **`relaxed_rw_protections` 与 `allow_pte_remap` 组合拒绝**：格式串 `"%s: dart %p (%s:%u): relaxed_rw_protections and allow_pte_remap are not supported together"` 为 b3 新增（27.0 计数 0、b3 计数 1），b3 代码引用点位于 VA **`0xfffffff0270cf5a8`**（关联 `relaxed-rw-protections` 与 `allow-pte-remap` 两个 DART 配置项）。需核实两键在 DT 缺失时的默认值以及开启时放宽了哪一层页表/写保护检查；本机 DT 未直接出现这两个键名字符串。

---

## 7. English Executive Summary

**Status.** Still **no SPTM bypass and no cross-owner physical page read/write primitive** on retail A15 (iPhone14,7) iOS 27.0 (`24A437`). All runs kept `unsafe_krw=false`, `BuildVersion=24A437`, and zero kernel panics.

**1. Clean, self-verifying pool `ctx` bind/rebind primitive.** Static reversing of the AGX kext `65540` handler (`sub_17F224`) explains two historical false leads: it returns early without creating any descriptor or calling `pool_alloc` whenever `current_event_value >= threshold` (so pre-satisfied `65540` is a 5–18 µs no-op that never binds pool contexts — invalidating earlier pre-satisfied pool-pressure negatives), and threshold `-1` builds a real descriptor but times out on the GPU event wait, causing `Channel error` restarts and `Deny submissions` blacklisting when burst via `OP_IO_BATCH`. Our clean recipe increments threshold `T` above current event value before `sel 25` and immediately signals `T` via `sel 30` after submit: 23,000+ submits with **0 `Channel error` and 0 `GPURestart`/`Deny`**, showing bimodal latency spikes characteristic of online `EP11`→`EP10` context stealing.

**2. Cross-owner boundary under verified load.** With per-round proven slow `EP10` rebind spikes (31–104/528) and re-residency baseline gates (mode-5 make-resident + GPU readback of `0xAAAA...`), 2,880 GPU compute reads from `p_uc` interleaved with 88 external GARTs mapping the same fixed GVA `X` all read `p_uc`'s own backing (0 external canary reads), and 200 interleaved GPU writes left all 88 external pages unmodified. This aligns with AGX's **generation token** mechanism (`pool_alloc` increments per-ctx epoch tokens stored at `workitem+1648`), which prevents stale work items from using a re-bound `ctx`.

**3. Residency-eviction false positive resolved.** Transient "persistent GPU reads of `0` on still-reserved GVAs with intact CPU backing" were proven to be **AGX background residency eviction** combined with the raw GVA reader's explicit bypass of Metal residency tracking — never-shared `p_uc`-only GVAs behaved identically and one `sel 11` mode 5 (make-resident) call restored 100% of original contents. Not a vulnerability.

**4. `sptm_retype` frame-type protection audit.** Decoded all 68 frame types and the 144-byte type descriptor layout (`+64/+72` allowed-new-type bitmap, `+96` TSD preservation mask, `+104` `retype_in`, `+112` `retype_out`). `XNU_IOMMU` (type 24, UAT page-table frames) and `XNU_PAGE_TABLE` (20/21) can only retype to `XNU_DEFAULT` (11). `sptm_retype` enforces an atomic per-frame FTE lock, actual-type transition bitmap, refcnt-zero `retype_out` assertions, TSD scrubbing, and whitelisted `retype_in` parameters with PAPT attributes drawn from the type table. UAT GMMU TLB invalidation happens upstream in `EP3` before frame release; XNU `pmap_unmark_page_as_iommu` then retypes `24 → 11` and frees the page. No type-confusion or user-controlled-parameter crack exists, so per discipline we did not blind-test on device.

**5. Public bypass cross-check.** `momentarius` is a public hardware PPL/SPTM bypass strictly for **A12/A13** (GPU physical path rewriting PTEs) and is used by Slopamine only on A12/A13; it does not apply to A14+/A15 (and iOS 27.0 extends SPTM even to A13). Dopamine 4.0's A14 iOS 18.1 PPL/SPTM bypass has no public writeup/code and was patched in 18.4 beta 1 (separate branch). There is **no public A14+/A15 SPTM bypass for iOS 27.0**.

**6. Queued next static leads (open, unverified).** Two b3-only string differences were confirmed directly on our A15 binaries: `VIOLATION_T8110_DART_UNGANG_GAPF_RACE` (0 in 27.0, 1 in b3; b3 string-table entry at `0xfffffff02701f348`, 27.0 unprotected `slice+0xbf7` `CASAB` sites at `0xfffffff0270c0f38` / `0xfffffff0270c1798`; `d27ap` DT has `dart,t8110` nodes but lacks `gapf`/`ungang` keys, so DT-absent defaults must be checked first) and the `relaxed_rw_protections` + `allow_pte_remap` incompatibility panic (code reference at b3 `0xfffffff0270cf5a8`). Both are offline static starting points only, not confirmed bugs.
