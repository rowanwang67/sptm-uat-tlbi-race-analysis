# `sel 25` 命令流提交 ABI、27.4 beta UAT 同步固件对照与跨命名空间 Compute 重放边界

> **先读状态声明（不夸大）**
>
> 本文是本仓库既有静态补丁报告与 A15 真机可达性报告的后续研究记录。数据来自两类来源：① Mac 本地对 iOS `27.0 (24A437)`、`27.2 beta 3 (24B5099f)`、`27.4 beta (24D5036h)` 的 SPTM、AGX `b000` 固件与 `DeviceTree.d27ap` 的 HTTP Range 小文件抽取与离线反编译对照；② 一台零售 iPhone 14（`iPhone14,7` / A15）运行 **iOS 27.0 (`24A437`)** 上、普通自签沙盒 App（无任何私有 entitlement）的用户态 IOKit 调用。
>
> **本文没有拿到 SPTM 绕过，也没有拿到跨属主物理页读写原语。** 本文提供的是：① 27.4 beta 是否保留 b3 UAT 锁修复的固件级答案；② `IOGPUDeviceUserClient` `sel 25` 命令提交的确切双层格式与错误码语义；③ 一个明确证伪的负向边界——把 Metal 的 Compute 流模板直接搬到另一个 `IOGPU` 连接上重放，虽然能通过 CPU 校验入队，但会在 GPU 执行期造成通道重启（不是内核 panic，更不是 SPTM 越权）。

---

## 1. iOS 27.4 beta (`24D5036h`) 固件对照：b3 的 UAT 锁同步被保留，MMIO 核验开关被关闭

### 1.1 样本来源与哈希（不含苹果固件二进制，仅给指纹）

样本均按 HTTP `Range` 请求从 Apple 官方 CDN 远程 IPSW 中仅抽取目标 `im4p` 条目（解压后逐项校验 CRC32），未下载整包，更未刷写任何设备。`27.4 beta (24D5036h)` IPSW 公开地址为：

`https://updates.cdn-apple.com/2026WinterSeed/7d57a0db-405f-437a-b99f-555d1368b8aa/iPhone14,7_27.4_24D5036h_Restore.ipsw`

| 文件（解 IMG4 解压后） | 字节数 | SHA-256 | 备注 |
|---|---:|---|---|
| `27.4` `sptm.macho` | 1,212,448 | `9c8f7af5b6094545117733eda4b025e1cf3a5b92d7afbf38662365f5e3eadaf9` | 大小与 `b3 (24B5099f)` 相同；`27.0` 为 1,196,064 B |
| `27.4` `DeviceTree.d27ap` | 254,948 | （解压 DTB，节点数 344） | 节点总数与 `27.0`/`b3` 相同 |
| `27.4` AGX `b000.bin` | 1,088,872 | `ec753e3596869511fbb1419f807c29e559ec2df5c67c8dd0fd21d37e0af66434` | RTKit `3514.80.4` |

SPTM 版本字符串：
- `27.0 (24A437)`：`SPTM-820.0.22|2026-08-08:13:24:32`
- `27.2b3 (24B5099f)`：`SPTM-820.80.2|2026-12-02:01:28:33`
- `27.4 beta (24D5036h)`：`SPTM-820.40.23|2026-09-27:19:59:11`

注意：不能仅凭版本号里 `820.40` 小于 `820.80` 就认为 27.4 的 SPTM 代码更旧。用同一反编译脚本（IDA Hex-Rays）对三版 SPTM 全量反编译并按函数比对后，实际关系如下。

### 1.2 `uat_sync_outer_tlb_sapt_flush` 是 5 处内联调用点（含 `sptm_retype`）

在 `27.0 (24A437)` SPTM 二进制中，`uat_sync_outer_tlb_sapt_flush`、`uat_dekkerlock_lock`、`uat_dekker_gate_lock` 这三个名称字符串**均不存在**（`uat_*` 名称共 45 个，b3 与 27.4 均为 48 个），代码引用为 0。

在 b3 和 27.4 中，`uat_sync_outer_tlb_sapt_flush` 内联在以下 **5 个函数**中（与仓库 `static_model/UAT_STATIC_MODEL_COMPLETE_27_0.md` 中“4 个 UAT 端点 + 非 UAT `RETYPE`”的口径一致，这里补充第 5 处 `RETYPE` 内部同步块的精确默认开关状态）：

| # | SPTM 函数（由内部断言/日志字符串确认） | b3 VA / 大小 | 27.4 VA / 大小 | 是否默认生效 |
|---|---|---|---|---|
| 1 | `sptm_uat_remove_ctx_id`（EP11） | `0xfffffff0270abc74` / `0x5b0` | 同地址同大小 | 是 |
| 2 | `sptm_uat_unmap_continue`（EP9） | `0xfffffff0270ac7b8` / `0x418` | 同地址同大小 | 是 |
| 3 | `sptm_uat_prepare_fw_unmap_continue`（EP7） | `0xfffffff0270ad8f0` / `0x4a4` | 同地址同大小 | 是 |
| 4 | `sptm_uat_unmap_table`（EP3） | `0xfffffff0270aea24` / `0x4a0` | 同地址同大小 | 是 |
| 5 | **`sptm_retype` 内 `perform_gmmu_tlbi_if_needed`** | `0xfffffff0270e96f8` / `0xc24` | `0xfffffff0270ea138` / `0xc24` | **否（默认关）** |

- 第 5 处由 DT 属性 `issue-gmmu-tlbis-at-retype` 控制，写入 `uat_instance + 128` 字节；缺失时默认 `0`。该属性在 `27.0`、`b3`、`27.4h` 三份 DT 中**均未出现**，因此 `sptm_retype` 内的这段 `TLBI ALLE1OS` + 同步块在线上默认配置下不执行（含断言 `"Only CPU pages may need a GMMU TLBI on retype"`）。
- 将抹除地址标签后的伪代码做归一化比较，27.4 的上述 6 个函数（5 个调用点 + `uat_dekker_gate_lock` 辅助函数 `0x...b0eb8`）与 b3 **语义完全一致**（仅外部 `BL` 目标地址随整体偏移变化）。`uat_bootstrap_parse_dt`（`0xfffffff0270afb68`，大小 `0x1200`）也仅存在等价的 Hex-Rays 指针强转显示差异。

### 1.3 27.4 的 DeviceTree 关掉了什么

全树 344 节点对照 `/arm-io/sgx`：
- `27.0 → b3`：GPU/SPTM 相关属性改动恰好只有 `verify-gmmu-tlbis-at-sync=1`、`gmmu-tlbi-verification-reg=0x204017038`、`gmmu-tlbi-verification-bit=16` 三个新增项（`agx-address-space-mgmt-mode=1` 不变）。
- `b3 → 27.4h`：这三个属性**被移除**，其余 `/arm-io/sgx` 属性与 `27.0` 无差异。

反编译 `uat_bootstrap_parse_dt` 与 5 个调用点可确认精确语义：
- 属性缺失时 `uat_instance + 129` 被写为 `0`（`G+129`）。
- `G+129` 的检查发生在 **Dekker 锁已经获取、CPU `TLBI` 与锁内 `DSB SY` 已经执行之后**；`G+129 == 0` 只是跳过随后对 GMMU MMIO `0x204017038` bit16 忙位的 DAIF 屏蔽轮询核验与超时 `Failed to verify TLBI` panic，随后正常释放锁。
- 因此 **27.4 beta 真机上，b3 的 H 页 Dekker 锁互斥 + CPU TLB 失效 + `dsb sy` 强屏障依然启用**，被关掉的只是附加的硬件完成位轮询核验。这进一步说明 `27.0` 在 EP3/7/9/11 缺少 H 页 Dekker 互斥这一差异是苹果持续保留修复的并发面，而不是短期实验分支噪音。

### 1.4 AGX `b000` 固件侧

`b000` 大小三版完全相同（1,088,872 B），UAT `flush_request` / H 锁相关字符串无增减。RTKit 版本与编译时间：
- `27.0`：`RTKit_release-3514.0.15.release`
- `b3`：`RTKit_armv8_lightning_Oz_flto_pac-3514.40.18.release`（`Sep 27 2026 20:38:56`）
- `27.4h`：`RTKit_armv8_lightning_Oz_flto_pac-3514.80.4.release`（`Dec 11 2026 18:34:59`）

`27.4h` 相比 b3 唯一新增的实质报错字符串是 `"!!! Error: GPU did not reach forced idle within %ums of the sleep request"`，指向 GPU 睡眠流程中的强制 idle 超时检查。

---

## 2. `sel 25`（`IOGPUDeviceUserClient::s_submit_command_buffers`）提交 ABI 精确闭环

以下函数地址均为 `iPhone14,7` `24A437` kernelcache 静态 VA（`IOGPUFamily` 或 `AGXG14P`）。队列实际 vtable 起点通过构造函数写入确认（AGX 队列表 `0xfffffff007c87bb0`，IOGPUFamily 基表 `0xfffffff007fe17e0`）。

### 2.1 返回标量 `o0` 就是内核 `queue+1312` 错误码

- `s_submit_command_buffers`（`0xfffffff00990b4fc`）检查 `scIn`：64 位槽 `sc[0]` = 队列 ID，`sc[2]` = 每条参数结构体大小（须等于设备配置 `cmdBufArgSize` = 64），`sc[3]` = 条目数量（常见为 1）；`structureInputSize` 须等于 `数量 × 64`。
- 随后调 `sub_FFFFFFF00993A1B4`，把返回的 `uint32_t` 写入输出标量 `outSc[0]`。而 `sub_993A1B4` 的末尾明确是 `*out_err = queue->error_1312`（伪代码 `*a5 = *(_DWORD *)(a1 + 1312)`）。
- 常用取值：
  - `0`：流处理与内部入队路径未设置错误码（**不等于 GPU 执行期不 fault**，见第 3 节）。
  - `8`：shmem 内核映射失败（`kernelCommandBufferShmem` / `segmentListShmem` map fail）。
  - `9`：按命名空间 ID 查找 shmem 失败（`invalid segment shmem`）或段对象构造失败。
  - `10`：段/流长度越界、`command_size` 非法或遇到不允许的 `command_id`。
  - `16`：Compute 描述符校验器内部检查（`sub_188CF0`）返回失败。
- 另外 `sel 25` 外层 `IOConnectCallMethod` 的 `kr` 也可能非零：若连接队列未完成 `sel 14` + `sel 24` 关联导致 `queue+1064` 或 `queue+1160` 为空，`sub_993A1B4` 会在进入循环前直接返回默认常量 `3758097084`（`0xe00002bc`）。实测 `kr` 的负数值 `-536870212` 即该常量（有符号 32 位解释）。

### 2.2 准备序列（普通 `clientType=1` 裸连接已验证）

1. `sel 6`（创建队列）：`structureInputSize = 0x410`、`structureOutputSize = 16`、`scalarInputCount = 0`、`scalarOutputCount = 0`。注意输出长度必须精确为 16，`sOut` 传非 0 也会报 `0xe00002c2`。16B 输出为 `{ u64 qid; u64 user_side_ptr; }`（后者每次建队列递增 4，是用户态侧结构指针，不是窗口 VA）。
2. `sel 14`：`scIn = {64, 16}`（2 个标量输入），`outSz = 16`；从返回结构体 `+8` 读 32 位 `nqid`。
3. `sel 24`：`scIn = {qid, nqid}`（把通知队列与命令队列关联）。**漏做 `sel 24` 会导致后续 `sel 25` 返回 `0xe00002bc`**。
4. `sel 12`（共享内存）：`scIn = {size, type}`，返回 16B `{ u64 cpu_addr; u32 sid @ +12 }`。实测 `type = 0` 与 `type = 1` 的返回 CPU 地址可由用户态直接读写；多次分配要检查 `sid` 去重（不同参数可能返回同一 `sid`）。`sel 12` 每次分配须确认拿到两个**不同 `sid`** 的 shmem。

### 2.3 64B `item` 与外层 S2 的两种块类型

`item`（64B）开头三个 32 位命名空间 ID：
- `item+0`：`kernelCommand` shmem SID（下文简称 `S1` shmem）。
- `item+4`：`segmentList` / 外层描述 shmem SID（下文简称 `S2` shmem）。
- `item+8`：可选 sideband shmem SID（可传 0）。

`submitCommandBuffer`（IOGPUFamily `0xfffffff00993ce08`）从 `S2` shmem 读取字节序列，按块循环（`S2` 第 0 个 qword 被记入队列 trace 字段）。设 `ctrl = u32(S2 + block_off + 12)`：

- **`ctrl = 0xC0000001`（kind-1，`bit31=1` 执行本块后结束循环）**：
  - `block+8` u32 = 偏移对数量 `n`；`block+16` 起每 8B 一对 `(start_off, end_off)`（32 位无符号整数，区间须在 `item+0` shmem 大小内且 `start <= end`）。
  - 对每个区间调用 `queue->vt+200`（`processKernelCommands` 循环 `0xfffffff00993cce0`），直接把 `S1_shmem[start_off .. end_off)` 当作 `sIOGPUKernelCommand` 数组逐条解析（`+0` u32 `command_id`，`+4` u32 `command_size` 须 ≥8、4B 对齐、步进不越过 `end`），每条交给 `queue->vt+208`（AGX `0xfffffff008184030`）。
  - 实测 `command_id = 65540`（24B）在此路径返回 `kr=0, o0=0`，并在全新连接首次提交时触发 `IOUAT` `EP10`（日志 `Setting CTXID ...`）。
  - 若在此路径放入 `u32(S1+0) == 0x10000` 的 Compute 流块，会被当作内核命令处理，返回 `o0=10`。

- **kind-0 块（`bit30=0`，例如 `ctrl = 0x80000010`）**：
  - 计算上 `bit30=0` 使 `v29=0` 进入 kind-0 分支，`v28 = ctrl & 0x3fffffff` 为块字节长度（须 ≥16 且不超过 S2 剩余长度）；`bit31=1` 保证处理完本块即退出。
  - 该块内容同时被 `queue->vt+168`（`IOGPUCommandQueue::processCommandBuffer`，`0xfffffff00993ac8c`）解释为一个 **segmentList**：`S2+8` u32 = 条目数 `n_seg`；条目从 **`S2+16`** 起，每条长度 = **`32 + 64 * u32(entry+28)` 字节**（要求 `u32(entry+28) >> 26 == 0`）。
  - 基础 32B 条目关键偏移：
    - `entry+8` u32：`kernelCommandStart`（`item+0` shmem 内的起始字节偏移）。
    - `entry+12` u32：`kernelCommandEnd`（`item+0` shmem 内的结束字节偏移，须满足 `item+0` shmem 大小 ≥ `end`）。
    - `entry+16` u32：sideband 偏移；当 `item+8`（sideband shmem）为 0 时**必须为 0**，否则报 `o0=10`。
    - `entry+0` qword、其余尾部字段全 0 实测可通过解析。
  - 随后内核为每个条目创建 `IOGPUSegmentResourceList` 段对象并进入 `processSegmentKernelCommands`（`0xfffffff00993aadc`），对每个子块调用 `queue->vt+160` = AGX `0xfffffff008184cc0`。
  - **两条下游分支**：
    - 子块首 u32 **≠ `0x10000`**：转发给段内核命令处理 `0xfffffff00993a938`，它**只接受 `command_id` 为 `0`（DebugLog）和 `1`（CollectTimeStamp）**。若传入 `65540`，会打印内核 `<Fault>` 日志 `Invalid eIOGPUKernelCommands enum (command_id=65540 command_size=16bytes)` 并置 `o0=10`（日志中的 `16bytes` 是 `end - start - 8` 的载荷长度，不是头部字段被读错）。
    - 子块首 u32 **== `0x10000`**：进入 AGX 共享流描述符校验（376B 解析器对象）。对 Compute（`S1+4` 总长 `0x360`=864，`S1+164` 正文长 `624`，`S1+168` `work_type=3`），调用 `sub_FFFFFFF0081907C4` 解析 624B 描述符正文（正文起点为 `S1 + 200`）并进入 `sub_FFFFFFF008185F78` / `sub_FFFFFFF008187AE8` 校验与构造。

### 2.4 `sel 8` 固定 GVA 资源参数与对齐约束

- `inStruct` 256B（`0x100`）：`+0` u32 `resType = 0`；固定 GVA 写在 `+32`（u64）与 `+40`（u64 长度），分配大小写在 `+72`（u64）。
- 输出 4096B 中：`out+0` qword = 实际 GVA，`out+8` qword = CPU 可访问别名虚拟地址，`out+36` u32 = 资源 ID `rid`。随后 `sel 11`（`scIn={rid, 5}`）完成 `doMap`（日志确认 `options: 0x308`），`sel 11`（`{rid, 4}`）+ `sel 9`（`{rid}`）做卸载与删除。
- 实测固定 GVA 的**对齐要求是 32KB（`0x8000`）**：请求 `0x150013c000`（只满足 16KB 对齐）返回 `kr=0xe00002bc`；改用 32KB 对齐地址 `0x1500138000` 并设 `size=0x8000` 后 `kr=0`、返回 GVA 精确相等，CPU 别名可写。因此克隆两段相邻 16KB 页时，应按 32KB 块整体映射。

---

## 3. 已证伪的负向边界：跨 `IOGPU` 连接原样重放 Metal Compute S1

在自建 `ci` 连接（`io_open("AGXAccelerator", 1)`）的队列上，使用 kind-0 segmentList 提交一份在 Metal 自有队列上由真实计算任务（`uat_raw_rw` 读写测试内核）产生的 Compute S1（864B，`wt=3`）：

- **CPU 侧结果**：`sel 25` 返回 **`kr=0, o0=0`**。即该 Compute 描述符成功通过了 `ci` 连接上的共享流校验器、资源列表构造和内部入队路径。这证明上述 kind-0 segmentList ABI 确实是驱动 `0x10000` Compute 流的正确通道。
- **GPU 侧结果**：GPU 执行该工作项后立即触发 `IOGPUScheduler` 通道重启：syslog 依次记录 `GPURestartSignaled` → `GPURestartEnqueued` → `GPURestartDequeued` → `GPURestartBegin` → `GPURestartEnd`（同一 `stampIdx`，整个过程约 **1.7 ms** 自动恢复）。
- **设备与系统安全状态**：这是 **GPU 通道级重启，不是内核 panic**。测试前后 `BuildVersion` 均为 `24A437`，App 进程未退出，无任何 `panic-full` 报告，目标物理页也没有发生任何写入污染。
- **根因分析**：Compute 描述符内部引用的管线状态与绑定资源是以 `IOGPU` 连接私有的**命名空间资源 ID**（小整数）表示的。Metal 的 S1 模板里的 ID 对应 Metal 自有连接（`p_uc`）命名空间中的管线/缓冲对象；换到新建的 `ci` 连接后，这些整数 ID 与 `ci` 命名空间里我们自己的 shmem / 缓冲资源 ID（同样从 1、2 开始递增）发生**跨命名空间撞号**，GPU 因而把错误类型的内核对象当作计算管线/资源使用，执行期 fault。
- **参数传递补充**：该测试内核的目标地址参数（`{u64 addr; u32 val; u32 n; u32 mode}`，`setBytes` 传给 `buffer(0)`）**不在 S1 的 864B 流块内联**。用两组相差 `0x1000` 的目标地址做差分，抓到的 S1 快照只有 1 字节序列号差异；即使把命令用事件栅栏停在在飞状态，S1 内嵌 GVA 指向的页面里也没有直接的 `{addr, val, n, mode}` 结构。参数由 Metal 驱动写入内部参数缓冲/参数表，并在命令完成后回收。

**结论与纪律**：在未能在目标连接命名空间内构建合法、类型匹配的管线与绑定资源闭包之前，不能把 Metal 的 Compute S1 直接搬到其它连接队列上盲放。由此产生的 GPU 通道重启属于**测试自身构造错误引发的资源故障**，既非 SPTM/UAT 状态机异常，更非跨属主访问原语。

---

## 4. 对本课题后续方向的约束意义

1. `27.0` 的 SPTM 确实缺少 b3/27.4 已常态化启用的 H-Dekker 互斥与 `dsb sy` 端点同步，这个跨域互斥缺口在固件侧证据非常扎实。
2. 要在“池 `ctx`（1–63）ASID”下产生可信的 GPU 硬件走表访存，不能只靠普通 `sel 8` 卸载/重映射频率，也不能靠跨命名空间盲放 Compute 模板；需要先离线闭合 **Compute 描述符命名空间资源绑定（`sub_187AE8` 中的资源 ID 解析路径）**，或在已验证不会 fault 的 GPU 访存载体上确认其实际运行 `context_id`。
3. 所有跨属主结论仍只认“不同属主的物理页金丝雀内容被污染/读写”这一硬件级判据；工具自伤、GPU 通道重启、纯 SPTM 断言 panic 一律不计入漏洞证据。


---

## 5. English Executive Summary

- **27.4 beta (`24D5036h`) cross-check (HTTP Range small-file extraction only, offline analysis):** extracted `sptm.macho` (SHA-256 `9c8f7af5b6094545117733eda4b025e1cf3a5b92d7afbf38662365f5e3eadaf9`, 1,212,448 bytes), `DeviceTree.d27ap`, and AGX `b000`. Normalized Hex-Rays pseudocode comparison shows 27.4 beta compiles the **exact same `uat_sync_outer_tlb_sapt_flush` code** as 27.2 beta 3 at **five inline sites**: `sptm_uat_remove_ctx_id` (EP11), `sptm_uat_unmap_continue` (EP9), `sptm_uat_prepare_fw_unmap_continue` (EP7), `sptm_uat_unmap_table` (EP3), plus `sptm_retype` (`perform_gmmu_tlbi_if_needed`), alongside `uat_dekker_gate_lock`. The fifth site (`sptm_retype`) is gated by `issue-gmmu-tlbis-at-retype` (`uat_instance+128`), which is **absent (default 0) in all three DeviceTrees**, so that retype block does not run by default. In iOS `27.0 (24A437)` SPTM, none of these sync strings or code paths exist.
- **What 27.4 beta turns off vs keeps on:** across all 344 DeviceTree nodes, 27.4 removes `verify-gmmu-tlbis-at-sync`, `gmmu-tlbi-verification-reg`, and `gmmu-tlbi-verification-bit` from `/arm-io/sgx` (`uat_instance+129 = 0`). Decompilation confirms `+129` is checked **inside the Dekker lock critical section after CPU `TLBI` and `DSB SY`** and gates **only** the GMMU MMIO `0x17038` bit16 polling check (`"Failed to verify TLBI"`). Thus 27.4 beta keeps the H-page Dekker lock mutual exclusion + CPU TLBI + `dsb sy` active at runtime while skipping the extra MMIO verification spin. AGX `b000` in 27.4h is RTKit `3514.80.4` (built `Dec 11 2026`) and adds only a GPU sleep forced-idle timeout error string.
- **`sel 25` submission ABI and `o0` semantics (`24A437` `IOGPUFamily`/`AGXG14P`):** `outSc[0]` (`o0`) is a copy of internal `queue+1312` (`sub_FFFFFFF00993A1B4` writes `*a5 = *(a1+1312)`), so `kr==0` alone is insufficient. A fresh `clientType=1` queue needs exact `sel 6` (`inSz=0x410`, `outSz=16`, `sOut=0`), `sel 14 {64,16}`, and `sel 24 {qid, nqid}` attach (omitting `sel 24` yields `kr=0xe00002bc` on `sel 25`). `sel 8` fixed GVA (`inb+32` GVA, `inb+40` length, `inb+72` alloc size) requires **32KB (`0x8000`) alignment** (misaligned requests return `0xe00002bc`). Outer S2 `kind-1` (`ctrl=0xC0000001`) drives `processKernelCommands` over `item+0` shmem (kernel commands such as `65540` return `o0=0` and trigger `EP10`), whereas Compute streams (`u32==0x10000`, `wt=3`, `sl=624`) must go through **`kind-0` (`ctrl=0x80000010`) + 32B segmentList entries at `S2+16`** (`entry+8` start offset, `entry+12` end offset, `entry+16` sideband offset = 0 when `item+8==0`, `entry+28` extra count = 0) to reach AGX `0x8184CC0`. Non-`0x10000` sub-blocks on this segment path only accept segment kernel commands `0`/`1`.
- **Negative / self-harm boundary (not a bypass):** a real Metal Compute S1 submitted via kind-0 segmentList on a custom `io_open` queue passed CPU stream validation and namespace binding (`kr=0, o0=0`), but executing on the GPU caused a **GPU channel restart** (`GPURestartSignaled` → `GPURestartEnd`, ~1.7 ms auto-recovery, zero kernel panic, `BuildVersion=24A437` unchanged, zero target-page writes). Root cause: the descriptor embeds Metal `p_uc`-namespace pipeline/binding resource IDs that collide with wrong-type objects in the new connection's namespace. `setBytes` compute parameters (`{addr, val, n, mode}`) are not inline in S1. Cross-namespace blind Compute S1 replay is therefore an invalid oracle and should not be repeated without a valid pipeline-resource closure in the target namespace. **Still no working SPTM bypass or cross-owner primitive.**
