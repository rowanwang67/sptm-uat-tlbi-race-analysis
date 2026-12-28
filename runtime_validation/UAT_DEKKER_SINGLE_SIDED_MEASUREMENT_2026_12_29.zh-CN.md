# iOS 27.0 (24A437) UAT 单边 H-Dekker 微秒级实测、XNU 零改动差集与卸载 ABI 勘误

> **日期**：2026-12-29  
> **设备/版本**：iPhone 14（`iPhone14,7` / A15 / T8110 / `d27ap`），零售 iOS 27.0 `24A437`，UAT Private Mode（`agx-address-space-mgmt-mode = 1`）。  
> **状态声明（必读）**：本文**不是 SPTM 绕过，也未拿到跨属主物理页读写或提权原语**。所有跨属主实验在严格基线硬闸门下均未观察到跨属主数据混入（`cross-owner contamination = 0`）。本文的增量是：① 静态证明 b3 的 UAT 修复**完全没有改 XNU `IOUAT`/`pmap_iommu` 与 AGX `AGXSecureGart` 代码**，把补丁面收敛到 SPTM ↔ 固件交界；② 用只读微秒级采样在真机直接确认 27.0 单边 H-Dekker 行为及其为何不触发窗口槽竞争；③ 给出若干经机器码和 GPU 实读纠正的 `IOGPUDeviceUserClient` ABI 勘误与可控延迟卸载提交工具底座，避免后续研究重复踩假阴性/假阳性坑。  
> **隐私与脱敏**：本文及配套证据 JSON **不包含**设备 UDID、KASLR slide、运行期 H 页/内核堆虚拟地址或原始未脱敏日志；仅列出与仓库既有文档一致的静态未滑移符号地址。  
> **配套校验**：[`evidence_uat_dekker_xnu_diff.json`](./evidence_uat_dekker_xnu_diff.json) 与纯 Python 标准库脚本 [`verify_uat_dekker_xnu_diff.py`](./verify_uat_dekker_xnu_diff.py)（直接运行校验证据 **50/50 PASS**；`--self-test` 额外验证能拒绝篡改样本，**通过**）。

---

## 1. 静态差集证明：b3 未改 XNU `IOUAT`/`pmap_iommu` 与 AGX `secure_mmu` 代码

此前公开分析（含本仓库早期文档）主要对比了 SPTM 与固件。为了确认 b3 是否同时修改了 XNU 侧的卸载排队/提交锁域或 AGX `AGXSecureGart` 卸载窗口，我们用同一版 IDA 无头流程反编译了 27.0 与 b3（27.2 beta 3）的 `kernel` 与 `AGXG14P` kext，并对核心 UAT 函数做大小比对与地址/行号归一化伪代码比对：

| 函数 | 27.0 静态地址 | b3 静态地址 | 27.0 / b3 字节大小 | 归一化伪代码 |
|---|---|---|---|---|
| `IOUAT::prepareFWUnmap` | `0xfffffff00a9ae574` | `0xfffffff00aa05a20` | 404 / 404 | 100% 相同 |
| `IOUAT::commitUnmaps` | `0xfffffff00a9acb50` | `0xfffffff00aa03ffc` | 1064 / 1064 | 100% 相同 |
| `IOUAT::queueUnmap` | `0xfffffff00a9ae2b0` | `0xfffffff00aa0575c` | 436 / 436 | 100% 相同 |
| `IOUAT::setClientContextID` | `0xfffffff00a9ada3c` | `0xfffffff00aa04ee8` | 320 / 320 | 100% 相同 |
| `IOUAT::removeClientContextID` | `0xfffffff00a9adb7c` | `0xfffffff00aa05028` | 264 / 264 | 100% 相同 |
| `IOUAT::doUnmap` | `0xfffffff00a9ae1c0` | `0xfffffff00aa0566c` | 240 / 240 | 100% 相同 |
| `pmap_iommu_ioctl`（含 `48864/48865/48870` 分发） | `0xfffffff00a3663ac` | `0xfffffff00a3b52f4` | 3200 / 3200 | 100% 相同 |
| `pmap_iommu_unmap` | `0xfffffff00a367180` | `0xfffffff00a3b60c8` | 1076 / 1076 | 100% 相同 |

- 引用 `IOUnifiedAddressTranslator.cpp` 的其余 14 个函数以及 `agxk_secure_mmu.cpp` 的 10 个函数（含 `unmapFromThisGart` 1820B、`unmapWithAddress` 1088B、`registerContextID` 332B）在 b3 中字节大小与源行号字符串也全部保持一致。
- **推论**：b3 针对 UAT 的全部功能性修复集中在 **SPTM（`ep3`/`ep7`/`ep9`/`ep11` 处 TLBI 后的 H-Dekker 同步 + GMMU `0x204017038` bit16 核验，外加默认关闭的 `retype` 分支）+ GPU 固件（`flush_request`/`idle`/`wake` 去掉旧单边 Dekker 收尾）+ DeviceTree 属性开关**。XNU 的卸载排队与上下文 ID 生命周期逻辑本身不是被修补的代码。

## 2. 27.0 单边 H-Dekker 锁的微秒级只读硬件实证

### 2.1 安全的观测方法

- 全程 `unsafe_krw = false`：读取被白名单硬限制在 H 交接页 `[hp, hp + 0x800)` 内（实测读非 H 内核地址 `OP_KREAD` 被 `safe-krw guard` 拒绝）；Socket-mbuf 载体在停 ANE 后仅用 `MSG_PEEK | MSG_DONTWAIT` 纯读（每次最多 8B，1 个 `recv` 系统调用），不消费 socket 数据。
- 为避免官方启动路径里的长重试与长 quiesce 引发前台超时，使用单次快开载体 + 官方 `closeA15HostSessionWithError` 清理。每次观测结束均在 `try/finally` 中立即恢复 socket 队列并验证 `active_after=0`，全程无 `sbflush`、无 panic。
- 需要内核侧归因时，仅使用沙盒白名单内允许的 1 字节 IOUAT 调试掩码写（`0xfffffff00ad97610 + slide`），用后立刻恢复 `0` 并确认日志停止。
- H 页相关字段精确偏移（与 `EP7`/`EP9`/`EP11` 反编译一致）：
  - `H+16`（`0x10`）：`flag[0]`（CPU/SPTM 方 Dekker 标志，27.0 SPTM 不写）；
  - `H+17`（`0x11`）：`flag[1]`（固件 `lock_fw` 标志）；
  - `H+20`（`0x14`）：Dekker `turn`（u32）；
  - `H+24`（`0x18`）：固件活跃上下文镜像 `active_ctx`（u32）；
  - `H + 32 + 24*ctx`：65 个 `flush[ctx]` 槽（`+0` u32 `flush_state`，`+8` `start`，`+16` `size`；`flush[64]` 位于 `0x620`）；
  - `H+1592`（`0x638`）：`powered_off`。

### 2.2 采样性能与核心观测数据

纯 C 循环直接调用底层载体读、零 ObjC 临时对象分配、栈缓冲接收，实测：

- 单读 `hp+0x10` 8B（**每次仅 1 个 `recv`**）模式：**0.372–0.53 µs/样本**（每秒约 200–270 万次采样）；
- 同时读 `hp+0x10` 16B（锁/turn/active_ctx）与 `hp+0x620` 32B（`flush[64]` 槽 + `powered_off`）模式：**2.41–2.83 µs/样本**。

在自有普通 `IOServiceOpen`（`AGXAccelerator`，`clientType=1`）连接上通过两条持久 TCP 中的一条发多连接 `OP_IO_BATCH` 并发执行 **`sel 6` 建队列 / `sel 7` 删队列**（记作 `q_churn`），另一条跑上述纯 C H 页采样：

| 指标（2.5s 窗口） | 持续 `q_churn` 组 | 含 15ms 暂停脉冲的 `q_churn` 组 |
|---|---|---|
| 样本总数 `n` | 884,032 | 1,039,360 |
| 平均采样间隔 | 2.83 µs | 2.41 µs |
| 固件锁 `H[17]` 非零样本数 `fw_hi` | 25,581 | 15,956 |
| 固件锁上升沿次数（获锁次数） | **21,547**（约 8,600 次/秒） | **13,572** |
| 固件锁直方图 `[0,1,2,3,≥4]` | `[858451, 25581, 0, 0, 0]` | `[1023404, 15956, 0, 0, 0]` |
| SPTM 侧 `H[16]` 非零次数 `ap_hi` | **0** | **0** |
| `flush[64]` 非零样本 `st64_nz` | 136,388 | 92,267 |
| `flush[64]` 状态直方图 `[0,1,2,3,≥4]` | `[747644, 125812, 10576, 0, 0]` | `[947093, 84020, 8247, 0, 0]` |
| **`lock_fw=1` 且 `flush[64]` 非零重叠样本** | **25,189**（占固件持锁样本 ~98.5%） | **15,913** |
| `powered_off`（`0x638`）非零次数 | **0** | **0** |
| `H+24`（`active_ctx`）范围 | 恒 `0xffffffff`（`-1`） | 恒 `0xffffffff`（`-1`） |

补充与交叉验证：
- 在超过 **2,000 万次**各类负载采样（含普通 Metal 队列/blit/buffer 建删、纯锁 0.37µs 采样等）中，`H[16]` **从未被置 1**（出现值掩码 `ap_or = 0`），固件 `H[17]` 出现值掩码恒为 `1`；`turn`（`H+20`）恒 0。
- 用 IOUAT 调试字节对同一 `q_churn` 做 1.2s 独立归因（syslog 统计）：
  - **`prepareFWUnmap`（`EP7`）调用 6,073 次**，`queueUnmap` 12,286 次，`commitUnmaps` 入口 30,313 次；
  - 对应虚拟地址为窗口 `0xFFFFFFA0C04A0000` 等（`options=0x3` Set A）、`0xFFFFFFA000008000`（`options=0xB` Set B，`bit39=1` 但低于 `0xFFFFFFA0C0...` 预刷窗口，因此跳过 `prepareFWUnmap`）以及普通用户 GVA `0x15...`（`options=0x308`）；
  - `setClientContextID`/`removeClientContextID`（`EP10`/`EP11`）调用数为 **0**。
- 事件时间戳环在微秒级完整记录到健康状态机闭环：`ep7` 写 `state=1` → 固件拉高 `lock_fw` 消费并写 `state=2`（锁内采样到 `lock_fw=1, st=2`）→ 固件释放 `lock_fw` → `ep9` phase 3 清 `state=0`。
- **结论**：27.0 单边 H-Dekker 结构在硬件上成立，但窗口 `ctx=64` 的 `flush[64]` 发布—固件消费—SPTM 清槽时序在 `q_churn` 高压下完全自洽，**0 次 `3460`/`2729` 断言，0 GPU 重启，0 内核 panic**。

## 3. 为什么窗口 `ctx=64` 上用户态双 `EP7` 撞不进固件临界区（锁链机器码核实）

对 `AGXSecureGart::unmapWithAddress`（`0x81f16e0`）与 `unmapFromThisGart`（`0x81efeac`）的调用序列做了 GOT chained fixup 解码，确认：

1. `qword_ADE3B38[ctx]` 前后配对的两个 helper 解析到内核 `0xfffffff00a1ea000` / `0xfffffff00a1eab38`，即对 `lock+8` 做 CAS owner-tid 操作的 **`IOLock` 互斥锁加锁/解锁函数**，并非引用计数。
2. 两个入口都在整个 `prepareFWUnmap` → `insertNewMappingEntry` → `blockForRingEmpty` → `doUnmap` 期间**持续持有**全局 `accel+72296`、`accel+69632+2672` 互斥锁，以及与上下文绑定的 `qword_ADE3B38[64]` 锁；`IOUAT::prepareFWUnmap` 内部还取 `IOUAT+40` 锁，`pmap_iommu_ioctl` 的 `48870` 另有实例自旋锁保护。
3. 同时，窗口 `ctx=64` 的三个索引天然对齐：XNU 加锁下标是 `64`（`bit39=1` 强制 `v20=64`）、写入固件环的 `ctx_id` 是 `64`、SPTM `ep7`/`ep9` 内读写的 `state->context_id` 也是 `64`（`flush[64]` 被写 1，而 `EP7` 的 `0xDEAD` 分支要求 `powered_off&1` 或 `(state->byte0 & 5)!=0 && active_ctx != ctx`，实测 `powered_off=0` 且该分支 0 次触发，`dead` 计数为 0）。

因此，**用户态经这两个窗口卸载入口不可能让第二个 SPTM `EP7` 写者在固件持有 `lock_fw` 的临界区里改写同一个 `flush[64]`**——XNU 互斥锁已经把同槽 SPTM 写者串行化了。b3 给 `EP3/7/9/11` 加 H-Dekker 的真正对手方不是另一个用户线程的窗口 `EP7`，而是**不读这些 XNU 锁的固件 `idle`/`wake`（`_rtk_mmu_region_disable(0)` / `_set_shared_region`）与 `flush_request`**。而本机 `powered_off` 在强压与暂停组合下始终为 0，与既有“电源态/`active_ctx` 运行期不翻转”的静态结论一致。

另外核实 SPTM `issue_tlbi_by_addr`（`0x270ac080`）分发表与 `ep3`/`ep7`/`ep9` 机器码：
- 表项函数全部为 ARM `tlbi vae1os` / `vale1os` / `vaae1os` / `vaale1os`（将 `state->context_id` 放入 bits 48..63 的 ASID 域）；当 `state->context_id == 0xFFFF` 时该函数直接跳过、不发任何 `tlbi`。
- `EP3`/`EP7`/`EP9` 在 TLBI 后使用的屏障为 **`DSB OSH`**（outer-shareable），`EP9` phase 3 清槽前后有 `DMB OSH`。

## 4. `IOGPUDeviceUserClient` 与卸载路径工具 ABI 勘误（消除假阴性）

这些结论均由 kext 反编译与 GPU compute 实读双重验证，纠正了包括本仓库早期脚本在内的错误假设。

### 4.1 `sel 11` 是 `set_resource_purgeable`，模式 4 根本**不卸载** GVA

`sel 11`（`IOGPUDeviceUserClient` 表 `0xfffffff00990b320`）调用 `IOGPUDevice::set_resource_purgeable`（`0x9929c98`）：

- **模式 `1/2/3/4`**：调用 `setPurgeableState(mode)` 仅改变资源的可清除状态，**不拆 GMMU 页表项**。实测固定 GVA 经模式 5 映射并让 GPU 读到魔数后，执行模式 4，GPU compute 内核**依然原样读出魔数**（映射未动）。
- **模式 `5`**：走 make-resident 分支，把固定 GVA 资源真正映射进 GPU 可读 GART（`kr=0` 后 GPU compute 读到 CPU 写入的魔数；模式 1 后 GPU 读为 0）。

> **勘误影响**：历史上把 `sel 11 {rid, 4}` 当作“卸载固定 GVA 映射”并据其 `14µs` 耗时统计卸载频率的测试（包括早期 `sparse_map_test` 类脚本），**实际上只做了 purgeable 状态切换，没有卸载 GVA**；这类测试得到的“卸载后无异常”属于未真正卸载的假阴性，不能用来否定卸载路径假说。

### 4.2 `sel 9` 删除资源只是延迟入队卸载；单发模式 5 可精确引爆 `commitUnmaps`

对固定 GVA 资源（模式 5 映射）删除：

- 调用 `sel 9 {rid}`（`kr=0`）后，在 `+0ms / +1ms / +10ms / +100ms / +500ms` 各时刻用 GPU compute 读取该 GVA，**全部仍读回原魔数**——`sel 9` 将卸载排入延迟队列，GMMU PTE 尚未拆除。
- 随后执行**单发一次**下列任一动作即可触发 `commitUnmaps` 提交排队卸载：
  - `sel 11 {new_rid, 5}`（对新资源做 mode 5 make-resident）；
  - 或一次 `sel 6`/`sel 7` 建删队列。
- 实测排入 6 条卸载后 `after_sel9_still_mapped = 6/6`，触发上述单发动作后 `after_trigger_still_mapped = 0/6`（GPU 实读全部归 `0`）。而单纯 `sel 8` 新建资源不触发提交（仍 `6/6` 活着）。

这提供了一个**可控的“排队未提交 → 单点统一提交”延迟卸载原语**，允许在卸载仍保持激活的状态下布设工作负载，再微秒级控制统一提交时刻，避免了慢速循环交错导致的伪重叠。

### 4.3 其它两条防假阴性/假阳性边界

1. **`cmd 16`+`cmd 18` 在裸非 Metal 连接上的 `o0=0` 假成功**：在普通 `io_open("AGXAccelerator", 1)` 连接（非 Metal `p_uc`）上建资源、队列、shmem 与共享事件并提交 2,000 次 `cmd 16`+`cmd 18`，返回 `kr=0` 且 `o0=0`，但开启 IOUAT 调试日志后统计 `doUnmap`/`queueUnmap`/`commitUnmaps`/`doMap` **全部为 0**。`o0` 只是队列同步阶段错误码，不代表映射被执行；稀疏映射测试必须在与 Metal 事件/GART 匹配的环境运行并用 GPU 实读和越界/对照日志双重验证。
2. **`cmd 16` 稀疏映射强持有源 backing（无“删源资源悬空 PTE”）**：把源资源 `S` 经 `cmd 16` 映射进 `resType=64` 的虚拟资源 `V` 后，基线 GPU 读与 GPU 写→CPU 可见性自检均通过；随后保持 `V` 映射不动、直接用 `sel 9` 删除 `S` 的资源 ID，再分配 192 个独立连接的 16KB 跨属主金丝雀页并做 GPU 写，`V` 对应 GVA 在立即读与喷金丝雀后读中**仍全部读出源页原魔数 `0x5555A000`**（`match_canary=-1`、金丝雀页 0 处被改）。说明 `IOGPUVirtualMemory`/`AGXMemoryMap` 持有源 `IOMemoryDescriptor` backing 引用，删命名空间句柄不会释放底层物理页。
3. **固定 GVA `sel 8` 在 `p_uc` 上的地址约束**：`inb+32` 给 GVA、`+40` 与 `+72` 给长度时，接受区间实测为 `[0x1600000000, 0x8000000000)`（`0x1500000000` 在 `p_uc` 失败），且要求较高对齐（256MB 对齐偏移被拒，4GB 整数倍通过）。若要独占 32MB L2 块，可用 ≥2GB 间隔的不同基址并在每个 32MB 块内只放一个几 MB 大小的固定资源。

## 5. 在基线硬闸门下测得的非窗口跨属主阴性边界（不封死其它路径）

利用 §4.2 的精确延迟卸载控制与 §4.1 的模式 5 resident 映射，按 32MB L2 块（`pmap_iommu_unmap` 末尾按 `a4>>25 & 0x7ff` 检查块内剩余映射并在 L2 表清空时调用 `EP3` 拆释放子页表物理帧）做了两组非窗口用户 GVA 实验：

- **前置硬闸门**：每组 8 个间隔 2GB 的全新 32MB L2 块各映射 2MB 固定 GVA 资源，GPU compute 先 32/32 读出各块魔数（确认映射活且 GPU 读得通）；`sel 9` 排队卸载后抽验 3/3 仍读旧魔数（证明提交前卸载尚未执行）。
- **组 1（提交后 + 跨属主抢占 + 重映射新 backing）**：有效基线轮中，单发模式 5 引爆 `commitUnmaps` 后（提交耗时 116–338µs），立刻 GPU 读全部 32 个已卸载 GVA 均为 `0`；再分配并写入 512 个独立连接上的 16KB 金丝雀页（`0xC0FF...` 魔数）后读仍全部 `0`；随后在同固定 GVA 新建资源映射不同物理页并填 `0xBBBB...`，GPU 读**每轮 `8/8` 全部读回新页魔数**，无旧页残留、无跨属主数据串入。
- **组 2（GPU 端事件门控的真在飞重叠）**：预先用 `mtl_raw_gva_fence` 在 GPU 队列排入 32 条等待同一 Metal 事件 `gate` 的 compute 读命令缓冲（不消费 CPU 锁），CPU 在同一瞬间 `setSignaledValue` 放行 `gate` 并立刻执行模式 5 引爆 `commitUnmaps`。13 个基线有效轮中，读到旧魔数（卸载前）与 `0`（卸载后）的分布呈真实时间交错（例如 `16/16`、`24/8`、`31/1`），全部命令缓冲状态为完成（`badcb=0`），**非魔数非零的第三方值 `other = 0`**，0 跨属主污染，0 GPU 重启，0 内核 panic。另有少量轮次新建固定资源未达满额被前置闸门判失败中止，未计入统计。

**边界解释（避免夸大）**：以上阴性仅覆盖“用户态普通非窗口 GVA 经固定 GVA + resident + 延迟批量 `commitUnmaps` 卸载”路径，且非窗口路径按设计不走 `EP7` 预刷/固件环。它不能推广为“所有 UAT 或 SPTM 路径安全”，也不能证明 `EP3` 的日志级调用次数（IOUAT 调试字节本身不含 `EP3` 日志点——因此早期以“未见 `EP3` 日志”推断 `EP3` 未触发同样属于观测手段盲区）。**截至本文，跨属主物理页越权读写原语与 SPTM 绕过仍未实现。**

---

## 6. 复现与校验说明

公开校验脚本不接触设备、不依赖任何私有二进制或本地路径：

```bash
# 直接校验随仓库发布的脱敏证据 JSON（50 项不变量检查）
python3 runtime_validation/verify_uat_dekker_xnu_diff.py

# 自包含自测（额外验证篡改直方图会被拒绝）
python3 runtime_validation/verify_uat_dekker_xnu_diff.py --self-test
```

校验的不变量包括：各组样本直方图之和严格等于样本总数、`st64_nz` 与状态 1..4 计数一致、重叠计数不超过 `fw_hi` 与 `st64_nz`、`H[16]`/`powered_off`/`H+24` 的恒定条件、XNU 8 个函数在 27.0/b3 的大小与归一化伪代码相等标志、跨属主污染计数为 0，以及脱敏字段中不存在设备 UDID、KASLR slide 或运行期内核地址 token。

---

## 7. English Executive Summary

**Scope & status.** On retail A15 (`iPhone14,7`, `d27ap`) running iOS 27.0 (`24A437`) in UAT Private Mode, we still have **no SPTM bypass and no cross-owner physical memory read/write primitive**. This update narrows where the iOS 27.2 beta 3 (`24B5099f`) UAT patch acts, provides sub-microsecond on-device measurements of the 27.0 single-sided H-Dekker handoff, and documents critical `IOGPUDeviceUserClient` ABI corrections that explain several earlier false-negative results.

**1. XNU and AGX unmap code are unchanged in beta 3.** Normalized decompiled pseudocode for eight core XNU UAT functions (`IOUAT::prepareFWUnmap`, `commitUnmaps`, `queueUnmap`, `setClientContextID`, `removeClientContextID`, `doUnmap`, `pmap_iommu_ioctl`, `pmap_iommu_unmap`) and all ten `agxk_secure_mmu.cpp` functions in `AGXG14P` are identical in byte size and logic between 27.0 and beta 3. The beta 3 fix is confined to **SPTM post-TLBI H-Dekker synchronization + GMMU TLBI completion-bit verification, GPU firmware removal of its one-sided Dekker tail, and DeviceTree flags** — not to XNU unmap queueing or locking.

**2. Hardware confirmation of the 27.0 one-sided H lock.** Using a read-only socket-mbuf carrier restricted to the H page whitelist (`unsafe_krw = false`, closed cleanly via official session teardown after every run), a pure-C sampler achieves **0.37 µs/sample** reading 8 bytes of lock header and **2.4–2.8 µs/sample** reading locks plus `flush[64]`. Under pure-IOKit queue create/delete churn on own `clientType=1` connections (`sel 6` / `sel 7` via parallel `OP_IO_BATCH`), IOUAT debug logs confirm **~5,000–6,000 `EP7` `prepareFWUnmap` calls per second** on kernel-window addresses (`0xFFFFFFA0C0...`) with **zero** `EP10`/`EP11` context ID calls. H-page sampling observes **~8,600–8,800 firmware `lock_fw` (`H+17`) acquisitions per second** (mean hold 2.8 µs) and **`lock_fw` overlapping nonzero `flush[64]` in 25,189 samples** (~98.5% of firmware lock time), yet every transition cleanly follows `0 → 1 → 2 → 0`. SPTM's `H[16]` flag is **never asserted across >20M samples**, and `H+24` (`active_ctx`) stays `-1` and `powered_off` (`H+1592`) stays `0`. With zero kernel assertions or panics.

**3. Why user-space window `EP7` cannot race itself on `ctx=64`.** GOT chained-fixup decoding shows `qword_ADE3B38[ctx]` and `accel+72296` are real `IOLock` mutexes held across the entire `prepareFWUnmap` → ring push → `blockForRingEmpty` → `doUnmap` sequence, with `qword_ADE3B38[64]` locking matching ring `ctx_id = 64` and SPTM `flush[64]` slot indexing. Two user-space window unmaps cannot concurrently write `flush[64]` from SPTM. The beta 3 H-Dekker blocks instead target synchronization against **firmware `idle`/`wake` (`_rtk_mmu_region_disable(0)` / `_set_shared_region`) and `flush_request`** which do not take XNU locks — and firmware `idle`/`wake` power transitions are not observed (`powered_off` never becomes 1 on this device).

**4. Selector and unmap ABI corrections (important for avoiding false negatives).**
- **`sel 11` is `set_resource_purgeable`, not map/unmap**: modes 1–4 only change purgeable state and **do not unmap GVA** (GPU compute still reads the original magic after mode 4). **Mode 5** is make-resident and maps fixed-GVA resources into the GPU-readable GART. Earlier tests treating `sel 11` mode 4 latency as unmap time measured CPU-side state changes, not GPU unmaps.
- **`sel 9` queues deferred unmaps**: after `sel 9` resource deletion, GPU compute still reads original contents 500 ms later. A single subsequent **`sel 11` mode 5** (or `sel 6`/`7` pair) deterministically flushes `commitUnmaps` so all queued unmaps take effect (`6/6` mapped before trigger, `0/6` after). This provides precise userspace control over batch-unmap commit timing.
- **`cmd 16` + `cmd 18`** can return `kr=0, o0=0` on bare non-Metal `io_open` connections while executing **zero** IOUAT unmap calls (confirmed with IOUAT debug logs). `IOGPUVirtualMemory` sparse mappings **strongly retain source backing pages**: deleting the source resource ID via `sel 9` while still mapped in `V` leaves `V` reading the original page content unchanged even after cross-owner canary allocation — ruling out a naive delete-source dangling-PTE primitive.

**5. Cross-owner negative boundaries.** Using 32 MB L2-disjoint fixed-GVA mappings and the deterministic deferred-unmap flush trigger, all post-commit reads of unmapped GVAs returned zero (before and after spraying cross-owner 16 KB canary pages), and remapping fresh backing pages at the same GVAs read the new backing values (`8/8` per valid round). Releasing 32 pre-queued GPU compute reads on a Metal event gate simultaneously with `commitUnmaps` produced genuine pre/post-unmap read interleaving with **0 cross-owner values and 0 command-buffer errors** over 13 baseline-verified rounds. These negatives apply strictly to the ordinary user-GVA unmap path tested, not to all SPTM/UAT surfaces.
