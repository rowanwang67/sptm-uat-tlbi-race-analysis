# iOS 27.0 (`24A437`) A15 Socket-mbuf 精确内核读写通道与 UAT 运行时动态追踪

## 范围与基线

- **设备**：iPhone 14（`iPhone14,7`，A15 / T8110，`arm64e`）
- **系统**：iOS **27.0（`24A437`）**，未升级；内核 `Darwin 27.0.0`（`xnu-13432.2.10~2/RELEASE_ARM64_T8110`），SPTM `SPTM-820.0.22`
- **与静态模型的关系**：本文记录 **真机运行时实证**，并区分哪些结论是已证实的运行时事实、哪些边界仍未跨越。**本文不包含可用的 SPTM 绕过或提权利用。**
- **自证**：同目录 `evidence_step10_step14.json` 与 `python3 verify_step10_step14.py`（自包含，无外部依赖，22/22 项一致性检查）。

## 1. 将 Terminus 官方 Socket-mbuf 稳定读写载体移植到 A15 `24A437`

官方 `Revealer-team/Terminus` 的 Socket-mbuf 载体默认只配置了 `24B156` 的少量机型。我们通过精确静态比对（Capstone 机器码 + IDA 伪代码交叉核对）补上了 `iphone14,7-24A437` 的 profile 条目：

```text
kSocketTargets 新增行（未加 slide 的静态地址）：
{"iphone14,7-24A437",
  0xfffffff00ad941f8ULL,   // pidHashDescriptor（proc_find 0xfffffff00a6aad5c：常数 0x7feb352d / 0x846ca68b，pid@link-0x40，proc=link-0xa0）
  0xfffffff007c5f530ULL,   // PAPT apertureCountPointer（phystokv 查找 0xfffffff00aa025f0，ldr x8,[x8] 后 ldr w8,[x8] 取数量）
  0xfffffff007c5f538ULL,   // PAPT apertureTablePointer（24B/项：+0 physStart、+8 virtStart、+16 u32 pageCount）
  0xfffffff00ad543b8ULL},  // socketDebug（uipc_socket.c sysctl "socket_debug"，位于 0xad543b8）
```

结构偏移核对（A15 `24A437` 内核反汇编与伪代码均吻合）：
- `proc+0x18` → `proc_ro`；`proc_ro+0x8` → `task`；`task+0x28` → `map`；`map+0x58` → `pmap`；
- `proc+0xf8` → `fileTable`（`fileproc*` 数组直接索引 `fds[1]`）；`fileproc+0x10` → `fileglob`；`fileglob+0x38` → `socket`；
- `sockbuf` 位于 `socket+0x70`（`sockbuf+0x80` flags 即 `socket+0xf0`；`sbappendstream` 前 90 条指令与官方 `24B156` 逐指令同构）。

**安全预检与初始化行为**：
- 写入前通过纯 ANE 读完成全链预检：遍历本进程 3 级页表并经 PAPT 物理别名读回用户锁定页中写入的 64 位魔数 `0x4d4255464f524947`，不匹配或任何指针异常会在**任何写入前**中止（预检中止时 `setupWrites == 0`，不碰 socket 队列）。
- 增加写前保护：读取 `socket+0x70..+0xa0` 6 个现场 qword，确认字节计数低 32 位为 0 且队列链接（q3..q5）全为 0，保证唯一一次 UMAX 尾指针写 `write64Max(socket+0x90, pageAlias+0x100)` 在初值为 0 时精确生效。

### 真机实测（Step 10c，新 boot，slide `0x38220000`）

| 项目 | 实测结果 |
| --- | --- |
| ANE 预热读取 | 一次通过，读回 `0xd503201f14000a49` |
| Socket 载体开启 | **4.573 秒**通过，**仅 1 次 ANE 写** |
| ANE 排空并停用（`quiesce` + `markANEStopped`） | PASS，`isStableSocketCarrierActive == 1` |
| 精确内核读自测（`textExec+0x400`） | `0xd503201f14000a49`（精确匹配） |
| H 页 `micro_magic`（`H+0` / `H+8`） | `0x4b1d000000000002`（与 UAT 运行时开启一致） |
| 任意精确写自测（scratch 上非对齐 16B 写） | 写入、读回比对、恢复原值全部 PASS |
| 读基准（20,000 次单 qword 读） | 总耗时 **9.624 ms**，平均 **0.4812 µs/次**，**0 失败** |
| 写基准（2,000 次精确写） | 总耗时 **3.392 ms**，平均 **1.6961 µs/次**（含读回校验和字节计数归一化），**0 失败**，恢复校验通过 |
| 全程内部 `recv` 读取量 | **12,592,651 次**，无载体故障 |
| 收尾 | socket 队列自恢复、`getsockopt` 限值核对、双 fd 关闭、munlock/munmap 全部 PASS；测试后手机仍正常在 `24A437` 运行 |

**方法学要点**：相比此前纯 ANE 读（每次约 0.4s 且偶发失败需小心假 `0`），Socket 载体提供微秒级、零 ANE 依赖、精确到字节且自带失败回滚的内核读写。SPTM 私有地址空间（`0xfffffff027...` 等 SPTM 自身 VA）**不**等同于内核 CPU 地址空间，不应通过内核 socket 读写直接访问；共享 handoff 页 `H`（内核 VA `hPtr`）与内核 `IOUAT` 对象则可正常读写。

## 2. UAT handoff 页（H 页）微秒级动态观测

### 2.1 普通用户负载只落在共享上下文槽 `ctx = 64`（Step 10c、11、13、14 一致复现）

- 观测到的 `flush_state` 变化**只发生在槽 64**（`H + 32 + 24*64`，槽大小 24B：`+0` u32 `flush_state`、`+8` `start`、`+16` `size`），槽 0–63 全程为 0。
- 槽 64 的 `start` 全部位于 `0xFFFFFFA0C0...` UAT 窗口（`size` 多为 `0x4000` 16 KiB 页）。`0xDEAD000000000000` 高位标记全程未出现（`deadTag` 样本数 0）。
- `H+24`（固件活跃 `context_id` 镜像）在整个观测中保持 `0xFFFFFFFF`（变化次数 `actChg = 0`），即使连接打开/关闭循环达数千次。
- `H+0x638`（`powered_off`）在常规负载下保持 `0`。

关于采样序列中的 `0->1` 后接 `1->0` 或 `0->2`：在 Step 10c 中整页 65 槽扫描平均周期约 **233 µs**，而单次固件刷写临界区实测仅 **5–20 µs**。因此在一个扫描间隔内完全可能发生多次完整的 `0→1→2→0` 周期，离散采样序列中的跳步属于时间混叠，**不能**被解释为 `flush_state` 跳过 `1` 或 `2` 的状态机异常；同时运行中未触发 `uat.c:3460`、`2729` 或任何 SPTM 断言。

### 2.2 固件侧 Dekker 临界区被微秒采样直接拍到（Step 11）

- 双段连续读取（`H+0x10` 16B + `H+0x620` 48B）每对平均 **7.17–7.25 µs**（最小 2.75 µs），20 秒高压下共 **271.8 万次采样**（约 13.5 万对/秒），**0 读取失败**（总计 5,436,809 次 socket 读 0 失败）。
- 固件侧 Dekker `flag1`（`H+17`）在 P0（10s 内前半段统计）拉高 **12,515 次**、P1 拉高 **11,471 次**（频率约 1,200 次/秒），且每次拉高都有对应的落回（`rise == fall` 完全平衡）。
- 测得的 `H+17 = 1` 持锁时长分布（µs 桶 `<2 / 2–5 / 5–20 / 20–100 / 100–500 / ≥500`）：
  - P0：`0 / 673 / 10931 / 900 / 11 / 0`（其中 5–20 µs 桶约占 **87%**）；
  - P1：`0 / 302 / 10101 / 1061 / 7 / 0`（5–20 µs 桶约占 **88%**）。
- 与此同时 **`H+16`（SPTM 侧 Dekker `flag0`）全程样本为 0、`H+20`（`turn`）变化次数为 0、`H+0x648`（b3 `Failed to verify TLBI` 检查的字节 1608）始终为 0**。

**与 b3 补丁的对应关系**：这直接实测确认了 27.0 的**不对称互斥结构**——固件在 `_rtk_mmu_uat_flush_request` 中持有 `H+17` 侧的 Dekker 锁（持锁 5–20 µs 做 cache clean/invalidate 并写 `flush_state=2`），而 27.0 的 SPTM 在这些路径上**完全不拿 `H+16` 的锁**。b3 正是通过在 SPTM 侧新增对同一 Dekker（`H+16`/`H+20` 与固件 `H+17`）的加锁临界区，并在临界区内核验 `H[1608]` 与硬件状态位（不满足则 `Failed to verify TLBI` panic），把 SPTM 的 TLBI 与固件临界区互斥起来。

### 2.3 阴性边界：App 侧彻底空闲不会触发 `powered_off = 1`（Step 13）

- Step 13 采样器进一步提速到每对平均 **5.04 µs**（安静期约 3 µs/对），全程 **7,862,190 对采样 0 失败**。
- 前 10 秒高负载后，将 App 内**所有** Metal/IOConnect 工作线程全部 `pthread_join` 停止，并停止一切 UI 日志刷新（避免显示合成器被唤醒）达 **20 秒**（期间采到 6,540,991 对样本，并在固定时间点插入 6 次极小的控制 unmap 微脉冲）。
- 结果：**`h17` 拉高次数在 20 秒安静窗口内为 0，`powered_off` 翻转次数为 0**（全程 `poffRise = 0`），`H+0x648` 与 `H+16` 同样全程为 0。
- 结论：单靠用户态停止 GPU 提交，GPU/UAT 在 20 秒内也不会进入 SPTM `idle` 所标志的 `powered_off = 1` 状态（系统显示/合成器或其他驱动状态维持了供电）。而靠**锁屏**去逼 `idle` 不可行——见第 4 节安全边界。

### 2.4 阴性边界：Metal 高层缓冲/队列缓存层挡住独立上下文解映射（Step 14）

- 测试循环创建并释放 Metal `CommandQueue`（`newCommandQueue`）与 Private `MTLBuffer`（`newBufferWithLength` 带 storageMode `0x20`）试图在分到 CTXID 的 Metal 连接上触发解映射。
- 实测：前约 2 秒创建了 **567 个队列、3,396 个缓冲**后，进程物理内存 `footprint` 升至 **421–423 MB**（Metal 驱动内部回收/缓存已释放资源而不立即解映射），撞上实验自设的 420 MB 水位保护线后 worker 进入保护休眠，后续两个 8 秒阶段新增队列/缓冲创建数为 **0**。
- 前 6 秒打开 `IOUAT` 内核日志统计：窗口内 `doMap = 5,678`、`doUnmap = 1,087`，但 **`prepareFWUnmap` 仅 2 次**、`setClientContextID` **1 次**（分到 CTXID 9）、`removeClientContextID` **0 次**。0–63 号上下文槽的 `flush_state` 始终全 0。
- 历史日志交叉核对：`setClientContextID` 确实会在 Metal 内部连接初始化上下文时分配独立 CTXID（历史见过 1、5、7、9、10 等，单调递增），但普通 `IOServiceOpen` 裸连接上的 `sel 6/7/8/9` 资源/队列建删仍走共享槽 64。普通 Metal 高层分配由于驱动缓存层不会持续产生高频 UAT unmap/context-remove。

## 3. b3 修复目标对下一阶段触发条件的约束

结合静态伪代码核对 b3 内联块（`uat_sync_outer_tlb_sapt_flush`）与端点分布：
- b3 给 `ep3 UNMAP_TABLE`、`ep7 PREPARE_FW_UNMAP_CONTINUE`、`ep9 UNMAP_CONTINUE`、`ep11 REMOVE_CTX_ID` 以及 `RETYPE` 增加 Dekker 互斥与 `H[1608]`/MMIO 位核验。
- `ep11 REMOVE_CTX_ID`（SPTM `sptm_uat_remove_ctx_id`）还会清除 TTBAT 槽项并执行 `TLBI ASIDE1OS`（按 ASID 失效），b3 在其开头（`uat.c:3887`）专门新增断言要求对应 `flush[ctx].flush_state == 0`。
- 当前沙盒普通 `ctx=64` 槽 64 路径受 XNU `prepareFWUnmap` 的 `blockForRingEmpty` 保护（XNU 自旋等待固件读索引追上写索引，确保固件 GXF opcode 33 flush 已执行后才进入后续解映射），因此在槽 64 普通路径上反复压测看不到状态失配。
- 后续若继续推进，目标是让 XNU 在 `ctx_id < 0x40` 的上下文上产生高频 `setClientContextID`/`removeClientContextID`（`ep10`/`ep11`）与页表/重类型（`ep3`/`RETYPE`）路径与固件临界区的交错，而不是继续堆叠槽 64 的叶映射操作。

## 4. Socket-mbuf 载体的进程生命周期安全边界（诚实记录一次非 SPTM panic）

- 现象与文件：`panic-full-2026-12-27-135723.0002.ips`，设备重启后系统版本仍为 `24A437`。
- panic 原文：`sbflush: sb ... so ... cc 8 mbcnt 0 mb ... mbtail ... lastrecord ... @uipc_socket2.c:1768`。
- 精确调用栈：`kern_exit.c` 进程退出 → `fdfree` / `fp_close_and_unlock_with_action` → `soclose` → `sbflush`。
- 根因：运行中用户锁屏，App 进入后台约 25 秒后被 iOS 按**后台执行超时**终止。进程退出时 Socket 载体仍处于激活状态（伪造 mbuf 队列头尚未通过 `closeStableSocketCarrierWithError` 恢复），内核退出路径直接 `close` 接收 socket 触发 `sbflush` 队列一致性断言。**这不是 SPTM 断言或 SPTM 绕过触发。**
- 结论：
  - 正常执行 `closeStableSocketCarrierWithError` 恢复队列再关 fd 的 5 次完整测试（10c、11、12 第二次、13、14）全部无 panic、无重启。
  - 载体激活期间**绝不能**让进程在后台被超时强杀或被上滑强制退出（`SIGKILL` 不可捕获）。
  - 工程缓解：保持 App 全程前台；并在开启载体后注册基于裸 C syscall 的 `atexit` 与 `SIGTERM`/`SIGINT`/`SIGHUP`/`SIGABRT`/`SIGQUIT` 钩子（通过活对象 `_socketCarrierActive` 与 `_socketCarrierPage` 二次核对）在退出前恢复队列。
