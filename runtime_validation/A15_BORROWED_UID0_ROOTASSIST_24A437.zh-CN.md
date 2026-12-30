# A15（`iPhone14,7`）iOS 27.0 `24A437` 移植复现 ADAM 公开借权 `uid=0`：RemoteCall 适配记录、唤醒目标修正（`dtappserviced`）与真机复现数据

> **成果归属声明（请先读这一段）——本成果是别人的，不是我们的原创 root 战果**
> 本文验证的“借权 `uid=0`（RemoteCall 劫持无沙盒 `uid=0` 守护进程执行用户态 libc）”方案，**原创公开成果属于 [`Zichao-xu/ADAM`](https://github.com/Zichao-xu/ADAM)（GPL-3.0，作者 Zichao Xu）及其上游作者**（Terminus 的 `Revealer-team` 与 RemoteCall 原作者 `forcequit`、`kolbicz/Cyanide-terminus`、`darksword` TaskRop 等）。ADAM 已在 **iPhone Air（A19）`24A437`** 上公开了完整的源码和 `uid=0` 真机战果。
> **我们在这里做的事情不是“自己拿下了 root”**，而是：作为下游移植者，把 ADAM 公开的那套借权 `uid=0` 代码**移植适配到 A15（T8110）`24A437` 的内核结构偏移与唤醒环境**，并在自己的 A15 真机上**复现验证了 ADAM 这套方法的可用性**。凡涉及“谁提出并公开了借权 `uid=0` 方法”的问题，答案都是 **ADAM 及其上游作者**，不是本仓库。

- **脱敏证据 JSON（两次移植复现真机运行记录）**：[`evidence_uid0_rootassist.json`](./evidence_uid0_rootassist.json)
- **纯 Python 标准库离线自证脚本**：[`verify_uid0_rootassist.py`](./verify_uid0_rootassist.py)
- **移植后的原生模块源码与 Mac 驱动（GPL-3.0 子目录，含独立完整 `LICENSE`）**：[`rootassist_uid0/`](./rootassist_uid0/)

> **状态声明 / Status**：本文记录的是**对他人公开成果的移植与真机复现（Ported reproduction of ADAM's public borrowed-root RemoteCall）**，**不包含我们自己的原创 root 提权漏洞或 SPTM 绕过**。测试全程 `unsafe_krw` 保持 `0`，未修改任何进程的 `ucred` / `proc_ro`（SPTM/SPRR 只读内存），未绕过 SPTM 页表保护。完成远程调用后，被借用的目标守护进程线程**完整恢复原寄存器状态并释放继续运行**。

---

## 一、归属边界划分：哪些是原作者的原创成果，哪些只是移植适配改动

为了不给社区造成“这是我们原创 root”的误解，把每一块贡献严格分开：

| 部分 | 归属 | 说明 |
|---|---|---|
| 借权 `uid=0` 的整体思路（不改 `ucred`，用 RemoteCall 借无沙盒 `uid=0` 守护进程身份执行 libc） | **`Zichao-xu/ADAM` 原创公开**（并受 Terminus/`forcequit`/Cyanide/darksword 等上游启发） | ADAM 已在 A19 iPhone Air `24A437` 真机公开演示 `RC DUO ROOT uid=0 euid=0` 与 `/sbin/mount` root 执行 |
| TRO dance（偷换 `thread_set_exception_ports` 内核栈上的 `tro` 局部变量以调用内核 `zalloc_ro` 安装异常端口） | **ADAM / 上游 RemoteCall 系谱原创公开** | ADAM `duo_milestone.m` 中的 `RCSetExceptionPortWithTRODance` 及 worker 脚本逻辑 |
| Guard AST（`AST_GUARD` `0x1000` + `mach_exc` 字段预写）投递非致命 `EXC_GUARD` | **ADAM / 上游 RemoteCall 系谱原创公开** | ADAM `rc_inject_guard` 与 `duo_milestone.m` 的 guard 字段预写与恢复流程 |
| NO_PTRAUTH（`machine_flags` `+0x100` bit0）免签名远程状态回放与终身保留策略 | **ADAM 文档与源码明确公开**（原注释引述 ForceQuit 模型） | ADAM `duo_milestone.m` `RCDuoEnableNoPtrauthThreadState` 及“线程生命周期内不恢复该位”的明确规则 |
| 80 字节 `setjmp` 写目标缓冲区（`RCDuoWriteClean80`）、`0x401` 返回陷阱捕获、恢复后验证 | **ADAM 公开代码** | ADAM `RCDuoWriteClean80`、`RCDuoRemoteDispatch` |
| 目标守护进程在 A15 上从 `dtdeviceinfod` 改为 **`dtappserviced`** + 按 `active_thread` 活性排序与动态补枚举工作线程 | **本次移植时的环境适配修正** | 只是解决“外部 `devicectl processes` 唤醒消息发给哪个进程”的适配问题，**不是一种新的提权漏洞**；`dtappserviced` 与 `dtdeviceinfod` 一样本来就是 `uid=0`、无沙盒系统守护进程 |
| A15 `24A437` 偏移表与机器码分支地址重核准（不与 A19 混用） | **移植时的内核版本核对工作** | 移植到不同 SoC/版本必需做的常规偏移核对 |
| `soclose` `usecount`/`retain` 防御性保险丝 | **本仓库为保护自有 KRW socket 载体加的防自伤收尾保护** | 只是利用 XNU `soclose` 已有的 `retain!=0 && old_usecount>2` 提前返回分支避免我们自己的 KRW socket 触发 `sbflush` 断言；它**不是提权机制**，只作用于本 App 自己的 KRW 载体 socket |
| 本地 `st_uid=0` 自证（临时可逆扩展本进程沙盒 `ext_set` 读取 `/private/var/root/` 文件并完整恢复） | **移植报告里的本地验证辅助手段** | 仅用于让沙盒内 App 能读 `/private/var/root` 目录下已存在的 root 文件以核对属主与 token，恢复后本进程沙盒不变 |

---

## 二、真机移植复现结果摘要（两轮实测，均零重启、`24A437` 不变）

| 指标 | 第 1 轮（`RA4_UID0_V4M`，首次在 A15 跑通 ADAM 方法） | 第 2 轮（`RA4_UID0_V4N`，补齐本地 `st_uid` 自证全闭环） |
|---|---|---|
| 设备 / 系统 | `iPhone14,7`（A15 / T8110）/ `24A437`（前后核对不变） | 同左 |
| 整轮耗时 | **7.48 s** | **6.71 s** |
| 本进程自测（Stage A：自建活跃线程完整走一遍 ADAM RemoteCall 并恢复） | 通过：远程 `getpid()` = `1508`（等于本进程 PID）、`restore_verified=True` | 通过：远程 `getpid()` = `1590`、`restore_verified=True` |
| 借权目标进程 | `dtappserviced`（PID `693`，`uid=0`、`label->sandbox=-1`） | `dtappserviced`（PID `693`） |
| 目标线程（`ctid`） | `ctid=805634`（第 0 个候选） | `ctid=805564`（第 0 个候选，活性采样 `activeHits=1`） |
| 初始 `EXC_GUARD` 异常触发 | 一次即中：`exc=12`、`code0=0x200001000000f503`、`flags=0x1` | 同左 |
| 远端 libc 执行结果 | **`getuid() = 0`、`geteuid() = 0`** | **`getuid() = 0`、`geteuid() = 0`** |
| Root 文件写入 | 远端以 root `open("/private/var/root/ra_uid0_proof.txt", O_WRONLY\|O_CREAT\|O_TRUNC, 0600)` **返回 `fd=6`** 并执行 `write`/`close` | 同样以 root 写出证明文件（61 字节） |
| 本地 `stat` 属主核验 | 第 1 轮未做本地沙盒扩展读取（代码查的是 Documents 跨容器路径未命中） | 经可逆本地沙盒扩展读取：**`st_uid=0`、`st_gid=0`**、`stat_rc=0`、读回 61 字节 |
| 文件内容 | token `RA4UID0_000005e4e65cb268` | **`UID0_OK token=RA4UID0_000006369a10c826 ruid=0 euid=0 pid=693`**（`0x636` = 本轮 PID `1590`） |
| 目标线程恢复与收尾 | `restore_verified=True`、`fields_restored_while_parked=True`、`helper_joined=True`、`wake_joined=True`；`fuse_disarmed=True`、`close_clean_verified=True`、`active_after=0`、`unsafe_krw_after=0` | 全部相同，且 `sbx_restore_ok=1`，汇总 `ok=1` |

### 能力边界（沿用 ADAM 原文公开结论，不把别人的额外测试冒充成本次复现项）
- **本次在 A15 上实际验证的只有**：远程 `getuid()/geteuid()` 返回 `0`、远程 `malloc`/`setjmp`/`open`/`write`/`close` 写出 root 属主文件、以及完整的异常回复与原状态恢复。
- **我们本次没有在 A15 模块里跑 ADAM 的 `posix_spawn` 批量测试**。ADAM 在其 A19 报告中的实测结论是：
  - 借到的 `uid=0` 环境可以通过 `posix_spawn` 运行 **Apple 官方平台二进制**（ADAM 实测 `/sbin/mount` 以 root 执行成功、`exit=0`）；
  - 但自签第三方未授权 Mach-O 仍会被 Sandbox `hook..execve` 以 `only launchd is allowed to spawn untrusted binaries` 在启动后 `SIGKILL(9)`；
  - 直接改 `ucred`/`proc_ro`/`label`/`thread_ro` 均因 SPTM 只读保护触发 fault/panic（该死路由 ADAM 真机验证并公开）。
  以上 `posix_spawn` 结论引用自 ADAM 公开文档，**不是我们在 A15 上新增验证的结论**。

---

## 三、移植过程中最关键的环境适配：把唤醒目标从 `dtdeviceinfod` 改为 `dtappserviced`

### 3.1 移植初期照搬 ADAM 的 `dtdeviceinfod` 为何在 A15 上一直收不到异常（真阴性根因排查）
按 ADAM 文档原样以 `dtdeviceinfod` 为目标时，我们多轮测试（最长单次 20s 窗口、外部高频 `devicectl` 查询）都遇到同一现象：TRO 端口挂载正常（只读诊断确认目标 `exc_actions[EXC_GUARD]` 的端口对象与我们的异常端口内核地址 `match=1`、`flavor=6`、`behavior=0x80000002`），但 `thread->ast` 的 `0x1000` 位始终不被消费。

用 A15 `24A437` 内核机器码核准了**“不返回用户态就绝不触发”**的底层机制，确认这不是端口没挂上，而是**线程根本没被唤醒跑 `ast_taken`**：

1. **全内核唯一直接调用 `ast_taken`（`sub_A1C96E4`）的点在 `0xfffffff00a193994`**。其循环门控（`0xfffffff00a193784`–`0xfffffff00a1937cc`）是：
   ```asm
   mrs x3, tpidr_el1             ; 当前运行在该 CPU 上的线程
   ldr x4, [x3, #0x1b8]          ; thread->machine_cpu_data（本 CPU 的 cpu_data）
   ldr w0, [x4, #0x4c]           ; cpu_data->cpu_pending_ast
   cbz w0, 0xfffffff00a1937d0    ; cpu_pending_ast == 0 直接跳过 ast_taken
   ...
   bl  ast_taken
   b   0xfffffff00a193784
   ```
   返回用户态（`[frame+0x110]` 保存的 `spsr` 低模式位 `& 0xc == 0`）在 `0xfffffff00a193644` 判断后走 `0xa19364c b 0xa193784` 全量检查分支。
2. **跨线程上下文切换时的自动合并**（`0xfffffff00a20cce4`–`0xfffffff00a20cd00` 等四条分支）：切到新线程时内核执行 `cpu_data->cpu_pending_ast = (旧值 & 0xf137c11f) | next_thread->ast`。所以**只要休眠目标线程被消息唤醒并调度返回用户态，`thread->ast` 的 `0x1000` 会自动合入本 CPU `cpu_pending_ast` 触发 `ast_taken`**，不需要外部去盲写某个 CPU 的 `+0x4c`。
3. **证明“从未进 `ast_taken`”而非“投递失败”**：`ast_taken` 在 `0xa1c983c` 先用 `ldclr` 清掉 `thread->ast` 的 `0x1000` 再调 `mach_exception_ast`（`0xa238584`）；而 `mach_exception_ast` 一进来在 `0xa2385c8`–`0xa2385d0` **立即清零 `+0x3b0`（`machInfo` qword）和 `+0x3b8`（`code`）**。实测超时线程 `ast` 保持 `0x1000`、我们预写的 `machInfo` 保持 `0x700000017` 未变——铁证是 `ast_taken` 从未在这些线程上运行。

### 3.2 真实设备版 DDI plist 给出答案：`devicectl device info processes` 唤醒的是 `dtappserviced`
只读挂载 Mac 本地 Xcode 中的设备版 DDI 镜像（`iOS_DDI.dmg` 内层文件系统，与设备 `/System/Developer` 路径一致）并读取 launchd plist，再对照设备进程表：

- `dtdeviceinfod`（PID `689`）的 plist 只声明 `getdeviceinfo`、`getlockstate`、`getdisplayinfo`、`getauthlistingidentifiers` 等 **8 个设备信息特性服务**，`RemoteServices` 名称为 `com.apple.coredevice.deviceinfo`，**不含进程列表服务**；且 `EnablePressuredExit=true`。实测即便把 Mac 侧改成高速刷 `lockState`（361/361 成功，每次约 0.17s），注入的 4 条 `dtdeviceinfod` 线程仍未运行 `ast_taken`——外部查询没有把这些特定线程拉起执行返回路径。
- **`dtappserviced`（PID `693`）** 的 plist 在 `RemoteServices`（`com.apple.coredevice.appservice`）`Features` 中明确列出 **`com.apple.coredevice.feature.listprocesses`** 与 `streamprocesslist`；其 `MachServices` 包含 `streamprocesslist`。plist **无 `UserName` 字段**（launchd 默认 `root` 启动）；二进制签名 **无 `app-sandbox`**；二进制字符串含 `com.apple.coredevice.feature.listprocesses` 和 `"Finished sending list of processes to client"`。内核实测其 `ucred->uid=0`、`label->sandbox = 0xffffffffffffffff`（无沙盒）。
- **结论**：`devicectl device info processes` 在设备上真正驱动的是 **`dtappserviced` 的 `listprocesses` 动作**。ADAM 在 A19 上用 `dtdeviceinfod` + `processes` 查询能成，可能与其 A19 会话环境（`devicectl ... --console` 常驻会话或进程按需拉起联动）有关；而在我们这台 A15 上，把注入目标直接对准 **`dtappserviced`**、并用同一个 `processes` 查询持续给它送真实 `listprocesses` 请求后，移植的 ADAM RemoteCall 立刻在第一个候选线程上触发 `EXC_GUARD` 并成功执行 `uid=0` 调用。这属于**移植时的环境差异修正**。

### 3.3 候选线程筛选（仅为提高移植复现成功率）
- 用 `pidHash` 桶表（`pidHashDescriptor` 静态 VA `0xfffffff00ad941f8 + slide`，桶链指针 `link` 指向 `proc+0xa0`，PID 在 `link-0x40`）批量读出全部进程（约 515 个）。
- 筛 `uid==0`、`pid>1`、排除本进程与 `comm=="launchd"`（**绝不碰 pid 1，ADAM 实测劫持 `launchd` 会导致设备掉 USB 重启**），记录 `label->sandbox` 是否为 `-1` 哨兵。
- 通过 `thread->machine_cpu_data(+0x1b8)` → `cpu_data->active_thread(+0x30)` 判断线程是否正在被 CPU 执行，多轮采样打分；优先排 `dtappserviced` 候选，并在每轮前补枚举 `dtappserviced` 新生成的工作线程、校验 `ctid`/`tro` 未变。每次会话串行执行（一次只动一个目标线程，不并发改同一 `task` 的 `task_exc_guard`）。

---

## 四、防自伤工程保护（移植过程中为保护自有 KRW 载体加的措施，与提权原理无关）

### 4.1 `soclose` 保险丝：消除 App 退出时 socket `sbflush` 把整机搞重启的放大器
本仓库自研 socket-mbuf KRW 载体以前多次出现：Terminus 异常退出 → 内核 `sorflush`/`sbflush` 发现 `so_rcv` 队列上仍挂着设计的假 `mbuf`（`sb_cc!=0`、`sb_mb` 非空）→ 触发 `uipc_socket2.c:1768` panic 重启整机。这是**工具自身 socket 队列结构触发的内核断言，不是漏洞效果**。

利用 XNU `24A437` 自带 `soclose`（`sub_A75DCE4`）已有的提前返回逻辑：
- 当 `so+0x240`（retain 计数）非零时，`soclose` 对 `so+0x23c`（usecount）减 1 后做 `cmp old_usecount, #2; b.le panic`：**只要减前的 `usecount > 2`**，就不走 `soabort`/`sbflush`，而是转去 `socket_unlock`（`usecount` 再减 1，仍 `>0` 时不调 `soabort`，仅解协议锁返回 0）。
- **我们的做法**：开 carrier 后立刻用**一次 8 字节精确写**写 `so+0x23c`：低 32 位 `usecount = origUC + 0x100`、高 32 位 `retain = 1`（写前要求 `origRetain==0`、`origUC>=1` 并读回核验；写不上直接中止全部后续操作）。正常收尾在目标线程已恢复后先单次 8B 写回原 `usecount/origRetain`，再官方 `closeA15HostSessionWithError` 关队列。
- **实测效果**：落地后即便某轮远程函数指针出错导致 Terminus 被系统 `SIGKILL`（CODESIGNING 杀进程），手机也**不再重启、无 kernel panic**。所有收尾轮均返回 `fuse_disarmed=True, close_clean_verified=True, active_after=0`。此保险丝只写本 App 自己的 KRW 接收 socket 结构，完全不触碰外部目标进程的任何 socket。

### 4.2 其他移植安全纪律（避免假阴性或自伤 panic）
- `unsafe_krw` 全程严格为 `0`（模块入口硬检查 `gUnsafeKrwAllowed` 必须为 0，代码从不调用 `unsafe_krw(true)`），所有读写直接走 socket carrier 接口，不经过 Lua `kwrite` 白名单。
- 所有 socket carrier 读写强制内核 VA 区间护栏 `[0xffffffdc00000000, 0xfffffffc00000000)`（对应 `copy_validate_kernel_addr` `sub_A34D080` 的硬边界），防止野指针地址喂给 `recv` 假 `mbuf` 造成 `copyio` panic；SMR 指针解码清低 5 位 tag。
- 将自进程的 `proc_ro` 页、目标/自身 `ucred` 页加入只读禁写黑名单，防止误写 SPTM 保护页。
- **`D-60` 非停放零写目标线程**：若首异常等待超时（目标未停放到我们异常端口），清理阶段**不向 `targetThread` 写任何字段**（防目标线程已退出被 `zfree` 后写回造成 `threads` zone `element modified after free` panic，我们移植早期曾踩过该 UAF 坑，故严格禁止），只保留非致命的 `deliverGuard`（已清 `MP_FATAL`/`MP_CORPSE`），且不释放 `exPort` 接收权。
- `pthread_join(helper)` 只在 `helperExited == 1` 时执行，防未退出线程永久卡死 join；所有 helper/wake 均用有墙钟上限的步进等待。

---

## 五、A15 `24A437` 移植偏移与 ABI 速查（本机内核机器码重核准，供后续复现者核对）

### 5.1 结构偏移表

| 结构 / 字段 | A15 `24A437` 偏移 | 说明 / 机器码核准锚点 |
|---|---|---|
| `proc` → `proc_ro` / `pid` / `p_comm` | `+0x18` / `+0x60` / `+0x55c` | PID 哈希链 `link` 在 `proc+0xa0` |
| `proc_ro` → `ucred` | `+0x30` | `task` 指针由 `proc_ro+0x8` 读出并经本模块使用验证 |
| `ucred` → `uid` / `label` | `+0x18` / `+0x78` | `label+0x10` 为 sandbox 槽（无沙盒 `-1`） |
| `task` → `threads` / `map` / `itk_space` | `+0x50` / `+0x28` / `+0x310` | 线程链表头即 `task+0x50` |
| `task` → `task_exc_guard` | `+0x614` | `MP_DELIVER=0x10`、`MP_CORPSE=0x40`、`MP_FATAL=0x80` |
| `task` → `task_shared_region_slide` | `+0x644`（启动时用 `{0x644,0x648,0x640,0x64c}` 自校准） | 本进程与目标进程共享缓存 slide 一致（相同 boot） |
| `thread` 链表 `next` / `prev` | `+0x400` / `+0x408` | 遍历回环至 `task+0x50` |
| `thread` → `options` | `+0xc8`（`TH_IN_MACH_EXCEPTION = 0x8000`） | 每次异常回复前读当前 qword 清 `0x8000` 位 |
| `thread` → `machine_flags` | `+0x100` **bit0**（`NO_PTRAUTH` / 禁用用户 JOP） | `machine_thread_set_state` `0xa35fc94`–`0xa35fca8`：置位后强制 `state->flags = 1` 并跳过 PAC 签名 |
| `thread` → `machine_cpu_data` | `+0x1b8` | 其 `+0x30` = `active_thread`，`+0x4c` = `cpu_pending_ast` |
| `thread` → `t_tro`（`thread_ro`） | `+0x410`（`tro+0` `owner`、`+0x28` `task`、`+0x30` `exc_actions`） | `thread_set_exception_ports` `sub_A1E2498` |
| `thread` → `lck_mtx` / `lck_mtx_data` | `+0x430` / `+0x438` | `lck_mtx_data` 低 32 位低 28 位 owner ctid，flags `0x40000000` = `NEEDS_WAKEUP` |
| `thread` → `ctid` / `ipc_active` / `ast` | `+0x4e8` / `+0x42b` / `+0x42c` | `AST_GUARD = 0x1000` |
| `thread` → guard `machInfo` / `type` / `code` / `subcode` | `+0x3b0`（qword）/ `+0x3b4` / `+0x3b8` / `+0x3c0` | `mach_exception_ast` 入口即清零这三组字段 |

### 5.2 TRO 栈槽三重签名
- 内核 `thread_set_exception_ports` 内 `sub_A1E2498` 调用 `get_thread_ro` 后把 `tro` 放 `x27`，慢锁分支 `0xa1e25b0 bl lck_mtx_lock_slow` 返回地址精确为 **`0xfffffff00a1e25b4 + kernelSlide`**。
- `lck_mtx_lock_slow`（`0xa1ea02c`）保存 `x27` 于帧指针 `fp - 0x48`、`x25`（masks）于 `fp - 0x38`，epilogue `0xa1ea3bc ldp x28,x27,[sp,#0x10]` 恢复但不覆盖 `x30`，`retab` 正常返回。
- 仅当同一 `fp` 帧上 `[fp+8]` 规范化值等于上述精确返回地址、`*(fp-0x48)` 规范化值等于 `dummyTro`、且 `*(u32*)(fp-0x38) == masks(0x1002)` **三者同时成立**才改写该槽为 `targetTro` 并读回核验；否则安全释放 dummy 锁中止。

### 5.3 A15 特有的两个容易踩错的点（移植复现者务必注意）
1. **`machInfo` 的 `type` 字段必须为 `7`，不能照搬 `machInfo = 23`**：
   - 在 A15 上必须写 **`machInfo = (7ULL << 32) | 23`**（其中 `+0x3b0` 低 32 位为 `os_reason=23`，高 32 位 `+0x3b4` 为 `type`）。
   - `mach_exception_ast`（`0xa23865c` 起）检查 `+0x3b4` 的类型值：`type == 7` 走 `0xa23867c` → `sub_A1D6918(EXC_GUARD=12, codes, 2)` 非致命投递；若类型为 `0/3/6/>7` 会跳 `0xa23885c` **直接内核 panic**（`guard_exc_info` 断言）！照搬某些简写文档里的 `machInfo=23`（高 32 位 `type=0`）在 A15 上必 panic。
   - `guardCode = 0x200001000000f503`（`(1ULL<<61)|(256ULL<<32)|0xf503`），`task_exc_guard` 写 `(orig & ~0xc0u) | 0x10`。
2. **`dlsym` 指针带 PAC 高位，放入 NO_PTRAUTH `pc` 前必须剥掉**：
   - 本机 `dlsym` 返回带 PAC 高位的地址（例如 `0x002448023a1c915c`），若直接当裸 `pc` 跳入会触发 `CODESIGNING Invalid Page`（`possible pointer authentication failure`）。统一执行 `canonical = localFn & 0x7fffffffff` 再按 `shared_slide` 差值平移到目标进程（本机两进程 shared cache slide 相同）。

### 5.4 异常消息与远程调用约定
- 异常请求 MIG `msgh_id = 2406`（`mach_exception_raise_state`），回复 `msgh_id = 接收 id + 100`（`2506`）；`behavior` 为 `EXCEPTION_STATE | MACH_EXCEPTION_CODES`（数值 6，诊断打印 `fl=6`），`flavor = ARM_THREAD_STATE64`（数值 6，注意回复头里 `flavor` 字段也写 6、`newStateCount=68`）。
- 异常接收缓冲区大小 `0x160`（`state` 在 `+0x40`）；紧凑回复结构 `0x13c`（`state` 在偏移 `+44`），`msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0)`。
- 每次远程调用前清目标 `thread->options` 的 `0x8000`，`pc=fn`、`lr=0x401`（`NO_PTRAUTH` 下无需 PAC 签名），`sp/fp` 剥高位；当 `lr=0x401` 触发返回异常 `EXC_BAD_ACCESS(1)` 且 `codeCount>=2`、`code[1]==0x401` 时，从 `state.x[0]` 取返回值，把该消息存为下一次 `pending` 继续派发。
- 字符串写入用 `setjmp` 80 字节块（Mac arm64 实测 `setjmp` 把 `x19..x28` 依次写于 `dst+0..dst+72`，与 ADAM `RCDuoWriteClean80` 步进完全一致）。
- `machine_flags` NO_PTRAUTH 位按 ADAM 官方规则**在目标线程生命周期内保留、清理时不恢复**（只预写一次，恢复时把预开启 NO_PTRAUTH 后抓到的干净 `originalState` 原样回传），这样连续多次验证恢复 100% 可靠，也消除了线程退出后重写 `thread+0x100` 的 UAF 风险。

### 5.5 本地 `st_uid=0` 自证（只改本进程可写堆上的沙盒扩展节点，可逆恢复）
由于 Terminus 本身仍是 `uid=501` 沙盒 App，无法直接 `stat` `/private/var/root/` 目录，v4N 在 carrier 关闭前做了一次**临时、可逆的本进程沙盒文件扩展属性调整**（只改 `ext_set` 哈希表里的可写内核堆节点，不碰 SPTM 只读的 `ucred`/`label`/`sandbox` 指针本身）：
- 读出 `ucred(+0x30 of proc_ro)` → `label(+0x78)` → `sandbox(+0x10)` → `ext_set(+0x10)`；
- 仅在 `ext_set` 前 9 个桶（`+0x00..+0x40`）内找 `cls_name == "com.apple.sandbox.container"` 的类节点，从其扩展链里挑一个 `type=0` 且 `80 <= dlen <= 0x10000` 的路径扩展节点（校验所有读写地址在合法内核区间且不跨 16KB 页尾）；
- 备份其 `hdr` 的 `next`/`cls` 原始 qword、桶 0 头、原桶槽、`data` 前 `min(dlen,104)` 字节和原 `dlen`；写入 `com.apple.app-sandbox.read-write` 类名字符串并把路径改为 `"/"`、`dlen=1`、挂到桶 0；
- 本地 `stat` 和读取 `/private/var/root/ra_uid0_proof.txt`，核对 `st_uid==0` 与本次 token 是否匹配；
- 在 `@finally` 里按逆序把备份的原始 qword 指针、104 字节数据与 `orig_dlen` 全部写回并逐项读回比对（第 2 轮实测 **`sbx_restore_ok = 1`**，且跑完后 Terminus 沙盒恢复正常）。

---

## 六、文件清单、构建集成与复现说明

本报告相关公开文件均位于 `runtime_validation/` 下：
- `A15_BORROWED_UID0_ROOTASSIST_24A437.zh-CN.md`：本报告。
- `evidence_uid0_rootassist.json`：两轮真机运行完整 JSON（已剔除设备 UDID、CoreDevice 配对 UUID、本机路径与 App 容器 UUID，保留内核对象地址与全部时序/校验字段供核验）。
- `verify_uid0_rootassist.py`：纯 Python 标准库离线核验脚本（直接 `python3 verify_uid0_rootassist.py` 或加 `--self-test` 跑防篡改自检）。
- `rootassist_uid0/`（**GPL-3.0 子目录**，含完整 `LICENSE`）：
  - `ra_uid0_v4n_module.m`：移植后的 Objective-C 原生模块源码（含 `u4_ra4_status`、`u4_ra4_run`、`u4_ra4_verify_root_token`）。
  - `ra4_drive.py`：Mac 端驱动参考实现（去掉了硬编码设备 UDID 与 CoreDevice UUID，改用环境变量 `RA4_UDID` 等；需 Python 路径中有 Terminus 的 `host_client.py`，且本模块源码需编译进 Terminus App）。

**集成方式（仅供有自有设备的研究者自行编译研究）**：
1. 使用 Terminus 干净源码 `remote_host.m`，将 `ra_uid0_v4n_module.m` 内容插入到 `static void ensure_lua_state(void)` 之前，并在 Lua C 函数注册表 `fns` 中加入：
   `{"u4_ra4_status", l_u4_ra4_status}, {"u4_ra4_run", l_u4_ra4_run}, {"u4_ra4_verify_root_token", l_u4_ra4_verify_root_token}`。
2. `xcodebuild -project Terminus.xcodeproj -scheme Terminus -configuration Release -sdk iphoneos ARCHS=arm64e ONLY_ACTIVE_ARCH=YES CODE_SIGNING_ALLOWED=NO build` 编译出无 `LC_CODE_SIGNATURE` 的二进制，由研究者自行用自己的证书签名安装。
3. 本模块强绑定 **`iPhone14,7`（A15）`24A437`**（内置硬门槛，非该机型/build 直接拒绝执行）；其它机型必须重新核准偏移并改内核 `pidHashDescriptor` 等静态地址，不能直接盲跑。

---

## 七、诚实总结：这证明了什么、没证明什么

- **这证明**：ADAM 公开的借权 `uid=0` 方法（其原创 RemoteCall + TRO + AST 设计）**不仅能用于 A19 `24A437`，在把偏移核准到 A15 并修正外部唤醒对应的守护进程后，同样能在零售 A15（T8110）iOS 27.0 `24A437` 上稳定借到无沙盒 root 守护进程（`dtappserviced`）的 `uid=0` 身份执行 libc 与写 root 属主文件，且能将目标线程干净恢复原状、零重启**。同时验证了 `soclose` 引用计数保护可彻底隔离 KRW socket 退出时的 `sbflush` 重启放大。
- **这不证明（也不声称）**：
  1. 这不是我们原创的 root 提权技术——**原创与公开战果归 ADAM 及其上游作者**；
  2. 这不是 SPTM 绕过，没有获得任何 SPTM 保护页（`ucred`、`proc_ro`、页表、信任缓存）的写入能力；
  3. 没有把 Terminus App 自身永久变成 root（每次借用都是临时在目标进程内 RemoteCall，做完即恢复原状态）；本模块内置每个 Terminus 进程只允许开启一次 carrier 的 latch，故重复测试需手动重开 App（无需重新签名）。
  4. 本仓库长期 SPTM 主线目标（真实非自伤跨属主物理页越权/静默翻译错乱或 SPTM 断言 Oracle）**仍未达成，本报告不改变“尚无 SPTM 绕过 PoC”的边界声明**。

---

## 8. 致谢汇总

- **借权 `uid=0` 与 RemoteCall 主线**：[`Zichao-xu/ADAM`](https://github.com/Zichao-xu/ADAM)（Zichao Xu，GPL-3.0；`air-27-amfi-probes-wip` `5594de0`、`desens-work` `0662112` 分支的 `demo/app/remotecall/duo_milestone.m`、`duo_worker_io.m`、`docs/PROGRESS_A19_IOS27.zh-CN.md`、`docs/EXECVE_HOOK_FINDINGS_2026-12-27.zh-CN.md`）。
- **RemoteCall / Terminus 上游**：`Revealer-team/Terminus`（GPL-3.0）、`forcequit`（RemoteCall 原创）、`kolbicz/Cyanide-terminus`（Cyanide 2.0）、`darksword` TaskRop 系谱、Terminus `0xjohnny`（ANE KRW 相关）与 `@ecc521` 等。
- 沙盒 `ext_set` 扩展结构参考了 `lara-f2`（`Ping-2o/lara-f2`）Option B 的公开思路（本仓库内部实测为可逆 heap-only 数据调整，不触碰只读标签指针）。

---

## 9. English Executive Summary

**Attribution — this is someone else's achievement, ported and reproduced, not our original root exploit.** The borrowed-`uid=0` RemoteCall method demonstrated here was publicly authored and open-sourced by **[Zichao-xu/ADAM](https://github.com/Zichao-xu/ADAM) (Zichao Xu, GPL-3.0)** (verified by ADAM on iPhone Air / A19 `24A437`), building on Terminus (`Revealer-team/Terminus`), `forcequit` (original RemoteCall), `kolbicz/Cyanide-terminus`, and darksword TaskRop lineage. **We only ported ADAM's public method to A15 (`iPhone14,7`) `24A437` kernel offsets and adapted the wake target process. We do NOT claim to have invented or originally achieved root.**

- **What was verified on our retail iPhone 14 (A15 / T8110), iOS 27.0 `24A437`**: Two runs with `unsafe_krw=0`, zero kernel panics and `BuildVersion` unchanged:
  - Run 1 (`RA4_UID0_V4M`, 7.48 s): ADAM's TRO-dance + `AST_GUARD` + NO_PTRAUTH RemoteCall pipeline, with target adapted to **`dtappserviced`** (PID 693, `uid=0`, `label->sandbox == -1`), trapped `EXC_GUARD` on the first candidate thread, executed remote **`getuid() == 0` and `geteuid() == 0`**, opened `/private/var/root/ra_uid0_proof.txt` as root (`fd = 6`) and wrote to it, then restored the target thread's exact original state (`restore_verified=True`) and cleanly closed the KRW carrier.
  - Run 2 (`RA4_UID0_V4N`, 6.71 s, **`ok=1`**): Fresh Terminus process (PID 1590), target thread `ctid=805564` (also sampled active on CPU). Remote `getuid=0/geteuid=0` and root file write succeeded, target thread restored cleanly, and local independent verification read back the proof file after a temporary, reversible extension of **Terminus's own** writable-heap sandbox `ext_set` nodes (never touching SPTM read-only `ucred`/`label`/`sandbox` pointers): **`st_uid=0`, `st_gid=0`**, size 61 bytes, content **`UID0_OK token=RA4UID0_000006369a10c826 ruid=0 euid=0 pid=693`** (where hex `0x636` equals decimal 1590, this run's fresh PID), with **`sbx_restore_ok=1`** proving the local sandbox extension state was byte-identically restored.
- **Why the target daemon changed from ADAM's `dtdeviceinfod` to `dtappserviced` (porting-environment adaptation)**: Real on-device DDI `LaunchDaemons` plists show `dtdeviceinfod` only advertises 8 device-info features (`getdeviceinfo`, `getlockstate`, ...), while `devicectl device info processes` corresponds to **`com.apple.coredevice.feature.listprocesses` advertised by `dtappserviced`**. On our A15 unit, external `processes` polling kept messaging `dtappserviced` while our `AST_GUARD` was injected into sleeping `dtdeviceinfod` threads that never returned to userspace. Kernel disassembly confirms `eret` checks the running CPU's `cpu_pending_ast` (`cpu_data+0x4c`) before `ast_taken` (merged from `next_thread->ast` at context switch), and `mach_exception_ast` clears `+0x3b0/+0x3b8` on entry — proving `ast_taken` never ran on those sleeping threads rather than port delivery failing. Pointing ADAM's RemoteCall at `dtappserviced` while continuously issuing `processes` queries directly drives its worker threads and makes `AST_GUARD` fire within seconds.
- **Carrier safety fuse (`soclose` early-return branch, defensive only)**: Immediately after opening our own socket-mbuf KRW carrier, we write `so+0x23c` in one 8-byte store to `usecount = orig + 0x100, retain = 1`. On `24A437` `soclose` (`sub_A75DCE4`), nonzero `retain` with pre-decrement `usecount > 2` takes a path that decrements usecount and unlocks without calling `soabort`/`sbflush`, eliminating self-inflicted `uipc_socket2.c:1768` reboot panics when Terminus exits or is SIGKILLed. Before normal teardown we restore the original `usecount`/`retain` in one 8-byte store and close officially (`close_clean_verified=True`, `active_after=0`).
- **Scope and limitations**: This is **borrowed root execution inside a pre-existing unsandboxed root daemon via user-mode RemoteCall**, not modification of our own `ucred` (SPTM read-only zone) and **not an SPTM bypass** (no page-table or SPTM protected memory writes). Our A15 module verified remote `getuid/geteuid`, root `open/write` and clean thread restoration; ADAM's `posix_spawn` results on A19 (Apple platform binaries like `/sbin/mount` run as root, untrusted third-party Mach-O binaries killed by Sandbox `hook..execve` `only launchd is allowed to spawn untrusted binaries`) are cited from ADAM's docs and were not re-run in our A15 batch. Our SPTM cross-owner / bypass goal remains unachieved and unaffected by this port report.
- **Licensing**: Derived module source under `rootassist_uid0/` is provided under **GPL-3.0** with its full `LICENSE` and explicit provenance to `Zichao-xu/ADAM` (`5594de0` / `0662112`). Documents and the stdlib verifier remain under the repository's MIT license.
