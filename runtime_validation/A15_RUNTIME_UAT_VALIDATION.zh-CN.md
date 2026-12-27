# A15 零售真机运行时验证：iOS 27.0 UAT 确认开启、沙盒 UAT 端点可达性与 26 秒满并发压测边界

**English version: [a15\_runtime\_uat\_validation.md](a15_runtime_uat_validation.md)**

> **先读状态声明（不夸大）**  
> 本文是对本仓库已发布的静态模型（`../static_model/`）与静态可达性报告（`../reachability/`）的**真机运行时补充**，数据全部来自一台**零售版 iPhone 14（`iPhone14,7`，A15 / T8110）**、系统 **iOS 27.0（`24A437`）**（该版本 SPTM 与 AGX 固件相关 UAT 代码与未修补的 27.2 beta 2 逐字节一致）。
>
> **本文证实的（硬证据）：**
>
> 1. **A15 零售真机上 UAT 在运行时确实开启**（`uat_mode == 1`，Private Mode），且 H 交接页 `micro_magic` 为未修版本 `0x4B1D000000000002`——不再依赖启动链熔丝推断。
> 2. **普通自签、沙盒 App（无任何私有 entitlement）** 能以 `clientType = 1` 打开 GPU 服务并真实走到父类 `IOGPUDeviceUserClient` 的 **0..55 选择子表**（0..55 的继承关系是本仓库 `static_model/` 与 `reachability/` 早已静态证明的结论；本文的新贡献是在**真机沙盒进程里实测打通**并校准出精确参数值）。
> 3. 打开 XNU `IOUAT` **自带的调试日志开关**后，从内核日志里**亲眼确认** `doMap`、`doUnmap`、`queueUnmap`、`commitUnmaps`、`prepareFWUnmap`（落在 `0xFFFFFFA0C...` UAT 窗口）以及 `setClientContextID`（ep10）/ `removeClientContextID`（ep11）真实执行。在一次 **26 秒不中断、内存平稳的并发压测**里，内核日志记录到 **`prepareFWUnmap` 56,183 次、`doMap` 114,086 次、`doUnmap` 226,701 次、`commitUnmaps` 392,419 次**。
>
> **本文没有证实的（诚实边界）：**
>
> - 在这轮 26 秒满并发（以及前后多组变体）下，**SPTM 零断言、零 panic、`UAT PPL ioctl` 零失败**。我们**没有赢得竞态、没有造成陈旧 TLB、也没有拿到任何 SPTM 提权原语**。
> - **本文不是可用的 SPTM 绕过 PoC（Not a working SPTM bypass PoC）**。本文提供的是：可达性证据、运行时 UAT 执行证据、精确参数 ABI，以及一个有约束价值的“实测阴性边界”（排除简单高并发盲撞模型）。



---

## 1. 可复现产物与离线自证（不含苹果固件）

本目录新增纯文本/源码/数据文件（未上传固件、IPA 或含隐私的原始日志）：

- `evidence_a15_runtime_uat.json` —— 脱敏后的机器可读实测数据、静态偏移、选择子表项与边界结果（已去掉设备 UDID、自签 Team ID 和所有个人标识）。
- `verify_a15_runtime_uat.py` —— 仅用 Python 标准库的离线自证脚本，校验交接页槽位几何关系（`0x20 + 24*65 == 0x638`）、表 A 链式指针与参数字段解码、输入尺寸约束、每秒调用速率和零 panic 边界一致性：
  ```bash
  python3 runtime_validation/verify_a15_runtime_uat.py   # 26/26 PASS
  ```
- `uat_iokit_trigger.m` —— **完全不含内核读写代码的独立用户态触发源码**，可直接放进任何自签 iOS App 编译运行，复现选择子自校准 + 26 秒 `pthread` 满并发压测（使用固定预分配的 Metal 缓冲池保持内存平稳；已通过 iPhoneOS SDK `clang -arch arm64e -fobjc-arc -fsyntax-only -Wall -Wextra` 零告警检查）。若想和我们一样用 `IOLog` 数出内核端点调用次数，需要**另有独立的内核写原语**把 `byte_FFFFFFF00AD97610` 按位 OR 置 `3`（该地址随构建而变）；没有它，`uat_iokit_trigger.m` 依然完整执行全部用户态 UAT 触发流程并打印计数。

---

## 2. A15 零售真机运行时 UAT 基线（运行时直读实证）

以下未加 slide 的静态 VA 均对应 `iPhone14,7` `24A437` kernelcache。实测系列运行时的 KASLR slide 为 `0x2f44c000`（首次基线侦察那次 boot 为 `0x44044000`——所有测量都使用 `静态VA + slide` 重定位后的地址）。

| 项目                                                            | 未加 slide 地址 / 偏移                        | 实测值                              | 含义                                                                     |
| ------------------------------------------------------------- | --------------------------------------- | -------------------------------- | ---------------------------------------------------------------------- |
| `uat_mode` 全局（`u32`）                                          | `0xfffffff00ad97600`                    | **`1`**                          | UAT 开启（XNU 多处 `cmp w9, #1` 走 UAT 激活分支）                                 |
| `IOUAT` 模式全局（`u64`，`IOUAT::getMode` `0xfffffff00a9ad984` 读取值） | `0xfffffff00ad97608`                    | **`1`**                          | `1` = **Private Mode**（`GFX_FW_SHARED_L2`）                             |
| H 交接页全局指针变量                                                   | `0xfffffff00ad58590`                    | 如 `0xffffffe5f85f0000`（随 boot 变） | 存放 `"GPU handoff region"` 映射后的内核 VA（DT `gfx-handoff-base`，大小 `0x4000`） |
| `H+0` 与 `H+8`（`micro_magic` 镜像）                               | `H+0`、`H+8`                             | **`0x4b1d000000000002`**         | 未修补交接协议版本（b3 改为 `...0003`）                                             |
| `H+24` 固件活跃 `context_id`（`u32`）                               | `H+0x18`（qword 值为 `0x00000000ffffffff`） | **`0xFFFFFFFF`**                 | 固件活跃上下文未登记为非 -1 值                                                      |
| `H+1592`（`0x638`）`powered_off`（`u8`）                          | `H+0x638`                               | **`0`**                          | UAT 处于**上电运行态**                                                        |
| `H+1608`（`0x648`）                                             | `H+0x648`                               | `0`                              | b3 新增 `G+129` 门闩核验读取的字节，27.0 不读                                        |

**H 页槽位几何关系（静态与实测一致）：**

- flush 槽位于 `H + 32 + 24 * ctx_id`（`ctx_id` 允许 `0..64`；EP10 校验 `ctx_id < 0x40`），共 **65 槽 × 24 字节**。
- 精确不变量：**`0x20 + 24 * 65 = 0x638`**——65 个槽位正好排到 `powered_off`（`H+0x638`）的起始位置，互不重叠。
- 每个槽：`+0` `u32 flush_state`、`+8` `u64 start`、`+16` `u64 size`。

### 观测用的内核读原语及其能力边界（如实交代）

内核读取借助移植到 **A15 `24A437`**（`hwxCPUSubtype = 5`）的 ANE KRW 研究代码（基于 Terminus 载体）完成：

- `write64Max`（UMAX 写，通过 plane 重定向保存的 X24）在初值为零的干净内存上能做**精确 64 位写入**。
- **A15 上 `zero64` 做不到持久干净的 0**：模型循环里确实先把目标写成 0，但后续 map 会把一个小整数 ID 残余写回目标。因此初始读上下文全部用**纯 `write64Max` 从初值全零的 scratch 建立**，绝不用 `zero64`。  
  |  |  |  |  |  
  | --- | --- | --- | --- |
- **任意精确内核写尚未打通**（`write_exact6` 在 A15 上 `loaded=1` 但落点检查 `chg=0`）。设置调试掩码 `byte_AD97610` 用的是 **`write64Max(old | 3)`**——因为对无符号整数恒有 **`max(old, old | 3) == old | 3`**，数学上严格等于按位 OR，绝不会把 1 位清成 0，也不会影响相邻 7 个字节（实测读回 `old=0` → `new=3`）。
- 每次压测前先用已知内核代码字节自证读数准确性（读 `textExecBase + 0x400 + slide`，每次精确返回 `0xd503201f14000a49`）。

**给同行的一条血淋淋安全警告（真机 panic 换来）：**  
千万不要对共享的 `host_statistics64` 缓存 `data_ptr` 指针用会留小整数残余的“清零”原语。缓存指针一旦瞬间变成小整数（例如 `0x4763`），**无关的后台其它 App** 查询 `host_statistics64(flavor=3)` 走缓存命中 `memcpy` 就会立刻整机 panic。要么只碰私有 scratch，要么指针严格单调递增写、缓存时间戳永久冻结（或直接像 Step 3b 之后那样完全不碰共享缓存）。

---

## 3. 选择子可达性纠偏（附真机验证过的精确 ABI）

### 3.1 为什么“18 个采样 selector 阴性”不能代表全部

`iogpufamily_27_0` 与 `agxg14p_27_0` 静态反汇编 + 真机调用证实：

- `IOGPU::newUserClient`（`0xfffffff009937110`，虚表槽偏移 `+0x468`）在 `clientType` 低 16 位 == **`1`** 时创建 **`AGXDeviceUserClient`**，== **`33`** 时创建 `IOGPUMemoryInfoUserClient`（后者实测能 open 但选择子返回 `0xe00002c2`，不走 UAT 路径）。
- `AGXDeviceUserClient` 自己只附加选择子 `0x107`（263），但它继承自 **`IOGPUDeviceUserClient`**，父类分发器（`0xfffffff00990d8f4`）对 **`selector <= 0x37`（0..55）** 查两张 24 字节步长的 `IOExternalMethod` 表：
  - 表 A：`0xfffffff007fdcbb0`（普通进程分支，无受限 entitlement）；表 B：`0xfffffff007fdd0f0`。
  - 表内函数指针为链式重定位编码，低 32 位 + `0xfffffff007004000` 精确还原函数 VA（例如 sel 6 的 `0x2906dd4` + `0x7004000` = `0xfffffff00990add4` `s_new_command_queue`）。

关系说明（不冒领本仓库自己已发过的静态结论）：早期公开工作曾给出采样 selector 阴性的可达性结论，而本仓库的 `reachability/` 与 `static_model/` 已经静态推导了 `clientType=1` 和继承父类 0..55 选择子表。本文在这里提供的是**真机沙盒实测确认**：在普通自签沙盒 App 里 `IOServiceOpen("AGXAccelerator", clientType=1)` 返回 `KERN_SUCCESS`（`IOServiceMatching("AGXAccelerator")` 会匹配具体子类 `AGXAcceleratorG14P` 实例），选择子 3、5 返回 `kr = 0`，并且 6/7/8/9 经参数校准后全部在真机跑通。

### 3.2 `IOExternalMethod` 分发器的严格相等铁律（最容易踩的假阴性坑）

表项在 8 字节函数指针后依次是四个 `u32`：`count0`（`+8`）、`size0`（`+12`）、`count1`（`+16`）、`size1`（`+20`），分别对应：

- `count0` = `scalarInputCount`，`size0` = `structureInputSize`，`count1` = `scalarOutputCount`，`size1` = `structureOutputSize`。
- **规则**：字段值等于 **`0xffffffff`（-1）表示可变/任意**；**任何非 `-1` 的值都做严格相等检查**（不相等直接返回 `0xE00002C2`，**根本不进方法函数体**）。
- 从 `s_new_resource` 反汇编逐指令核实的 `IOExternalMethodArguments` 偏移：
  - `+0x20` `scalarInput`、`+0x28` `scalarInputCount`、`+0x30` `structureInput`、`+0x38` `structureInputSize`（u32）；
  - `+0x40` `structureInputDescriptor`、`+0x48` `scalarOutput`、`+0x50` `scalarOutputCount`（u32）；
  - `+0x58` `structureOutput`、`+0x60` `structureOutputSize`（**u32 值**；`s_new_resource` 传 `x4 = args + 0x60` 并在 `new_resource` 里 `ldr w8, [x4]` 读这个 u32）。

表 A 四个核心选择子的实测表项：

| 选择子   | `count0` | `size0`      | `count1` | `size1`      | 入口函数（未加 slide）                                | 真机验证通过的 `IOConnectCallMethod` 传参                                                                                                             |
| ----- | -------- | ------------ | -------- | ------------ | --------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| **6** | `0`      | `0xffffffff` | `0`      | `0x10`       | `s_new_command_queue` `0xfffffff00990add4`    | `scalarInput=NULL, cnt=0`；`structIn` 非 NULL 且 `inSz` 精确等于队列尺寸；**`scalarOut=NULL, outCnt=NULL`**；`structOut` 非 NULL 且 **`outSz = 16`（恰好 16）** |
| **7** | `1`      | `0`          | `0`      | `0`          | `s_delete_command_queue` `0xfffffff00990b0d8` | `scalarIn` 非 NULL（`in[0]` u32 队列 ID）且 `cnt=1`；`structIn=NULL, 0`；其余输出全 `NULL`                                                                |
| **8** | `0`      | `0xffffffff` | `0`      | `0xffffffff` | `s_new_resource` `0xfffffff00990b16c`         | `scalarInput=NULL, 0`；`structIn` 非 NULL（建议 `inSz=0x100`）；`scalarOut=NULL, NULL`；`structOut` 缓冲配 `outSz=0x1000`                               |
| **9** | `1`      | `0`          | `0`      | `0`          | `s_delete_resource` `0xfffffff00990b2f4`      | 同选择子 7（`in[0]` 为资源 ID）                                                                                                                       |

> 我们曾给所有选择子传了 `scalarOutput` 非 NULL 且 `outputCnt = 4`、给 `sel 6` 传 `outSz = 64`：结果 `sel 6/8/9` 全部返回 `0xe00002c2`，跑了几百万次循环**一行内核方法体都没执行到**，H 页当然一动不动。改回精确表契约后立刻全部打通。这个坑足以让任何研究者误报“选择子不可达”。

### 3.3 真机实测参数值（27.0 `24A437`）

- **选择子 6（建队列）**：要求的 `structureInputSize`（`*(IOGPU + 624)`）= **`0x410`**（1040 字节）。`qIn` 全零（但必须非 NULL 指针！）即可创建成功返回 `kr = 0`，队列 ID 在 `structureOutput` 的第 0 个 qword（新连接首个 ID 为 `1`）。**选择子 7** 传 `in[0] = qid` 返回 `kr = 0` 删除成功。
- **选择子 8（建资源）**：对照 `IOGPUDevice::new_resource`（`0xfffffff00992a010`）伪代码核实 `IOGPUNewResourceArgs` 字段：
  - `+0` `u32 resType`（`0` 普通、`3` group、`64` virtual、`128` 特定地址、`130` IOSurface）；
  - `+20` `u32 flags`；`+24` `u64 protectionOptions`（`newResourceWithOptions` 要求 `< 0x10`）；
  - `+32`/`+40` 范围提示；`+56`/`+64` 是**客户端 CPU 虚拟地址/长度**（`newResourceWithClientBuffer` 拿它包装用户内存建 `IOMemoryDescriptor`，不是 GPU 地址）；`+72` `u64 size`（受 wire 上限检查）；`+80` 父资源 ID；
  - **资源 ID 在 `structureOutput + 36`（u32）**；`outSz` 校验为 `*(IOGPU+556) + 88 <= outSz`，传 `0x1000` 足够。
- **`sel 8` 实测结果**（`resType = 0`，`size(+72) = 0x4000`）：
  - `inSz = 0x58` 或 `0x60` 返回 `kr = 0xe00002bc`（过了入口 `>=0x58` 检查，但资源 `init` 拒绝该结构长度）；**`inSz = 0x100` 返回 `kr = 0`** 并返回有效 `rid`（从 1 开始递增），紧接着 **`sel 9` 删除返回 `kr = 0`**。
  - **单比特 `flags` 扫描**（`args+20` 每次一个位，`inSz = 0x100`，每个测 16 次建删）：
    - **16/16 全成功（以下 20 个值每个都 16/16 成功）**：`0`, `0x20`, `0x40`, `0x80`, `0x100`, `0x200`, `0x400`, `0x1000`, `0x2000`, `0x4000`, `0x8000`, `0x20000`, `0x40000`, `0x80000`, `0x100000`, `0x200000`, `0x400000`, `0x800000`, `0x1000000`, `0x2000000`。
    - **0/16 失败（干净失败、零泄漏）**：`0x800`（子分配标志 `args+21` bit `0x08` 置位但 `+80` 父资源 ID 为 0，驱动明确拒绝）、`0x10000`（`args+22` bit `0x01` ownership 分支干净失败）。  
      |  |  |  
      | --- | --- |
  - `resType = 128` 的多种客户端内存/区间/受限映射 flag 组合（含 `flags = 0x200000`、`0x200000|0x8000`）以及 `resType = 64`，在沙盒下全部返回 **`kr = 0xe00002be`**（资源工厂返回 NULL，干净失败）。说明靠 `sel 8` `resType=128` 直接在 `0xFFFFFFA0C...` UAT 窗口强塞 `mapAtAddress` 这条路**在普通沙盒里走不通**。
- **纯命名空间建删基线（Step 3b）**：17.752 秒内完成 **`1,704,628` 次 `sel 8/9` 资源建删**（0 失败、创建删除数完全相等）和 **`182,395` 次 `sel 6/7` 队列建删**（0 失败），手机没崩也没重启。说明纯命名空间并发对 SPTM 没压力。

---

## 4. 内核侧到达 UAT 端点的铁证（借驱动自己的日志开关）

为了摆脱“H 页快照看不出动静就怀疑根本没调进去”的困境，我们打开了 **XNU `IOUAT` 源码自带的调试掩码字节**：

- 符号：`byte_FFFFFFF00AD97610`（`iPhone14,7` `24A437` 静态 VA `0xfffffff00ad97610`），全内核**只有 17 个函数引用它，且全部是 `IOUAT` 自己的方法**。
- 位语义（逐函数核对伪代码确认）：
  - bit0（`& 1`）打开 **`doMap`**（`0xfffffff00a9adc84`）、**`doUnmap`**（`0xfffffff00a9ae1c0`）、**`prepareFWUnmap`**（`0xfffffff00a9ae574`）与 `createMappingInAperture` 的入口详细日志；
  - bit1（`& 2`）打开 **`commitUnmaps`**（`0xfffffff00a9acb50`）、`queueUnmap`、**`setClientContextID`**（`0xfffffff00a9ada3c`）、**`removeClientContextID`**（`0xfffffff00a9adb7c`）日志。  
    |  |  |  
    | --- | --- |
- 用精确 OR 写设为 `3`（`max(0, 0|3) = 3`，读回验证 `0x0 → 0x3`）。
- 日志通过 **USB** 用 `idevicesyslog -u <设备>` 实时落盘采集（USB 远比无线 `-n` 稳定，无线多次 `Exiting...` 断流）。


### 4.1 内核日志直接证明了什么

1. **普通 Metal 提交与 IOConnect 操作就在大量调用 `IOUAT doMap / doUnmap / commitUnmaps`**：在 compute 压测下 `commitUnmaps` 速率轻松达到 **每秒上万次（10,000～15,000/s）**。
2. **`prepareFWUnmap`（SPTM ep6/ep7 的 XNU 入口）确实被调用了，且地址精确落在 UAT range class 9 窗口**——与 AGXG14P `AGXSecureGart::unmapFromThisGart`（`0xfffffff0081efeac`）里的静态判断条件（`v6` 在 `0xFFFFFFA0C0000000` 到 `0xFFFFFFA17FFFFFFF` 之间且 `map+88` bit `0x08` 未置位）严丝合缝。真实日志行（`%p` 指针在 iOS 统一日志里被系统脱敏编码，`virt` 和 `length` 明文打印）：
   ```
   kernel[0] <Notice>: IOUAT prepareFWUnmap:1025: *** IOUAT object <...> prepareFWUnmap entry virt:FFFFFFA0C04A0000 length: 0x4000
   kernel[0] <Notice>: IOUAT prepareFWUnmap:1025: *** IOUAT object <...> prepareFWUnmap entry virt:FFFFFFA0C0918000 length: 0x40
   ```
   实测长度包含 `0x4000`、`0x8000`、`0xC000` 整页级别，以及 `0x40`、`0x80` 的小段元数据长度。
3. **上下文 ID 端点（ep10/11）确实执行，但在默认负载下频率极低**：
   ```
   kernel[0] <Notice>: IOUAT setClientContextID:728: *** Setting CTXID for IOUAT object <...> to 10
   kernel[0] <Notice>: IOUAT removeClientContextID:748: *** Removing CTXID for IOUAT object <...>
   ```
   - 实测分到 `ctx_id = 9` 和 `10`（都在 ep10 的 `ctx_id < 0x40` 合法范围内）。
   - `setClientContextID`（`0xfffffff00a9ada3c`）在拿 `this+40` 实例锁**之前先调用 `commitUnmaps()`**，与静态分析完全一致。

---

## 5. 26 秒不中断满并发压测（Step 7）：精确数字与阴性边界

### 5.1 为什么前面的版本会闪退——如何彻底排除假崩溃

前几版压测跑到一半 App 消失，系统日志（`CoreDiagnostics`）写明了真正死因——**jetsam 内存超限，不是 SPTM**：
```
Process Terminus [pid] killed by jetsam reason per-process-limit
```
无节制的 Metal 缓冲分配让 CPU 提交速度远超 GPU 完成速度，进程 `phys_footprint` 几秒内冲破单进程内存上限，被系统发 SIGKILL（内核打 `IOUAT taskDied` 清理日志，没有普通用户态异常 `.ips` 文件）。此外我们还踩了两个工程坑：
- **GCD 全局队列线程池饥饿**：把 12 个死循环 IOConnect 任务先塞进全局并发队列后，后塞进去的 4 个 Metal 任务因 iOS 全局队列不超卖线程（受 6 核 CPU 线程数限制）**在 8 秒窗口里一次都没轮上**（`gpu` 计数为 0）。改用 **`pthread_create`** 真线程后解决。
- **水位暂停死锁**：设“内存超上限就暂停所有 worker”后，驱动和 Metal 堆缓存**在暂停时根本不释放内存**，占用永远降不回恢复水位，导致 90% 以上时间都在睡觉。

**Step 7 的干净设计：** 开线程前在主线程**一次性预分配 64 个 Private `MTLBuffer`** 放进固定池，worker 循环里**绝不新建缓冲对象**（只复用池内缓冲提交 compute，命令缓冲对象轻量且每个线程用 16 槽在飞环 + `waitUntilCompleted` 严格限长），14 个真实 **`pthread`**，**完全没有任何暂停限流逻辑**。

### 5.2 Step 7 实测数据（原封不动取自真机报告与 USB 内核日志）

- **总时长**：`26.646` 秒全程满速压测；**进程内存占用全程锁平**：采样值依次为 `63, 65, 72, 69, 68` MB（起始 25 MB）。零 jetsam、零闪退、零重启。
- **用户态计数**：
  - `sel 8/9` 资源建删：各 **`826,051`** 次（创建数 == 删除数，**0** 失败）；
  - `sel 6/7` 队列建删：各 **`28,227`** 次（**0** 失败）；
  - Metal compute 提交：**`550,720`** 次（**0** Metal 异常）。
- **压测阶段内内核 `IOUAT` 日志计数**：
  | 内核方法 | 阶段内调用次数 | 26.65 秒平均速率 |
  |---|---|---|
  | `prepareFWUnmap`（通往 SPTM ep6/7） | **56,183** | **约 2,109 次/秒**（每秒峰值 1,800～2,500） |
  | `doMap`（通往 ep4/5） | **114,086** | 约 4,280 次/秒 |
  | `doUnmap`（通往 ep8/9） | **226,701** | 约 8,500 次/秒 |
  | `queueUnmap` | **226,719** | 约 8,500 次/秒 |
  | `commitUnmaps`（通往 `pmap_iommu_unmap`） | **392,419** | **约 14,700 次/秒** |
  | `setClientContextID`（ep10） | `1` | 上下文 GART 一次分配反复复用 |
  | `removeClientContextID`（ep11） | `0` | 该窗口内没有上下文 GART 释放 |

### 5.3 结论：一个边界清晰的阴性结果（不是绕过）

- 全程 **`sptm_panics = 0`**、**`sptm_assertion_strings = 0`**、**`uat_ppl_ioctl_failures = 0`**、`Failed to verify TLBI` 为 0（该字符串只有 b3+ 才有，27.0 本就没有）。
- 在压测**进行中**（worker 不停）采的 H 页快照（读 `H+0x10`、`H+0x18`、9 号槽 `H+0xF8`、10 号槽 `H+0x110`——正好对应日志里分到的 CTXID 9 和 10）全部保持：
  - `H+0x10`（Dekker 字节）= `0`、`H+0x18`（低 u32 为 `H+24` 活跃 ctx）= `0xFFFFFFFF`、9/10 号槽 `flush_state` = `0`，`powered_off` = `0`。

**为什么 H 页 flush 槽全 0 与静态 SPTM 代码完全自洽（而不是 `prepareFWUnmap` 没跑）：**
1. 内核日志已经直接证明 `prepareFWUnmap` 进了 **56,183 次**，入口真实性无可争议。
2. 按我们对 27.0 EP7（`0xfffffff0270ad5a4`）逐行反汇编结论，当批次完成且 `state+56` bit0 请求 TLBI 时：
   - **只要 `powered_off & 1`，或者 `(state->type & 5) != 0 且 H->active_ctx != ctx_id`**，SPTM 立刻把 `flush->start` 写成带 **`0xDEAD...`** 高位的值、把 **`flush_state` 直接写成 `2`** 并返回 `0`——根本**不经过 `flush_state = 1`**，XNU `prepareFWUnmap` 因此返回 `false`，AGX 也不会往固件 256 环里插 flush 请求。
   - 由于实测 `H+24`（固件活跃 ctx）全程是 **`0xFFFFFFFF`**（而固件里写 `H+24` 的 setter 在静态引用里甚至没有直接调用者），任何 `type&5 != 0` 且 `ctx_id` 是小整数的 state object 都会走这条**立即写 `2` 的快捷路径**，外部永远看不到 `1`。
   - 就算走 `flush_state = 1` 的正常路径，固件 `_rtk_mmu_uat_flush_request` 消费后写 `2`、EP9 phase 3 再清回 `0`，整个闭环也是**亚毫秒级**。我们用每词约 0.5 秒的内核读、隔几秒采一次快照，撞不到 `1` 是统计上完全正常的。

---

## 6. 这些结果对 b3 补丁方向意味着什么（收敛假设，不脑补）

结合运行时阴性边界与静态 diff（b3 真正加 `G+129` 核验块的是 **ep3 `UNMAP_TABLE`、ep7 `PREPARE_FW_UNMAP_CONTINUE`、ep9 `UNMAP_CONTINUE`、ep11 `REMOVE_CTX_ID`**，外加非 UAT 表的 `SPTM_FUNCTIONID_RETYPE`）：

1. **同一个 `state_object` 上的端点并发早就被 SPTM 自己的 CAS 门闩锁死了。** 每个 UAT 端点先对 `state+26` 做 CAS（`expected → 1`），不符立刻 panic。我们打出几十万上百万次 XNU map/unmap/`prepareFWUnmap` 却没有一次门闩 CAS panic，这与 XNU 的 `IOUAT` 实例锁、`commitUnmaps` 批处理以及 `48864/48865`（SET/REMOVE_CTX）额外持有的全局锁 `qword_AD84E98` 串行化是一致的。
2. **单纯把 `prepareFWUnmap` + map/unmap 频率堆高，撞不进 b3 保护的那个窗口。** 虽然 `48870`（PREPARE_FW_UNMAP）和 `pmap_iommu_map/unmap` 不进 `qword_AD84E98` 全局锁，它们高并发交错依然没有触发 SPTM 报错。b3 真正补的是：**CPU 侧 `TLBI + dsb` 之后，到 GMMU 硬件 TLB 失效真正完成之前的时间差**——以及 SPTM 与 **GPU 固件/GMMU** 跨处理器域对共享标志和页表的并发推进。iOS 27.0 缺的就是这个硬件同步核验，默认假设 CPU `dsb` 后 GMMU 已经失效完成。
3. **Step 7 没有变化到（因此仍属未验证假设，不冒充成果）的三个维度：**
   - **GPU `idle/wake`（`H+1592 powered_off`）翻转与 UAT 卸载的交错**：Step 7 把 GPU 喂得太满，`powered_off` 一直为 `0`。固件 `__rtk_mmu_uat_idle` / `__rtk_mmu_uat_wake` 无锁写 `H[1592]`（1/0），而 SPTM EP7 和 EP9 phase 3 也无锁读 `powered_off`。若 `powered_off` 在 EP7 与 EP9 之间翻转，EP9 的 `flush_state` 检查语义就会改变。
   - **跨不同上下文 GART 的 EP10/11（`SET/REMOVE_CTX_ID`）分配回收**：Step 7 队列全部落在默认共享上下文 GART 上（`setClientContextID` 仅 1 次、`removeClientContextID` 为 0），EP11 的 `flush_state` 断言（`uat.c:3623`）和无锁 `H+24` 检查（`uat.c:3705`）根本没被并发压到。静态代码里 `AGX3DCommandDescriptor` 的 `desc+577` bit0 和 `AGXIOSurfaceSharedEventCommandDescriptor` 是分配 context ID 的驱动入口。
   - **整页下级页表回收（`ep3 UNMAP_TABLE`）**：16KB 页内 PTE 建删很少把一整张下级页表清空。只有跨更大连续区间、让 L2/L3 表页变空的映射释放，才更可能高频走到 EP3/EP2。
   - **固件跳过 cache 维护的分支**：固件 `_rtk_mmu_uat_flush_request` 在 `ctx_id` 既不是 `64` 也不等于固件当前活跃上下文镜像时，会**跳过 `_rtk_cache_clean_invalidate` 但仍把 `flush_state` 写成 `2`**。这会不会造成可利用的陈旧缓存/TLB 状态，取决于能否触发特定上下文激活条件（本次压测未实现）。

---

## 7. 平台边界与防误报排坑清单（给后续研究者的建议）

- **VPhone（`vresearch101` 研究虚拟机）不能用来验证这条路线**（我们在一台 `27.0.1` `24A446`、`variant=jb` 的 VPhone 实例上核实过）：
  - kernelcache 里**没有 `AppleH11ANEInterface`**（ANE KRW 载体无从下手）；
  - 显卡是 **`AppleParavirtGPUIOGPUFamily`**（半虚拟化显卡，不是真机 AGX GART / 固件 256 环 / GMMU 时序）；
  - 固件目录里放的是 **`txm.iphoneos.research.im4p`**，没有零售 SPTM 镜像。
  结论：VPhone 最多只能拿来做 UI/选择子冒烟，**SPTM 和 ANE 验证必须在真机上做**。
- **判 Oracle 前，先排除下面三类“假 SPTM 崩溃”**（我们自己都踩过，社区复现时极易误报）：

  | 崩溃类型 | 识别特征 | 本质与意义 |
  |---|---|---|
  | **Jetsam `per-process-limit` 内存杀** | 无普通异常 `.ips`（或有 jetsam 记录）；日志出现 `Process <name> [pid] killed by jetsam reason per-process-limit`；内核 `IOUAT` 紧接着打一串 `taskDied` | App 自己内存超预算被系统杀。纯用户态现象，**与 SPTM 无关** |
  | **共享 `host_statistics64` 缓存指针被污染** | `panic-full` 崩在**别的 App 进程**（如短视频/后台进程）的 `memcpy` 内，栈在 `host_statistics64`，`far` 是很小的整数（如 `0x4763`） | 你的内核写原语把共享缓存指针改成了小整数。属于测试工具自伤 |
  | **KRW scratch 地址未映射** | `panic-full` 崩在 `aned` 内核工作线程读写 scratch 偏移附近（缺页 ESR `0x96000007`） | 选的 scratch 页运行时不可写/未映射（例如链接器启动期数据段 padding 不是有效 scratch） |
  | **目标 SPTM UAT 竞态 Oracle** | SPTM/内核 panic 或重启，panic 字符串或调用栈含 `uat.c`、`sptm_uat_*`、`state_guard_release`、`VIOLATION_UAT`，具体断言点如 `2729`（EP7 flush_state 非零）、`3460`（EP9 flush_state 仍为 1）、`3623`（EP11 flush_state 非零）、`3705`（EP11 读到 `H+24 == ctx`）、`3153/3178`（PTE/AttrIndx 断言），或 b3+ 上的 `Failed to verify TLBI` | 真正的 SPTM 侧断言/并发 Oracle——立即保存 `panic-full` 和设备本地进度日志再下结论 |


---

## 8. 同日追加（2026-12-27）：Step 8 —— SharedEvent 与 GPU 忙闲占空比边界实测

针对第 6 节列出的两个未验证假设，我们在同样“预分配 64 缓冲池、无暂停、`pthread`”的稳定框架下又测了两组（进程内存采样 49～60MB，全程零闪退、零重启）：

- **Phase A —— `MTLSharedEvent` signal/wait 同步风暴**：共编码 **109,596** 条 `encodeSignalEvent`（`encodeWaitForEvent` 等待本线程早已发出的旧值保证不阻塞）。在 17.544 秒压测窗口（含压测进行中的 H 快照，worker 全程不停）内核日志记录到 `prepareFWUnmap` **61,913** 次、`commitUnmaps` **435,043** 次——但 **`setClientContextID` 依然只出现 1 次**（最初建上下文那一次），`removeClientContextID` 为 0。说明普通用户队列的 Metal SharedEvent 同步**不会**分配新的上下文 GART，也驱动不了 EP10 上下文 ID 分配。
- **Phase B —— GPU 忙闲占空比（150ms 忙 / 400ms 完全不发 Metal 任务的闲窗）叠加不中断的 IOConnect 建删**：在闲窗里 IOConnect 的 map/unmap 流量照跑，17.603 秒窗口内核日志记录到 `prepareFWUnmap` **65,471** 次、`commitUnmaps` **457,440** 次（速率与连续负载相当）。但 **`H[1592]` `powered_off` 在所有快照里全程保持 `0`**——包括我们 App 完全不发任何 Metal 任务时的 3 次安静基线采样。原因只能是系统合成器/电源策略让 GPU 保持唤醒，或固件 idle 超时远大于 400ms：靠这种用户态安静间隔**碰不到固件 `__rtk_mmu_uat_idle`（写 `H[1592]=1`）**。

两组的边界结果依然是 **SPTM 零断言、零 panic、`UAT PPL ioctl` 零失败**。结合此前多次观察到的现象（零星 `removeClientContextID` 伴随进程 `taskDied` 时出现单秒上千次的 `prepareFWUnmap` 集中爆发），剩余最值得试的方向收敛到：**真实上下文 GART / 连接生命周期的集中创建—销毁清理脉冲**，以及不同上下文 GART 上真正的 EP10/11 context ID 分配回收，而不是平稳态的用户内存分配流量。


---

## 9. 同日追加（2026-12-27）：Step 9 —— 连接高频开/关生命周期压测与 SPTM sysctl 探测

- **SPTM 事件计数器 sysctl 在零售 27.0 上并未注册**：内核二进制里虽然有 `kern.sptm.event_counters.*`（`UAT_UNMAP_PROCESSED`、`UAT_UNMAP_MARKED`、`UAT_UNMAP_UNMARKED`、`RETYPES`、`SWWA_TLBI_ALL`、`SWWA_TLBI_ASID`）这 6 个字符串，但沙盒里 `sysctlbyname` 实测返回 **`errno = 2`（`ENOENT` 节点不存在）**，而不是沙盒拒绝的 `EPERM`（1）。二进制里有字符串不等于 sysctl 节点开放。
- **沙盒可直接读 IORegistry GPU 遥测**：`IORegistryEntryCreateCFProperty` 读 GPU 加速器的 `PerformanceStatistics` 无需任何 entitlement，能拿到 `Device/Renderer/Tiler Utilization %`、`Alloc system memory`，以及最关键的 **`recoveryCount` / `lastRecoveryTime`（GPU 复位/恢复计数与时间）**——以后不用 KRW 也能监控压测有没有触发 GPU 重启恢复。
- **用户客户端高频开-建-删-关生命周期压测**（5 个线程循环 `IOServiceOpen(ct=1)` → 建 1 队列 + 2 资源 → 全部删净 → `IOServiceClose`，同时叠加常驻连接的 UAT map/unmap 和 Metal compute）：
  - 完成 **9,750 次完整连接开关循环，0 次打开失败，零资源泄漏**（资源创建/删除账目精确配平）。
  - 内核日志在 P2 阶段记录到 **19,179 次 `IOUAT init` 和 9,577 次 `taskDied`**，以及 `prepareFWUnmap` **40,886** 次、`commitUnmaps` **380,953** 次；P3 又记录到 `prepareFWUnmap` **26,062** 次。**单秒峰值**达到 **`prepareFWUnmap` 1,646 次/秒、`commitUnmaps` 19,718 次/秒**，全程 **`AGXk` 固件环超时日志 0 条、SPTM 零断言、零 panic**。
  - 关键结论：高频开关 `clientType=1` 连接确实把 `IOUAT` 的 init 与 `taskDied`/释放清理路径刷出了几千上万次，但日志显示这些连接释放时卸载的地址是 `0x6FFFFF8000` 这类**非 UAT range class 9 窗口**地址，`removeClientContextID`（ep11）在 P2/P3 阶段内依然为 0——普通连接的上下文清理走的不是持有 context ID 的特殊上下文 GART。

> **方法学附注（防假阳性）**：本轮尾部曾有一组快照把辅助读函数的输出缓冲预置为 0 而未检查其成功返回值，导致那一轮读失败被打印成全 0（连不变魔数也变成 0），本文已将其作为仪器读数失败剔除，不计入任何内核状态变化。任何用 KRW 做动态观测的研究者都应先判断读取成功标志再解释 0 值。
