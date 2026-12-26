# iOS 27.0 UAT / SPTM 触发可达性全链路打通报告（最后一跳完成）

日期：2026-12-26  
分析基线：全部使用 **iOS 27.0 (24A437) 原生 A15 (`iPhone14,7` / `d27ap`) 二进制**，未依赖 b2 地址外推：
- `com.apple.AGXG14P`：全量反编译 **3,222 / 3,222** 成功（`kdiff/decomp_work/agxg14p_27_0/`）
- `com.apple.iokit.IOGPUFamily`：全量反编译 **2,215 / 2,215** 成功（`kdiff/decomp_work/iogpufamily_27_0/`）
- `com.apple.kernel`：本会话完成全量反编译 **20,579 / 20,610** 成功（`COMPLETE.flag` 已生成，`kdiff/decomp_work/kernel_27_0/`）

证据索引 JSON：`kdiff/uat_reachability_27_0_evidence.json`

---

## 0. 结论速览

> **【2026-12-26 勘误更新】**：本文早期版本按错位偏移读取 SPTM UAT 端点表（把 `0x...1c0e0` 的 `name` 字段当表头），导致“b3 加锁的是 ep2/6/8/10、ep11 未加锁”的错误结论。现已按真实表结构 **`0xfffffff02701c0d0` 起 `{fn@0, flags@8, name@16}`**（14 项函数内 `sptm_uat_*` 字符串与名字 100% 互证）修正如下。完整状态机、锁域、固件环消费链与 3 组交错模型见新报告 **[`../static_model/UAT_STATIC_MODEL_COMPLETE_27_0.md`](../static_model/UAT_STATIC_MODEL_COMPLETE_27_0.md)**（附纯标准库自证脚本，9/9 PASS）。

普通进程通过 IOKit `IOConnectCallMethod` 在 GPU UserClient 上发起操作，到 **SPTM UAT 4 个被 b3 加新门控核验块的端点（`UNMAP_TABLE` ep3、`PREPARE_FW_UNMAP_CONTINUE` ep7、`UNMAP_CONTINUE` ep9、`REMOVE_CTX_ID` ep11）** 以及非 UAT 的 **`SPTM_FUNCTIONID_RETYPE`** 之间的调用链，现已在 27.0 原生地址上闭合：

1. **`AGXDeviceUserClient` 继承 `IOGPUDeviceUserClient`**，只拦截一个附加选择子 `0x107`（263），其余全部转交父类 `IOGPUDeviceUserClient` 的 **0..55（0x37）号选择子表**。IvanIVGrozny 看到的 18 分支功耗/采样表实际属于 **`AGXArmFirmwareASC`**，不是 UserClient。选择子 6 `s_new_command_queue`、7 `s_delete_command_queue`、8 `s_new_resource`、25 `s_submit_command_buffers` 在表 A 与表 B（`gpu-restricted` 受限表）中**均未被封锁**，且普通无 `gpu-restricted` entitlement 进程使用完整表 A。打开 `IOGPU` 服务的 `clientType` 已静态确认为 **`1`**（`IOGPU::newUserClient` `0xfffffff009937110`，虚表槽 `+0x468`；`33` 则创建 `IOGPUMemoryInfoUserClient`）。
2. **AGX 侧 UAT 路径开关 `byte_FFFFFFF00ADE5928` 默认恒为 1**：由 `AGXAccelerator` 基类构造函数以 `STRH W8(=1)` 唯一写入 `AGXAccelerator+67920` 的字节 0，使 `AGXSecureGart`/`AGXGartG14` 默认调用 **XNU `IOUnifiedAddressTranslator`（IOUAT）**。
3. **四个 b3 新增核验端点的 XNU 路径与锁域**（`commitUnmaps()` 在多个入口中先于 IOUAT 实例锁执行，已原生确认）：
   - `UNMAP_TABLE`（ep 3，`0xae534`）：经 `IOUAT::commitUnmaps` → `pmap_iommu_unmap_internal` → 页表辅助 `0x3675b4` → GENTER ep 3（注意：它是 4 个 b3 新加核验的端点之一，位于清 `*ttep=0` 后的 `sub_AC080` TLBI 之后）。
   - `PREPARE_FW_UNMAP_CONTINUE`（ep 7，`0xad5a4`）：`AGXSecureGart::unmapFromThisGart`（仅对 VA 在 **`0xFFFFFFA0C0000000..0xFFFFFFA17FFFFFFF`** 且 `map+88&8==0` 的映射）→ `IOUAT::prepareFWUnmap`（`0x9ae574`）→ `pmap_iommu_ioctl`（`48870`/`0xBEE6`）→ GENTER ep 6（尾部直接调 ep7）与循环 ep 7。
   - `UNMAP_CONTINUE`（ep 9，`0xac614`）：`IOUAT::doUnmap` / `commitUnmaps` → `pmap_iommu_unmap`（`0x367180`）→ GENTER ep 8/9。AGX 在 `prepareFWUnmap` 返回 true 时还会先向 `AGXArmFirmwareASC` 的 256×24B 环写入 `AGFAMemDescriptorEntry`（槽 `+552` → `insertNewMappingEntry`）并用槽 `+568` `blockForRingEmpty` 等固件消费完；固件侧由 `sub_29230` 消费该环、通过 `GENTER` 发 opcode 33 调 `_rtk_mmu_uat_flush_request` 完成 cache clean 并置 `flush_state=2` 后才推进读指针。
   - `REMOVE_CTX_ID`（ep 11，`0xabc74`）：`IOUAT::removeClientContextID`（先 `commitUnmaps` 再拿 `IOUAT+40`）→ `pmap_iommu_ioctl`（`48865`/`0xBEE1`）→ GENTER ep 11。

**锁域精确补充（新核实）**：12 个 UAT 端点都先 CAS 抢 `state+26` 门闩（期望态不符即 SPTM panic），且 XNU `pmap_iommu_ioctl` 对 `48864 SET_CTX` 与 `48865 REMOVE_CTX` **额外持有全局锁 `qword_AD84E98`**；因此同一 `state` 或 ep10↔ep11 并发不会安静成功。未被这些锁挡住的是 **SPTM CPU ↔ GPU 固件（RTK drain 线程/事件循环、GXF idle/wake）/ GMMU** 的跨域并发，以及**不进入 `qword_AD84E98` 全局锁的 `prepareFWUnmap`(48870)、`map`/`unmap` 在不同 `IOUAT` 实例/不同 `state_object` 间共享 `H` 全局状态**。

b3 新增块的准确位置是 **上述 TLBI（`sub_AC080` 或 ASID TLBI）+ `dsb` 之后**，做 `G+145` 全局 CAS 门闩 + DAIF 屏蔽 + 检查 `H+1608` 与 GMMU `0x204017038` bit 16（同时置位则 panic `"Failed to verify TLBI"`），由 DT `verify-gmmu-tlbis-at-sync`（b3 DT 才加 `=1`）门控；27.0 无此代码。

---

## 1. UserClient 可达性与选择子（纠正公开“18 selector 阴性结论”）

### 1.1 继承与虚表证据（27.0 原生地址）
- `IOGPUDeviceUserClient` 元类存储地址：`0xfffffff00aee1648`（元类初始化 `sub_FFFFFFF00990DB44`），实例分配 `sub_FFFFFFF00990A3F0`（类大小 304，实例主虚表 `0xfffffff007fdc538`）。
- `AGXDeviceUserClient` 元类初始化 `sub_FFFFFFF008192CA8`：
  `OSMetaClass(&qword_FFFFFFF00ADE21A0, "AGXDeviceUserClient", off_FFFFFFF007C9A040, 312)`。
  `off_FFFFFFF007C9A040` 的 GOT 链式修复字解码后为 **`0xfffffff00aee1648`**，正是 `IOGPUDeviceUserClient` 的元类全局指针——**父类继承关系由二进制直接证明**。
- `AGXDeviceUserClient` 实例虚表指针：`0xfffffff007c88188`（由分配函数 `sub_FFFFFFF008192C28` 写入对象首字段）。
- `AGXDeviceUserClient::externalMethod` 槽位（虚表字节偏移 `0x540`）指向 AGX 覆盖函数 **`0xfffffff008192AB0`**，其完整机器逻辑：
  ```asm
  CMP   W1, #0x107               ; selector == 263 (0x107) ?
  ADRL  X8, unk_FFFFFFF007C88BE0 ; AGX 自带单方法表
  CSEL  X4, X0, X4, EQ           ; 仅 selector==0x107 时替换 target/表
  CSEL  X3, X8, X3, EQ
  LDR   X8, off_FFFFFFF007C9A130 ; 父类虚表指针 -> 0xfffffff007fdc528
  ADD   X6, X8, #0x550
  LDR   X16, [X8, #0x550]        ; 0xfffffff007fdc528 + 0x550 = sub_990D8F4
  BRAA  X16, X17                 ; 尾调用 IOGPUDeviceUserClient 的方法
  ```
  已用 `io.readq(0xfffffff007fdc528 + 0x550)` 直接验证目标为 **`0xfffffff00990d8f4`**（`IOGPUDeviceUserClient` 的分发函数）。

### 1.2 父类分发器与精确选择子编号
`sub_FFFFFFF00990D8F4`（在 `IOGPUDeviceUserClient` 主虚表 `0x7fdc538 + 0x540` 处）逻辑：
- 要求实例使能字节 `this + 0x100`（`LDRB W9, [X0,#0x100]`）为 1（标准 `IOServiceOpen` 打开流程 `deviceUserClientStart` 成功路径设置；`deviceUserClientStart` 在 `0xfffffff00990d4d0`，内部创建 `IOGPUDevice` 存于 `this+288`，函数内未见额外特权拒绝）。
- 对 **`selector <= 0x37`（0..55）**，按字节 `this+0x103` 选择两张 **24 字节步长**（`IOExternalMethod`：`fn` + 4 个 32 位参数计数/尺寸字段）方法表之一：
  - 表 A：`0xfffffff007fdcbb0`
  - 表 B：`0xfffffff007fdd0f0`
- 机器码用 `MOV W9, #0x18; UMULL` 计算 `table + selector*24`。

已核验两张表在关键槽位上函数指针完全一致，选择子编号为：

| 选择子（十进制 / 十六进制） | 静态入口函数（27.0 IOGPUFamily VA） | 作用（由字符串/调用验证） |
|---|---|---|
| **6 / 0x6** | `0xfffffff00990add4` | `IOGPUDeviceUserClient::s_new_command_queue`（结构输入大小需等于 `*(IOGPU+624)` 且 ≥ `0x408`） |
| **7 / 0x7** | `0xfffffff00990b0d8` | `IOGPUDeviceUserClient::s_delete_command_queue` |
| **8 / 0x8** | `0xfffffff00990b16c` | `IOGPUDeviceUserClient::s_new_resource` |
| **9 / 0x9** | `0xfffffff00990b2f4` | 按资源 ID 从 `IOGPUDevice` 命名空间移除资源（调用 `sub_9928F84` → 对象虚槽 176） |
| **25 / 0x19** | `0xfffffff00990b4fc` | `IOGPUDeviceUserClient::s_submit_command_buffers` |
| **263 / 0x107** | `0xfffffff008192ae4`（AGX 特殊表 `0x7c88be0`） | AGX 自身附加选择子（操作 `this+0x120` 对应对象的标志/字段） |

选择子 8 的内部调用链：
```
IOConnectCallMethod(selector = 8, structureInput = IOGPUNewResourceArgs ...)
  → s_new_resource (0x990b16c)
      (若走共享内存参数描述符分支，会先 IOMemoryDescriptor map (+232))
  → sub_990DA24
  → IOGPUDevice::new_resource (0x992A010)
```
`IOGPUNewResourceArgs` 已确认的字段布局（从 `new_resource` 伪代码）：
- `+0`：`u32 resType`（`0` 普通缓冲/资源，`3` resource group，`64` virtual resource，`128` 特定地址映射资源，`130` IOSurface 资源）。
- `+20`：`u32 flags`：
  - bit `0x2000`（`+22` 字节 bit `0x20`）：`resType == 128` 时选择 **`IOGPUResource::newResourceWithClientAddressRanges`**（`sub_99176C0`）。
  - bit `0x8000`（`+21` 字节 bit `0x80`）：在 `newResourceWithOptions` / `newResourceWithClientAddressRanges` 中用于选择调用 **`IOGPU`/`AGXAccelerator` 虚槽 `+1504`**（受限区间映射 `createRestrictedRangeMapping`）。
- `+21` bit `0x08`：子分配（suballocation）标志，需配合 `+80` 父资源 ID。

---

## 2. AGX 驱动 UAT 模式与 GART 类层次（纠正方向性误判）

### 2.1 `AGXSecureGart` 是基类，`AGXGartG14` 是实际分配类
通过元类构造参数（`OSMetaClass(this_storage, name, super_metaclass, class_size)`）在 27.0 `sub_1CDDC0` / `sub_1F2C64` 中直接读出：
- `"AGXSecureGart"`（大小 768）的父类元类是 `&unk_FFFFFFF00ADE3B08`；它本身是 **`"AGXGartG14"` 的父类**：
  `OSMetaClass(&qword_FFFFFFF00ADE29E0, "AGXGartG14", &unk_FFFFFFF00ADE3AE0 /*AGXSecureGart*/, 768)`。
- `AGXSecureGart` 元类的 `alloc()` 虚槽（metaclass vtable `0x7c92ba8 + 104`）指向 **`sub_1F2BB4`（`return 0;`）**——抽象/基类工厂不直接分配。
- 实际分配 `AGXGartG14` 的元类 `alloc` 为 **`sub_1CDB50`**（分配 768B，主虚表 **`0xfffffff007c8cd20`**）。
- `AGXAccelerator` 虚槽 **`+2136`**（`sub_1CB868`）= 通过 `qword_FFFFFFF00ADE29E0`（`AGXGartG14` 元类）元类 `+104` 分配新 `AGXGartG14`。

### 2.2 `byte_FFFFFFF00ADE5928` = 1（走 XNU `IOUAT`，非 AGXUATSingleStage）
- 该全局字节在两个启动/配置函数中被赋值：
  - `sub_1CCAE4`：`byte_FFFFFFF00ADE5928 = *(_BYTE *)(a1 + 67880 + 40) & 1;`（即 `AGXAccelerator + 67920` 的 bit 0）
  - `sub_1D2AC4`：同上。
- 用精确 ARM64 存储指令掩码（区分 `STRB`/`STRH`/`STR W`/`STR X`/`STR D`/`STR Q` 并跟踪寄存器与栈溢出）扫描 **全部 3,222 个函数**，覆盖 `this+67920` 的写入**只有一条**：
  - 地址 `0xfffffff0081cd064`，位于 `AGXAccelerator` 基类构造函数 `sub_1CCF94`：
    `STRH W8, [X23, #0x360]`（`X23` 相对 `this` 偏移使有效地址为 `this + 0x10950 = this + 67920`），其中 `W8 = 1`（`0x1cd048: MOV W8, #1` 后未改写）。
  - `STRH` 小端写两字节：低字节（`this+67920`）= **`1`**，高字节（`this+67921`）= `0`（后续 `sub_1CCDA8`/`sub_1D2D98` 把 `67921` 置 1，与 67920 无关）。
- **因此 27.0 A15 上 `byte_FFFFFFF00ADE5928 = 1`**：
  - `AGXSecureGart::initInner`（`0x1f1e4c`）调用 `sub_20A52C`/`sub_20A53C` → XNU `IOUAT` 创建/注册桥（`registerTaskForService` 等）拿到 XNU `IOUnifiedAddressTranslator*` 实例，存入 holder `+16`（`v23[2]`）。
  - 若走 `AGXUATSingleStage` 的 0 分支才会创建 `AGXUATSingleStage`（metaclass `ADE5978`）并走 `sub_2044B0`/`sub_204E04`/`sub_204308`（自写上下文描述符 + `TLBI`），在默认 A15 路径下**不进入该分支**。

---

## 3. 映射 / 取消映射链路（SPTM ep 2 / ep 4-5 / ep 6-7 / ep 8-9）

### 3.1 两条进入 GART map/unmap 的具体通道
**通道 A：显存映射对象 `AGXSecureMemoryMap`（120B）**
- 元类 `"AGXSecureMemoryMap"`（元类全局 `qword_FFFFFFF00ADE3A48`），实例虚表 **`0xfffffff007c929d0`**（分配函数 `sub_1EF9E0`）。
- 由 `AGXAccelerator` 虚槽 **`+1640`** 的工厂方法 `sub_162840` 分配。该槽位在跨 kext 的 `IOGPUFamily` 中被明确调用：
  - `sub_FFFFFFF009937704`（50 insns）：调用 `(*(*IOAccelerator + 1640))(IOAccelerator)` 创建对象后调对象 `+128` 初始化；
  - `sub_FFFFFFF0099377CC`（52 insns）：调用 `+1640` 后调对象 `+136` 初始化。
  （上游包装器：`sub_9937110`、`sub_993757c`；虚表主槽分别位于 `IOAcceleratorES` 槽 1592/1600。）
- `AGXSecureMemoryMap` 虚槽关键映射方法：
  - **槽 `+216` = `sub_1EF46C`**（`map_mid`）：调用 `(*(*a1[4] + 408LL))(a1[4], a1, pte_flags, options)`。其中 `a1[4]` 即 `map+32` 的 `AGXGart*`。
  - **槽 `+232` = `sub_1EF28C`**（`unmap_mid`）：调用 `(*(*a1[4] + 416LL))(a1[4], a1, options)`。
- 在 `AGXGartG14` 主虚表 `0x7c8cd20` 上：
  - 槽 `+408` = **`sub_1F05C8`**（`mapInThisGart` 包装器，遍历 +728/+736/+744 三个保护子 GART 后落到 `mapInThisGart`）。
  - 槽 `+416` = **`sub_1EFC3C`**（`unmapFromThisGart` 包装器 → `sub_1EFCE0` / `sub_1EFEAC`）。

**通道 B：命令队列使能 / 内核命令映射**
- 命令队列提交使能切换：`sub_16D654`（含字符串 `CommandSubmissionEnabled`）与 `sub_171F50` 调用 `*(this + 1192)` GART 的 `+408`/`+416` 槽。
- `IOGPUDeviceUserClient::s_submit_command_buffers`（**选择子 25**）→ `sub_993A1B4`（队列方法）→ `IOGPUCommandQueue::submitCommandBuffer`（`0x993ce08`）→ `processCommandBuffer`（`0x993ac8c`）→ `processKernelCommand`（`0x993b42c`）。`processKernelCommand` 明确处理：
  - `kIOGPUKernelCommandUpdateMappings`（内核命令内嵌 `sIOGPUUpdateMappings` 映射更新列表），直接 BL 调用 **`IOGPUMappingCommandDescriptor::performMappings()`**（`sub_9932AAC`）；
  - `kIOGPUKernelCommandSignalSharedEvent` / `kIOGPUKernelCommandWaitSharedEvent`（共享事件/同步命令）。
- `IOGPUMemory` 层的标准 GPU 映射创建入口为 **`IOGPUMemory::createGPUMappingInTaskAtAddressLengthAlignment`**（`sub_99068E4`，在 4 个 `IOGPUMemory` 子类虚表中槽位字节偏移一致为 **`+232`**；另有三档默认参数重载 `sub_9906844`/`sub_990687C`/`sub_99068B4` 也调用 `+232`）：
  - 先调 `*(this+16)` 虚槽 `+1448` 创建 `IOGPUMemoryMap`；
  - 再调映射对象的 `+176`（`map`）或 `+184`（`mapAtAddress`）；
  - 基类 `IOGPUMemoryMap::map()`（`sub_99426C8`，AGX 槽 176 经 `sub_1EF718` 跳到它）先 `gart->allocate` 分配 GPU VA，再 `sub_99064C8`（把映射挂到 `IOGPUMemory` 的列表），随后经 **`sub_9942878`** 调用映射对象虚槽 **`+216`**（即 `map_mid`），进入上述通道 A。

### 3.2 到 XNU `IOUAT` 再到 SPTM GENTER 的调用（27.0 原生验证）
`AGXSecureGart` 通过 9 个连续 XNU 导入跳板（GOT 槽 `0xfffffff007c99a20`–`0xfffffff007c99a60`，步长 8，函数跳板 `0x20a4ec`–`0x20a56c`）调用 XNU `IOUnifiedAddressTranslator` 方法。跳板 GOT 解码目标 VA 与 `kernel_27_0` 函数起始地址**逐一精确命中**：

| AGX 跳板 | GOT 槽 | 27.0 XNU 目标函数 | 功能（字符串核验） | AGX 调用者（BL 机器码确认） |
|---|---|---|---|---|
| `sub_20A52C` | `0x7c99a40` | `0xfffffff00a9abf78` | `IOUAT` 实例创建/`registerTaskForService`（未开启时报 `The IOUAT system is not enabled`） | `initInner` `0x1f1e4c` |
| `sub_20A53C` | `0x7c99a48` | `0xfffffff00a9ad9e0` | 同上族（IOUAT 创建/检查） | `initInner` `0x1f1e4c` |
| `sub_20A56C` | `0x7c99a60` | `0xfffffff00a9ad984` | `IOUAT::getMode`（返回 `qword_AD97608`） | `mapInThisGart` `0x1f0860`、`allocate` `0x1f2688` |
| `sub_20A54C` | `0x7c99a50` | **`0xfffffff00a9adc84`** | **`IOUAT::doMap`**（字符串 `doMap` 行 819/828/829/960） | `mapInThisGart` `0x1f0860`、`sub_1F1B20` |
| `sub_20A55C` | `0x7c99a58` | **`0xfffffff00a9ae1c0`** | **`IOUAT::doUnmap`**（字符串 `doUnmap` 行 981/997） | `unmapFromThisGart` `0x1efeac`、`unmapWithAddress` `0x1f16e0` |
| `sub_20A4EC` | `0x7c99a20` | **`0xfffffff00a9acb50`** | **`IOUAT::commitUnmaps`**（字符串 `Reached commitUnmaps()`） | `unmapFromThisGart` `0x1efeac`、`sub_1F1320` |
| `sub_20A4FC` | `0x7c99a28` | **`0xfffffff00a9ae574`** | **`IOUAT::prepareFWUnmap`**（`UAT_PPL_IOCTL_PREPARE_UNMAP`） | `unmapFromThisGart` `0x1efeac`、`unmapWithAddress` `0x1f16e0` |
| `sub_20A50C` | `0x7c99a30` | **`0xfffffff00a9ada3c`** | **`IOUAT::setClientContextID`**（`UAT_PPL_IOCTL_SET_CONTEXT_ID`） | `registerContextID` `0x1f1440` |
| `sub_20A51C` | `0x7c99a38` | **`0xfffffff00a9adb7c`** | **`IOUAT::removeClientContextID`**（`UAT_PPL_IOCTL_REMOVE_CONTEXT_ID`） | `registerContextID` `0x1f1440` |

**XNU 27.0 `IOUAT` → PPL ops 表 → SPTM UAT GENTER**：
- `IOUAT::init`（`sub_FFFFFFF00A9AB79C`）用 `pmap_iommu_init_internal`（`sub_FFFFFFF00A345720`）创建 PPL 状态对象存于 `IOUAT+32`，传入魔术字 `0xBEE5000000010004`；其 ops 表为 **`0xfffffff007be5dd0`**（`__DATA_CONST` 原始链式修复指针解码）：
  - `+32` → `0xfffffff00a367f1c`（`uat_init`）
  - `+48` → `0xfffffff00a367ae8`（`pmap_iommu_map`，内部含 `MAP_BEGIN`/`MAP_CONTINUE`）
  - `+56` → `0xfffffff00a367180`（`pmap_iommu_unmap`，内部含 `UNMAP_BEGIN`/`UNMAP_CONTINUE`）
  - `+72` → `0xfffffff00a3663ac`（PPL ioctl 多路分发：处理 `DESTROY_STATE`/`PREPARE_FW_UNMAP_BEGIN/CONT`/`SET_CTX_ID`/`REMOVE_CTX_ID`，字符串 `"UAT PPL: invalid state %p @%s:%d"`、`uat.c`）
- `pmap_iommu_map_internal`（`0xa345800`）唯一 BL 调用者是 `IOUAT::doMap`（`0x9adc84`），通过 `(*(*state + 48))(state, ...)` 调 ops `+48`。
- `pmap_iommu_unmap_internal`（`0xa3458d4`）唯一 BL 调用者是 `IOUAT::commitUnmaps`（`0x9acb50`），通过 `(*(*state + 56))(state, ...)` 调 ops `+56`。

### 3.3 27.0 XNU 全部 14 个 UAT GENTER 桩与唯一调用者（机器码扫描确认）
对 `kernel_27_0` `__TEXT_EXEC` 原始机器字 `0x00201420`（GENTER）全量扫描共 173 处；回溯 `MOVZ/MOVK` 解码 `X16` 常量，得到 **14 个 `table_id = 7`（UAT）桩**，每个间隔 `0x40` 字节，桩入口公式：

```
UAT ep N 桩入口 = 0xfffffff00aa04f74 + N * 0x40
（ep 8 桩入口 0xfffffff00aa05174，对应内部 loc 标签，与之前反汇编完全吻合）
```

扫描所有 `BL` 到这些桩（含桩内入口偏移）的调用点并映射到 `funcs` 函数，**每个端点恰好只有 1 个 XNU 调用函数，全部属于 `uat.c`**：

| SPTM UAT 端点 | 27.0 XNU 唯一调用函数 | b3 是否加 Dekker 锁 |
|---|---|---|
| ep 0 `INIT_STATE` | `0xfffffff00a367f1c` (`uat_init`) | 否 |
| ep 1 `DESTROY_STATE` | `0xfffffff00a3663ac` (ioctl 分发) | 否 |
| ep 2 `MAP_TABLE` | `0xfffffff00a367790`（由 map `0x367ae8` 和 unmap `0x367180` 在跨页表块边界调用） | **否**（已勘误） |
| **ep 3 `UNMAP_TABLE`** | `0xfffffff00a3675b4` | **是**（已勘误，位于 `sub_AC080` TLBI 后） |
| ep 4 `MAP_BEGIN` | `0xfffffff00a367ae8` (`pmap_iommu_map`) | 否 |
| ep 5 `MAP_CONTINUE` | `0xfffffff00a367ae8` | 否 |
| ep 6 `PREPARE_FW_UNMAP_BEGIN` | `0xfffffff00a3663ac` (ioctl `48870`) | **否**（尾部直接调 ep7，已勘误） |
| **ep 7 `PREPARE_FW_UNMAP_CONTINUE`** | `0xfffffff00a3663ac` (ioctl `48870` 循环) | **是**（已勘误） |
| ep 8 `UNMAP_BEGIN` | `0xfffffff00a367180` (`pmap_iommu_unmap`) | **否**（已勘误） |
| **ep 9 `UNMAP_CONTINUE`** | `0xfffffff00a367180` | **是**（已勘误，位于阶段 2 TLBI `dsb` 后） |
| ep 10 `SET_CTX_ID` | `0xfffffff00a3663ac` (ioctl selector `0xBEE0` / `48864`) | **否**（已勘误） |
| **ep 11 `REMOVE_CTX_ID`** | `0xfffffff00a3663ac` (ioctl selector `0xBEE1` / `48865`) | **是**（已勘误，位于 TLBI `dsb` 后、`H+24` 检查前） |
| ep 12 `GET_INFO` | `0xfffffff00a36828c`（`loc_AA05274(0..9)` 读取模式/位宽参数） | 否 |

> 非 UAT 分发表中的第 5 个被修改函数：**`SPTM_FUNCTIONID_RETYPE`**（同时挂于 `TXM_TO_SPTM_ENDPOINTID_RETYPE` 别名项），27.0 `0xfffffff0270e8d9c` → b3 `0xfffffff0270e96f8`，在 `sptm_retype` 的 `TLBI ASIDE1OS`/`TLBI ALLE1OS` 后也加了相同的 `G+129` 门控核验块。

补充确认：
- XNU 的 UAT 模式全局 `qword_FFFFFFF00AD84E88`（`0` = Shared Mode TTBR1，`1` = Private Mode GFX_FW_SHARED_L2）直接来自 **`ep 12 GET_INFO` 子选择 0 的返回值**（`sub_36828C` 中 `loc_AA05274(0)`），即 XNU 的模式跟 SPTM 的模式完全一致。A15 `/arm-io/sgx` 的 `agx-address-space-mgmt-mode = 1` 对应 Private Mode（1），此时 `IOUAT::init` 还会额外创建一个 **firmware 专用 `IOUAT` 实例**（`qword_FFFFFFF00AD97628`），内核与用户侧 IOUAT 实例各自有独立的 `this+40` 锁。

---

## 4. `SET_CTX_ID`（ep 10）/ `REMOVE_CTX_ID`（ep 11）的驱动侧触发源

### 4.1 `registerContextID` 原生行为（`sub_1F1440`，GART 槽 `+296`）
在 `byte_5928 = 1` 下：
1. 若旧 `context_id`（`this+488`）≠ `-1`：先调 `removeClientContextID`（`sub_20A51C` → XNU `0x9adb7c`），并在上下文管理器/加速器中清理（加速器虚槽 `+3448`）。
2. 将 `this+488` 写为新 ID；若新 ID ≠ `-1`：调 `setClientContextID`（`sub_20A50C` → XNU `0x9ada3c`）。

XNU `setClientContextID`（`0xfffffff00a9ada3c`，73 insns）顺序逐行确认：
1. **`sub_FFFFFFF00A9ACB50(a1)` = `commitUnmaps()` —— 在拿锁之前执行**；
2. 获取 `this+40` 锁；
3. 调 `ops+72`（`pmap_iommu_ioctl`）selector `48864`（`0xBEE0`），参数 `&ctx_id`；
4. 释放锁；若失败打 `"UAT_PPL_IOCTL_SET_CONTEXT_ID"` 错误日志。

`prepareFWUnmap`（`0x9ae574`）同样在开头先调 **`commitUnmaps()`**，随后按模式选 `a1+40` 或共享模式锁，再调 `sub_A3459A8`（`pmap_iommu_ioctl` 包装，selector `48870` / `0xBEE6`）。`doMap`（`0x9adc84`）开头也先调 **`commitUnmaps()`**。

### 4.2 谁给 GART 分配/更换 Context ID
`AGXAccelerator` 内嵌上下文 ID 分配器位于 `accelerator + 73192`，分配函数 **`sub_FFFFFFF0081909FC`**（由 context manager 维护 GART 槽位数组、空闲 context ID 池，给目标 GART 调 `(*(*gart + 296))(gart, new_id)` 即 `registerContextID`，并在释放路径传 `-1`/`0`）。

机器码扫描其全部 **6 个直接 BL 调用者**（无其他直接调用者），对应对象类已通过元类初始化逐一解出：
- `AGX3DCommandDescriptor` 方法 `sub_FFFFFFF00815AC40`（虚槽偏移 144）：当描述符 **`byte(desc+577) & 1`** 标志置位时，从 `desc+88` 取 GART 并调槽 `+344` 获取受保护上下文 GART `v7`，然后分配 context ID 并调 `registerContextID`。
- `AGXRemoteNodeCommandDescriptor`（大小 1088）方法 `sub_1EA98C`。
- `AGXIOSurfaceSharedEventCommandDescriptor`（大小 1152，Metal/IOSurface 共享事件同步命令）方法 `sub_1F5C7C`。
- `AGXPerfCtrSamplerGen11`（152B）方法 `sub_1E6384`。
- 另两处 `sub_17C380`、`sub_200768`（资源/硬件 buffer ID 管理相关）。
释放/回收 context ID 则由对称的清理函数走 `registerContextID(-1)` 路径（如 `sub_1DC538`、`sub_15F604` GPU 重启清理传 `0xFFFFFFFF`）。

这给出**普通 GPU 命令活动（3D 命令描述符构建、SharedEvent/IOSurface 同步命令、队列创建/删除）**直接驱动 UAT `SET_CTX_ID`/`REMOVE_CTX_ID` 的驱动入口。

---

## 5. 为什么这组可达性匹配 b3 的补丁形状（SPTM 绕过候选模型）

b3 的改动不是改 XNU 选择子或禁止某条入口，而是在 **TLBI 完成后补 GMMU 同步核验与跨 CPU 门控**（以下为勘误后的精确版本）：
1. SPTM b3 给 **`UNMAP_TABLE`（ep3）、`PREPARE_FW_UNMAP_CONTINUE`（ep7）、`UNMAP_CONTINUE`（ep9）、`REMOVE_CTX_ID`（ep11）** 以及 **`RETYPE`** 这 5 个函数，在各自 CPU `TLBI` + `dsb` 之后插入 `G+129` 门控块：`G+145` 全局 CAS 门闩 + `DAIF` 中断屏蔽 + 块内检查 `H+1608` 与 GMMU 寄存器 `0x204017038` bit 16（同时置位则 panic `uat_sync_outer_tlb_sapt_flush: Failed to verify TLBI`）。块受 DT `verify-gmmu-tlbis-at-sync` 门控（b3 DT 设为 1）。
2. AGX 固件 `__rtk_mmu_uat_flush_request`、`idle`、`wake` 删除了旧的固件单方 `dekkerlock` 与 `H+20`/`H+17` 清零（27.0 中固件虽持 Dekker，但 SPTM 根本不参与，锁对 SPTM 无效），`micro_magic` 从 `...0002` 升至 `...0003`，同步主导权移到 SPTM 的 TLBI 后核验。
3. 在 27.0 中真正开放的并发面是：
   - **SPTM ↔ 固件跨域无共同锁**：固件不拿 SPTM 的 `state+26` 门闩、`ttbat_lock`、`IOUAT+40`、XNU `qword_AD84E98` 中的任何一把；固件 `sub_29230` 消费 24B 环并发执行 GXF 33 `_rtk_mmu_uat_flush_request`（且在 `ctx_id != dword_581F8` 时**跳过 `_rtk_cache_clean_invalidate` 但仍把 `flush_state` 置为 `2`、返回 `2` 被 drain 容忍**），与 SPTM ep7 写槽 / ep9 phase 3 检查槽并发交错；
   - **跨实例/跨状态对象共享 `H` 字段**：`prepareFWUnmap`（48870）与 `map`/`unmap` 不进 `qword_AD84E98` 全局锁，不同 `IOUAT` 实例（含 Private Mode 下固件专用 `IOUAT`）可无共同用户态锁地读写 `H+1592`（`powered_off`）与 `H+24`（固件活跃 ctx，无锁读）；
   - 同 `state_object` 并发撞端点会被 `state+26` CAS 以 `UAT_STATE_LOCKED` panic 拦下，属于实验冲突噪声而非可利用静默窗口（实验时需区分）。

以上给出的是**具体的、可构造并发调用的系统调用/IOKit 入口集合**（选择子 6/7/8/9/25 与相应 `IOGPUNewResourceArgs` 标志、命令缓冲区 kernel command `UpdateMappings`/SharedEvent），而不只是静态字符串或孤立函数。

---

## 6. 仍需在真机 / 后续静态小步确认的点（诚实边界，不夸大）

1. **`IOServiceOpen` 参数已静态锁定（2026-12-26 更新）**：`IOGPU::newUserClient`（`0xfffffff009937110`，`IOGPU` 主虚表槽字节偏移 `+0x468`，`AGXAcceleratorG14P` 继承此槽）对 **`clientType`（低 16 位）= 1** 分配 `AGXDeviceUserClient`，**= 33** 分配 `IOGPUMemoryInfoUserClient`。建议真机首步用 `IOServiceMatching("IOGPU")` + `IOServiceOpen(..., 1, &conn)` 后调只读选择子 **3**（`0` 输入、`stOut=8`）或 **5**（`stOut=16`）确认表激活（沙盒 profile 编译文本在根文件系统而非 kernelcache，沙盒放行情况以此无害探针实测为准）。
2. **精确 `IOGPUNewResourceArgs` / 命令队列参数结构**：选择子 8 内联结构输入长度要求 `≥ 0x58`；选择子 6 要求 `≥ 0x408` 且等于 `IOGPU+624` 期望值。构造最小参数包前可先从这 3 个固定偏移读取要求并填合法最小字段，避免入口参数检查直接返回。
3. **竞态打赢能否转化为可控原语尚未证明**：以上完成的是“**调用链可达 + 并发时序窗口存在 + 端点与锁域一一对应**”。触发 SPTM panic 只是 Oracle（设备会立刻重启，切勿存重要资料）；要变成可控原语（如页表状态错位/陈旧映射残留可控），还需设计非随机 panic 的可观测差分实验。
4. **M3（`j607ap` / `t8122`）**：已证明 M3 27.0 SPTM 的 UAT 默认开启、端点未加 b3 锁、AGX 固件 `armfw_g15g` 未修；本报告的 XNU `IOGPUFamily`/`kernel_27_0` 通用层在 M3 上同源，但 M3 的 AGX kext（G15 系列，非 `AGXG14P`）尚未单独提取全量反编译核对槽位偏移——如要用 M3 做 PoC，下一步可按相同方法快速核一次 G15 kext 的槽位偏移。

---

## 7. 建议的下一步（按优先级）

1. **M3 G15 kext 快速槽位核对**（纯增量、可选，若准备先在 iPad M3 上试）。
2. **真机只读可达性探针**（不触发 UAT 修改、不会 panic）：枚举 `IOService` GPU 节点、测试 `IOServiceOpen` 与选择子 9 非法 ID 回执，确定可用的服务/type/选择子表分支。
3. **三通道并发压测 PoC 设计（Crash Oracle 先行）**：
   - 通道 1（ep10/11 + ep8）：多线程并发执行选择子 8/9 资源创建删除与队列资源 context ID 分配/释放（含 SharedEvent/保护标志命令）；
   - 通道 2（ep2/4/5 + ep8）：多队列并发 `s_submit_command_buffers` 携带 `kIOGPUKernelCommandUpdateMappings` 映射/取消映射列表，配合显存资源反复创建/释放；
   - 通道 3（ep6）：在映射释放/受限区间映射释放路径中高频触发 `prepareFWUnmap` 与 `commitUnmaps` 重叠。
   观察是否出现非随机的 UAT 状态一致性 panic（如 TTBAT/映射页表描述符冲突、`Failed to verify` 类或 SPTM UAT 状态错位），区分普通资源竞争崩溃与目标 UAT 竞态。
