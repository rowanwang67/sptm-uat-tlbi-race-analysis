# SPTM UAT 卸载交接深读：`EP5` PTE 构造、`EP7`/`EP9` bit 3 自标记、`options` 参数链与 `state` 类型来源

- **日期**：2026-12-28
- **前置阅读**：[UAT_STATIC_MODEL_COMPLETE_27_0.md](UAT_STATIC_MODEL_COMPLETE_27_0.md)（12-26 静态模型与 b3 门控核验块）与 [`runtime_validation/A15_RUNTIME_UAT_VALIDATION.md`](../runtime_validation/A15_RUNTIME_UAT_VALIDATION.md)（12-27 真机运行时验证与阴性边界）
- **分析方式**：纯离线逐指令机器码核对（Capstone 5.x + Hex-Rays 伪代码对照）+ **纯 Python 位级指令模拟**。不依赖真机新实验。
- **自动化自证脚本**：[`verify_uat_unmap_pte_handoff.py`](verify_uat_unmap_pte_handoff.py)（**仅 Python 3 标准库**，无需 IDA / capstone）
  - **无样本自测**：`python3 verify_uat_unmap_pte_handoff.py --self-test` → **16/16 PASS**（在任何机器上都能跑，直接验证下文全部 PTE / `options` 分类与自标记推导）。
  - **有本地样本逐字节复核**（苹果二进制不随仓库分发，脚本只读本地路径）：

    ```bash
    python3 verify_uat_unmap_pte_handoff.py \
      --sptm27 /path/to/24A437/sptm.macho \
      --sptmb3 /path/to/24B5099f/sptm.macho \
      --agx /path/to/27.0/AGXG14P.macho \
      --dt27 /path/to/24A437/DeviceTree.d27ap.payload \
      --dt-b3 /path/to/24B5099f/DeviceTree.d27ap.payload \
      --check evidence_uat_unmap_pte_handoff.json
    ```

    实测结果：**模拟 16/16 PASS，机器码与 DeviceTree 检查 27/27 PASS，计算结果与仓库内证据 JSON 逐字节一致**（含隐私 token 检查：无 UDID / Team ID / 本地路径）。

---

## 0. 诚实结论：本文新增证明了什么，没有证明什么

**本文在 12-26 静态模型之上新增证明的（全部机器码 + 指令级模拟复核）：**
1. **找到了为什么“同批 VA 反复调 `prepareFWUnmap`”在数学上永远撞不到 `EP7` 的 `uat.c:2729`（也撞不到 `3178`）的根因——PTE bit 3 自标记（self-marking）**：`EP7` 在把 `flush[ctx]` 置为 `1` 之前，会先把目标 PTE 写成 **`pte |= 8`**（置 AttrIndx 非 0）**直接回写到页表内存**；而 `EP7` 扫描 PTE 的过滤条件又严格要求 `(pte & 0x1c) == 0`。因此**第二次对同一批 VA 执行 `EP7` 时，所有上一轮已标 PTE 全部被自身过滤条件跳过，`state+0x38`（`byte56`）保持为 0，函数提前返回 `0`，根本不触碰 `flush` 槽**。这为我们此前公开的“26 秒 5.6 万次以及后续几十万次重复压测全阴性”提供了代码级机理证明（阴性不是频率不够，而是同批 VA 被一次性自掩码）。
2. **`EP5` PTE 构造精确公式与 `options` 三分类全解**：给出了 `EP4 flags`（即 `IOUAT::doMap` 的 `options` 参数）到最终写入页表的 64 位 PTE 值的精确位运算公式，并用脚本穷举证明：
   - 分类只依赖掩码 **`options & 0x30f`**（`options` 的 bit 4–7 完全被 `EP5` 分类忽略）。
   - `EP7` 标记与 `EP9` 分类共用的 `w` 集合精确为 **`{2, 3, 5, 6, 7}`**（用 ARM `cmp/ccmp/b.hi` 标志位模拟独立推出，不靠手算）。
   - Set A（`EP7` 标 bit3；若跳过 `EP7` 直接 `EP9` 必 panic `3178`）在 `options & 0x30f` 下的规范代表**恰好 5 个**：**`0x2`、`0x3`、`0x103`、`0x202`、`0x303`**（旧笔记只列了 `0x2/0x3` 或漏了部分）。
   - 非法 `options` 索引分支不是静默忽略，而是**直接 panic（`uat.c:727`，码 `0x0400001f`）**；`EP5` 试图写入已有有效 PTE 的槽位同样**直接 panic（行号 `2398`）**。
3. **打通了“用户态映射选项 → `doMap options`”的完整参数链与两条 AGX 映射路径**：
   - 用 **ARM64e PAC 调用盐（`movk xN, #salt, lsl #48`）** 追踪大偏移虚表槽调用，证明 `AGXSecureMemoryMap::init`（`0xfffffff0081ef7e4`）的 64 位参数 `x4`（`mapOptions`）来自 `IOGPUMemory` `createGPUMappingInTaskAtAddressLengthAlignment`（`0xfffffff0099068e4`）的入参 `x2`。
   - 两条进入 `IOUAT::doMap` 的 AGX 路径行为截然不同：`mapWithAddress` 硬编码零化 `a4..a7` 参数，模拟穷举**永不产生 Set A**（普通 VA 产出真机日志里看到的 `options: 0x308`，属普通静默类）；`mapInThisGart` 用 `byte88`/`qword112` 计算，能产 Set A（窗口 VA 对应真机实测的 `options: 0x3`）。
   - 给出了非窗口 VA 经 `mapInThisGart` 产出 Set A 的具体静态配方（`mapOptions = 0x28000000000` → `options = 0x303`），**但明确标注其用户态可达性尚未验证，且 `3178` 是 SPTM panic（断言 Oracle），不是跨属主读写原语**。
4. **查明 `state->type`（`byte0`）的精确来源，解释了为什么真机上只有窗口 `flush[64]` 走固件请求路径**：本机 Private Mode（`agx-address-space-mgmt-mode = 1`）下池化客户端 `state` 的类型恒为 **`4`**（Shared Mode 为 `1`），满足 `type & 5 != 0`，在 `EP7` 中恒走写 `2` 返回 `0` 的快路径，从不向固件环请求 flush；而写 `flush[64].state = 1` 的是 bootstrap 初始化的 **`type = 2`（`context_id = 64`）** 全局状态对象（`byte0 & 5 == 0`）。
5. **补充了 27.0 `EP11`/`EP10` 释放上下文号与重绑的精确边界和异步队列行为**：`doUnmap` 只入队（32 项卸载队列）不清 PTE，`commitUnmaps` 批间释放 `IOUAT+40` 锁；`EP13` 在 27.0 首条即 panic `"no SAPT"`（不可调用桩）；`EP10`/`EP11` 只准 `ctx < 64`，而 `EP7`/`EP9` 的槽逻辑允许 `ctx <= 64`（含 64）。

**本文没有证明（绝不夸大）**：
- **没有**拿到可用的 SPTM 绕过 PoC，**没有**在真机新触发任何一次上述 `3178` / `2398` / `2729` 断言。
- **没有**证明非 panic 的陈旧 GMMU TLB 已经可被稳定触发并转化为跨属主物理内存读写。
- `options = 0x28000000000` 等高位配方是**静态可达公式解**，用户态 IOKit selector 参数校验是否允许把 bit 39/41 传进 `mapOptions`、并走 `mapInThisGart` 分配到指定 VA，仍属未验证工程问题。

---

## 1. `EP7`/`EP9` 的持久标记交接与“同批 VA 自掩码”定理

### 1.1 `EP7` 扫描与写槽的真实机器码条件

27.0 `EP7`（`SPTM_UAT_ENDPOINT_PREPARE_FW_UNMAP_CONTINUE`，`0xfffffff0270ad5a4`）的循环过滤条件位于 `0x270ad62c`–`0x270ad670`，用位运算逐项还原：

1. `(*ptep & 3) == 3`（PTE 低 2 位为 3，叶子有效描述符；无效 PTE 直接跳过，**不在 `EP7` panic**）。
2. 计算类型编码 `w = ((pte >> 4) & 0xC) | ((pte >> 53) & 3)`，随后执行：
   ```
   and  w11, w10, #0xe
   sub  w10, w10, #5
   cmp  w11, #2
   ccmp w10, #3, #0, ne
   cset w10, lo            ; lo (C==0)
   ```
   用 `arm_cmp_flags`/`arm_ccmp_sub` 对 `w = 0..15` 逐一精确模拟后，**`cset lo` 为 1 的 `w` 集合精确等于 `{2, 3, 5, 6, 7}`**（不再是旧文档里模糊的“特定属性类型”）。
3. **`(pte & 0x1c) == 0`**：`0x1c` 是 AttrIndx 三位掩码（ARM stage-1 PTE 的 bit 2–4）。为 0 即 AttrIndx == 0。

只有**同时满足这三条**时，`EP7` 才执行：
- `*ptep = pte | 8`（把 AttrIndx 写成 `2`，`0x08` 这一位在 ARM AttrIndx 编码里就是中间那一位，写回页表后 `pte & 0x1c` 变成 `8 != 0`）；
- `state->byte56`（偏移 `+0x38`）= `1`。

### 1.2 `EP7` 的批量游标与返回值边界（纠正两类常见误解）

- **不存在“分批扫描漏掉后半批页不标 bit3”**：当游标 `state+0x28`（当前索引）累计到单批上限 `G+0x1b8`（`+440` 字节处）而总页数 `state+0x30` 尚未扫完时，`EP7` 把当前游标写回 `state+0x28`、把门闩保持 `4` 并返回 **`1`**；XNU `48870` 的 PPL 调用包装循环 `ret == 1` 继续调 `EP7`。**只有游标真正到达末尾**，才进入 `byte56` 检查与写 `flush` 槽阶段。
- **全批未标（`byte56 == 0`）**：返回 **`0`**，不刷 TLB、不写 `flush` 槽，门闩归位 `2`。
- **`byte56 == 1`**（至少标了一页）时：`dsb oshst` → 调 `issue_tlbi_by_addr`（`0x270ac080`，CPU `tlbi ...e1os` 区间刷）→ 若 `ctx_id > 0x40`（64）返回 `0`；否则取槽 `slot = H + 0x20 + ctx*24`（即 `H + 32 + 24*ctx`）：
  - `slot->state != 0` → **panic `uat.c:2729`**（`mov w9, #0xaa9`，错误码 `0x04000014`，脚本已在机器码中核验该常量与行号）；
  - `slot->state == 0` → 写 `slot->addr`（`+8`）和 `slot->size`（`+16` = `pages << 14`），随后分流：
    - **快路径**：`(H+0x638 & 1) != 0`（固件共享区关闭/idle 标志置位）**或** `(state->type & 5) != 0 && H+24 != ctx` → 写 `slot->state = 2`、`slot->addr |= 0xDEAD000000000000`，`dsb osh` 后返回 **`0`**。
    - **固件请求路径**：`H+0x638` bit0 为 0 且（`state->type & 5 == 0` 或 `H+24 == ctx`）→ 写 **`slot->state = 1`**，返回 **`2`**。

### 1.3 自掩码定理（解释历史阴性边界）

> **定理**：对任何由 `EP5` 新建、未预先带 AttrIndx 非 0 的 Set A 映射页集合 `S`，在 `flush` 槽可用的情况下，第 1 次完整 `EP7(S)` 会把 `S` 中所有 Set A PTE 的 bit 3 持久置位并触发槽操作；**紧接着对同一集合 `S` 的第 2 次 `EP7(S)` 必然满足 `byte56 == 0` 并提前返回 `0`**（除非中间页被重新映射，而重新映射本身又受 `EP5` 有效槽断言限制，见 §3）。

脚本 `ep7_bit3_self_marking_causes_second_pass_zero_and_ep9_avoids_3178` 对所有规范 Set A 代表逐一验证：
- 第 1 遍 `EP7`：`marked=1`，PTE 变为 `pte | 8`；
- 第 2 遍 `EP7`：`marked=0`（即 `byte56` 保持 0），PTE 不再变化；
- 未标 PTE 直接喂给 `EP9` 回调返回 `panic_3178`；经第 1 遍 `EP7` 标过的 PTE 喂给 `EP9` 回调返回 `set_byte64_and_clear`（不 panic）。

**这直接解释了为什么我们对同一批 VA 提高频率、加并发数、跑 26 秒（以及后续更多轮）从来撞不到 `2729`**：高频重刷同一批 VA 从第二轮起全部空转在 `byte56=0` 早退上。任何后续验证 `2729` 的实验设计都**必须使用互不重叠的新鲜未标 bit3 VA 批次**，而不是堆同一批 VA 的调用次数。

---

## 2. `EP5` PTE 构造精确公式与 `options` 分类真值表

### 2.1 `EP5` 从 `options` 到 64 位 PTE 的精确公式

`EP5`（`MAP_CONTINUE`，`0xfffffff0270ada40`）在 `0x270adbe4`–`0x270adb90` 用机器码实现了以下逻辑。其中 `options` 是 `state+0x40` 中保存的映射选项字（由 `EP4` 从 `IOUAT::doMap` 第 5 参 `x4` 一路经 `pmap_iommu_map_internal` → PPL map 原样传下）：

1. 计算查表索引（范围 0–15）：
   ```
   idx10 = ((options & 0x3) << 2) | ((options & 0x200) >> 8) | ((options & 0x100) >> 8)
   ```
   即：`options` 低 2 位放 `idx10` 的 bit 3–2，bit `0x200` 放 `idx10` bit 1，bit `0x100` 放 `idx10` bit 0。
2. 用 `0x4ac0` 位掩码拒绝非法索引：`if ((1 << idx10) & 0x4ac0) != 0: panic`（分支 `0x270adfdc`，行号常量 **`0x2d7` = 727**，错误码 `0x0400001f`）。
   - 交叉自证：置位索引集合是 **`{6, 7, 9, 11, 14}`**，而下面的常量表中**恰好只有这 5 个索引存放的是 `0xff`**——独立印证了索引公式零误差。
3. 常量表 `0xfffffff0270199b0` 的 16 个字节（脚本已从 SPTM Mach-O `__TEXT` 段读出并断言完全一致）：
   ```
   TBL = [0, 8, 9, 10, 4, 1, 255, 255, 5, 255, 2, 255, 6, 7, 255, 3]
   ```
4. 低属性位 `x26` 与类型位打包 `x28`：
   ```
   T   = TBL[idx10]                       # 合法时 T ∈ {0,1,2,3,4,5,6,7,8,9,10}
   x26 = 7 if (options & 4) else (0xb if (options & 8) else 3)
   x28 = 0x800 if (state->type & 0xa) == 0 else 0
   x28 = bfi(x28, T, 53, 2)               # T 的低 2 位写入 PTE bit 53–54
   x26 = bfi(x26, T >> 2, 6, 2)           # (T>>2)&3 写入 PTE bit 6–7
   PTE = (PA & 0xfffffffff000) | x28 | x26 | 0x400 | (0x80ULL << 48)
   ```
5. 代回 `EP7`/`uuc` 的提取公式 `w = ((pte >> 4) & 0xC) | ((pte >> 53) & 3)`，可严格化简出：
   - **`w == T`**（`EP5` 造的 PTE 其 `w` 恰好还原为表项 `T` 本身）；
   - **`pte & 0x1c` 只可能为 `0`、`4` 或 `8`**（本构造 `pte` bit 4 恒 0；bit 2 由 `options&4` 决定，bit 3 由“`options&8` 置位且 `options&4` 未置”决定）：
     - `(options & 4) != 0` → `x26 = 7` → `pte & 0x1c = 4`（非零）；
     - `(options & 4) == 0` 且 `(options & 8) != 0` → `x26 = 0xb` → `pte & 0x1c = 8`（非零）；
     - `(options & 4) == 0` 且 `(options & 8) == 0` → `x26 = 3` → **`pte & 0x1c = 0`**。

### 2.2 `EP9` 回调 `uuc_unmap_pte_update` 的精确分类（`0xfffffff0270ad0c0`）

对每个 `PTE`（`context_id` 为卸载所属 state 的 `context_id`）：
1. `(*ptep & 3) != 3` → **panic `uat.c:3153`**（`mov w9, #0xc51`，码 `0x0400000e`，脚本核验常量在函数体内且调用同一 panic 函数 `0x270f353c`）。**注意：** `EP9` 对无效 PTE 是 panic，不是跳过！
2. 若 `context_id > 64`（`cmp x10, #0x40; b.hi`）→ 直接执行 `pte &= ~3` 清有效位并跳过属性分类（**不碰 `byte64`/`flush` 槽，也不 panic `3178`**）。
3. 对 `context_id <= 64`（**含 `ctx == 64`**）按 `w` 执行 `cmp/ccmp/b.hi` 判断：
   - **`w ∈ {2,3,5,6,7}` 且 `(pte & 0x1c) == 0`** → **panic `uat.c:3178`**（`mov w9, #0xc6a`，错误码 `0x04000015` = `0x0400000e + 7`，两个常量均经脚本核验）。
   - **`w ∈ {2,3,5,6,7}` 且 `(pte & 0x1c) != 0`** → 写 **`state->byte64`（`state+0x40`）= `1`**，然后 `pte &= ~3`。
   - **`w` 为其它值**（`0,1,4,8,9,10` 等）→ 直接 `pte &= ~3` **静默清 PTE，不置 `byte64`**。

随后 `EP9` 根据 `byte64 & 1` 决定下一阶段号 `4 - (byte64 & 1)`（`byte64=1` → 阶段 3 查 `flush` 槽；`byte64=0` → 阶段 4 直接注销映射与释放帧），与 12-26 报告 §3.3 一致。上下文号边界存在一处**精确的不对称**：`EP10`/`EP11` 要求 `ctx < 64`（拒绝 64），而 `EP7`/`EP9` 的槽逻辑与 `uuc` 回调允许 **`ctx <= 64`（`ctx = 64` 也走槽分类）**。

### 2.3 `options` 分类汇总表（穷举自证）

脚本验证了 `classify_options(x)` 在 `range(4096)` 内满足 `classify_options(x) == classify_options(x & 0x30f)`——即 **`options` 的 bit 4–7（`0x10`–`0x80`）对 `EP5` 分类完全无影响**，分类只由掩码 `0x30f`（bit 0,1,2,3,8,9）决定。下表列出规范代表（每行代表 `(opt & 0x30f)` 相同的整族值）：

| `options & 0x30f` 代表 | `idx10` | `T`（=`w`） | `pte & 0x1c` | `EP7` 行为 | 若跳过 `EP7` 直接 `EP9` 的结果 |
|---|---|---|---|---|---|
| `0x0` / `0x1` | 0 / 4 | 0 / 4 | 0 | 跳过 | 普通静默清 PTE（**不** panic 3178） |
| **`0x2`** | 8 | **5** | **0** | 置 `pte\|=8`、`byte56=1` | **Set A → panic `3178`** |
| **`0x3`** | 12 | **6** | **0** | 置 `pte\|=8`、`byte56=1` | **Set A → panic `3178`** |
| `0x4` / `0x5` | 0 / 4 | 0 / 4 | 4 | 跳过 | 普通静默清 PTE |
| `0x6` / `0x7` | 8 / 12 | 5 / 6 | 4 | 跳过 | Set B → `byte64=1` 进 phase 3 |
| `0x8` / `0x9` | 0 / 4 | 0 / 4 | 8 | 跳过 | 普通静默清 PTE |
| `0xa` / `0xb` / `0xe` / `0xf` | 8/12/8/12 | 5/6/5/6 | 8 / 4 / 8 / 4 | 跳过 | Set B → `byte64=1` 进 phase 3 |
| `0x100` / `0x101` | 1 / 5 | 8 / 1 | 0 / 0 | 跳过 | 普通静默清 PTE |
| **`0x103`** | 13 | **7** | **0** | 置 `pte\|=8`、`byte56=1` | **Set A → panic `3178`** |
| `0x200` | 2 | 9 | 0 | 跳过 | 普通静默清 PTE |
| **`0x202`** | 10 | **2** | **0** | 置 `pte\|=8`、`byte56=1` | **Set A → panic `3178`** |
| `0x300` | 3 | 10 | 0 | 跳过 | 普通静默清 PTE |
| **`0x303`** | 15 | **3** | **0** | 置 `pte\|=8`、`byte56=1` | **Set A → panic `3178`** |
| **`0x308`** | 3 | **10** | 8 | **跳过** | **普通静默清 PTE（真机普通 VA 实测值）** |
| `0x30b` | 15 | 3 | 8 | 跳过 | Set B → `byte64=1` 进 phase 3 |
| `0x102` / `0x301` / `0x302` 等 | 6 / 9 / 11 / 14 | — | — | — | **`EP5` 阶段即参数非法 panic（行 727）** |

---

## 3. 重映射死路排除（避免拿必然自伤的路径当竞争窗口）

在检查“`EP7` 标完 bit3 之后、`EP9` 执行之前能否把 PTE 还原回未标状态”时，有两条看似诱人的路被机器码明确封死：

1. **直接 `doMap` 覆盖同一 VA 重置 bit3 → 撞 `EP5` 有效槽断言（行 2398）**：`EP5` 在写 PTE 前用 `mvn`/`tst #3` 检查目标槽低 2 位；若 `(pte & 3) == 3`（已有有效映射）直接跳到断言块（`0x270addec`），行号常量 **`0x95e` = 2398**（脚本已核验 `movz w9, #0x95e` 在 `EP5` 内）。因此不能靠“重映射覆盖”把 bit3 抹掉。
2. **指望 `EP7` 分批漏标 → 已证不存在（见 §1.2）**。而“先卸载再重映射”时，新 `doMap` 进门会先调 `commitUnmaps()` 把已排队的卸载真正执行 `EP9` 清掉旧状态与槽，后续再对同一地址卸载只会遇到无效 PTE（`3153`），同样只是断言自伤。

---

## 4. `options` 从用户态映射选项一路传到 `EP5` 的参数链（PAC 盐追踪法）

### 4.1 方法论：为什么普通偏移搜索会漏掉大槽虚表调用

在 ARM64e 的 IOKit C++ 代码里，大于几百字节的虚表槽偏移常被编译器展开为：
```
mov  x17, #0x668          ; 槽偏移
add  x16, x16, x17        ; x16 = 已 autda 鉴权的虚表指针 + 槽偏移
ldr  x8, [x16]
movk x16, #0x7832, lsl #48 ; PAC 调用鉴别码（C++ 签名哈希）
blraa x8, x16
```
因此搜 `ldr ..., #off` 会漏掉这类调用；而同一个槽偏移在不同类上可能是不同函数，仅按 `off` 搜又会撞车。用 **`blraa` 第 2 个操作数寄存器前方最近一次的 `movk ..., #salt, lsl #48`** 作为 PAC 调用盐匹配，就能跨模块 0 碰撞地锁定同一签名的调用点。

### 4.2 从 `IOGPUMemory` 到 `AGXSecureMemoryMap::init` 的精确映射

逐跳核验结果（`AGXSecureMemoryMap` 主虚表地址点 `0xfffffff007c929d0`，其 `vt+136`（`+0x88`）= `init` = **`0xfffffff0081ef7e4`**，PAC 盐 `0x7585`）：

1. `AGXAccelerator` 分配工厂位于其 vtable **`vt+1640`（`0x668`）** = `0xfffffff008162840`（内部调 `AGXSecureMemoryMap` 元类槽 `+104` 分配对象），PAC 盐 **`0x7832`**；仅被 `IOGPUFamily` 的两个 `createMemoryMap` 重载调用。
2. 带 secure init 的 `createMemoryMap`（`0xfffffff0099377cc`）在加速器 vtable **`vt+1448`（`0x5a8`）**，PAC 盐 **`0x11da`**。跨 `AGXG14P`、`IOGPUFamily`、`kernel` 三个模块全量扫描带盐 `blraa`/`braa`，**唯一外部调用点**是 **`IOGPUMemory::createGPUMappingInTaskAtAddressLengthAlignment`（`0xfffffff0099068e4`）在 `0x9906a00` 的调用**（该类对应 `IOGPUMemory` 虚表槽 `vt+232` = `0xe8`）。
3. 参数对应（反汇编逐寄存器核对）：
   - `createGPUMapping...` 签名含 5 个形参：`x1` = `IOGPUTask*`，**`x2` = 第 1 个 `uint64`（`mapOptions` / 映射选项位掩码，函数内直接用其 bit 7（`0x80`）跳过映射缓存查找、bit 3（`0x8`）控制缓存项检查）**，`x3` = 地址、`x4` = 长度（reserve 失败日志把后两个打印为 address/length），`w5` = `uint32` 参数。
   - 它调 `vt+1448` 时传 `x3 = 入参 x2`（`mapOptions`），`w4` = `(address!=0 && length!=0) ? 1 : w5`（`csinc w4` 32 位写入，保证高 32 位清零）。
   - `createMemoryMap`（`0x99377cc`）再把它的入参 `x3` 作为 `init` 的 **`x4`** 传给 `AGXSecureMemoryMap::init`。
   - **结论：`AGXSecureMemoryMap::init` 的 64 位 `x4`（下文 `mapOptions`）= `IOGPUMemory` `createGPUMapping...` 的 `mapOptions`（`x2`）。**

### 4.3 `init` 把 `mapOptions` 变成 `byte88`/`byte89`/`qword112`

`0x1ef7e4` 机器码（`mov x22, x4`）精确处理 `x4`：
- `qword112`（`map+0x70`）= `x4` 原值。
- `byte89`（`map+0x59`）= `(x4 >> 32) & 0xf`（若为 0 则写默认 `5`；**该字段存的是重映射前的原值**）。
- `byte88`（`map+0x58`）各位：
  - **bit 5（`0x20`）= `x4` bit 41**（`lsr x11, x22, #0x24` + `and #0x20` 核对）；
  - **bit 3（`0x08`）= `x4` bit 40**（`lsr x10, x22, #0x25` + `and #8` 核对）；此外若内部描述符 `getDirection() == 2` 还会 `byte88 |= 8`；
  - **bit 4（`0x10`）**：仅当 `byte89` 经过条件重映射表（`0xfffffff007115138`，16 字节内容 `[1,2,3,4,5,0,0,0,0,0,0,0,0,0,15,0]`，脚本已核对）后的值属于 `{8,9,11,12}` **且 `x4` bit 39 为 0**，或该重映射后的值等于 **`10`** 时置 1，其余为 0；
  - bit 0/1 由基类 `init`（`0x1d8b90`）根据 `x4` bit 36 / bit 38 设置。

---

## 5. AGX 两条映射路径产出的 `options` 与真机日志对照

`AGXGartG14`（secure gart 具体虚表 `0xfffffff007c8cd20`）的 `vt+424`（`0xfffffff0081efb74`）按以下公式生成传给 `IOUAT::doMap` 的 `options`：

- `v7`（窗口 VA 判定）：`hi32 >= 0x11 && (va >> 33) >= 9 && hi32 >= 0x13 && (va >> 36) >= 7 && 0xFFFFFF9FFFE00000 <= va < 0xFFFFFFA189400000`。
- `v8 = a7 | v7`（`a7` 为 `mapOptions` bit 39 派生参数）；`v10 = v8 ? (a5 ? 1 : 3) : 0`；`v11 = v10 | 4`。
- 若 `!a6`（`a6` = `byte88` bit 5 = `mapOptions` bit 41）则 `v10 |= 8`。
- 若 `(va + 0x5E80000000) >> 22 < 5`（64 位无符号回绕后比较）则 `v10 = v11`。
- `v12 = (prot & 1) ? 0x100 : 0x300`（若 `a4` = `byte88` bit 4 为 1 则 `v12 = 0`）；返回 `v10 | v12`。

两条路径的差异（最终都调用同一个 `IOUAT::doMap` = `0xfffffff00a9adc84`：已核对 `mapInThisGart`/`mapWithAddress` 的调用跳板 GOT `0xfffffff007c99a50` 解码目标正是 `0xfffffff00a9adc84`）：

1. **`mapWithAddress`（子 Gart `vt+208` = `0xfffffff0081f1b20`）**：以 `a4=a5=a6=a7=0` 调 `vt+424`，随后按描述符 direction==2 或模式标志清 `0x202`/`0x200`。
   - 脚本穷举多组普通/边界/窗口 VA × `prot` 低 3 位 × 全部掩码组合（共 **2,880 种组合**），命中 Set A 的次数为 **0**。
   - 普通 VA（如真机 `232636` 日志中的 `0x6FFFFF8000`）算出 **`options = 0x308`**（`idx10 = 3`，`w = 10`，普通静默类）——**与真机 syslog `options: 0x308` 完全吻合**。
2. **`mapInThisGart`（`0xfffffff0081f0860`，由外层 Gart `vt+408` 向子 Gart 分发 `AGXSecureMemoryMap` 时调用）**：以 `byte88`/`qword112` 派生 `a4/a5/a6/a7` 调 `vt+424`，之后若跨 GART 清 `0x200`、direction==2 清 `0x202`，再调 `IOUAT::doMap`。
   - 窗口 VA（`0xFFFFFFA0C8BC8000`）：`byte88 = 0x30`（`a4=1, a5=0, a6=1, a7=0`）时算出 **`options = 0x3`**（Set A，`w=6`）——**与真机窗口 VA 实测 `options: 0x3` 完全吻合**；`byte88 = 0x20` 算出 `options = 0x303`（也是 Set A，`w=3`）。`byte88 = 0x00` 得 `0x30b`（Set B），`byte88 = 0x10` 得 `0xb`（Set B）。
   - **非窗口 VA 上的 Set A 静态配方（未验证用户态 selector 可达）**：非窗口 VA（`v7=0`，例如 `0x6FFFFF8000`）若走 `mapInThisGart` 且描述符 `direction != 2`，设 **`mapOptions`（`init` `x4`）bit 39 = 1、bit 40 = 0、bit 41 = 1**（最小代表值 **`0x28000000000`**），并使 `byte89 = 5`（即 bits 32–35 为 0 或 5）→ `byte88 = 0x20` → `a7=1` 强制 `v8=1`、`a6=1` 跳过 `|8`、`v12=0x300`，产出 **`options = 0x303`（`w=3`、`pte&0x1c=0` 的 Set A）**。
   - 为什么这个配方理论上有意思、又为什么不能直接当成果：非窗口 VA 在 `AGXGartG14::unmapWithAddress` 中**不调 `prepareFWUnmap`**（直接进 `IOUAT::doUnmap` / 卸载队列），若真能在非窗口 VA 上建立 Set A 页并这样卸载，`EP9` 会在 `w=3, pte&0x1c=0` 上**以纯逻辑方式触发 `3178`（`0x04000015`），零微秒竞态**。但两点必须说清：
     - **用户态最后一跳未验证**：`mapOptions` 的 bit 39/41 在 IOKit 外部方法参数校验里能否原样保留到 `createGPUMapping` 的 `x2`、以及非窗口 VA 能否走 `mapInThisGart` 而非 `mapWithAddress`，尚未证实；
     - **`3178` 是 SPTM panic（确定性断言/DoS 级 Oracle），不是静默跨属主物理内存访问原语**——它能作为验证状态机逻辑的探针，但不能被包装成 SPTM 绕过。

---

## 6. `state->type`（`byte0`）来源解释“为什么真机只有 `flush[64]` 翻转”

从 SPTM 状态对象初始化函数（`0xfffffff0270af44c`）与 bootstrap 代码直接读出类型码赋值，并核对各端点 `acquire`（`0xfffffff0270be6dc`）的掩码语义：

- **`acquire` 的 `type` 掩码（`w2`）判断的是 `(state->byte0 & mask) != 0`（按位与），不是 `type == mask`**！
- **池化客户端 `state`**（分配时 `current_state` 初值为 **`0`**，`EP0` 以 `expected=0, mask=5` 进入并置为 `2`）：
  - 本机 Private Mode（`G+0x10` = DT `agx-address-space-mgmt-mode` = **1**）下分配函数写 **`state->byte0 = 4`**（Shared Mode 下写 `1`）。两者都 **`byte0 & 5 != 0`**。
  - `EP10`（`SET_CTX_ID`）与 `EP11`（`REMOVE_CTX_ID`）的 `acquire` 掩码也是 **`5`** → 只放行这类池化客户端 `state`（`ctx ∈ 0..63`）。
  - **因此池化 `type = 4` 的 `state` 在 `EP7` 中只要扫到 Set A PTE（`byte56=1`），恒因 `byte0 & 5 != 0`（且 `H+24` 恒 `-1 != ctx`）走快路径写 `slot->state = 2` 返回 `0`**——XNU 拿到 `false` 直接跳过投固件环和 `blockForRingEmpty`！
- **bootstrap 全局窗口 `state`**（`0x270afe98` 与 `0x270aff78`）：
  - 一个写 **`byte0 = 2`**、`context_id = 0x40`（**64**）、`current_state = 2`；
  - 另一个写 **`byte0 = 8`**、`context_id` 初值也为 `0x40`、`current_state = 2`。
  - 两者都满足 `byte0 & 5 == 0`，可通过 `EP2/3/4/5/6/7/8/9` 的 mask `0xf` 进入页表操作，但**不能过 `EP10`/`EP11` 的 mask `5`**（所以窗口 `ctx=64` 不受池化 `removeClientContextID` 的 `3623` 断言约束，池化 `EP11` 也永远不会在 `ctx=64` 上跑——`EP11` 进门对 `ctx >= 64` 直接 panic `3604`）。
  - 其中 **`type = 2`、`ctx = 64` 的全局窗口 `state`** 就是真机上写 `flush[64].state = 1`、返回 `2`、触发固件环与 GXF 33 的对象。

这一节为此前真机报告观察到的现象提供了代码级闭环解释：**为什么普通沙盒 Metal/IOGPU 负载在 H 页上几乎只看到槽 64 活动，而看不到非 64 的 `flush[ctx].state` 变 1**——因为普通窗口映射共享 `type=2` 全局 `state`（`ctx=64`），而池化客户端 `type=4` 即便预刷到 `byte56=1` 也只写自己的槽为 `2` 并立即返回 `0`（不留给固件处理 `1` 的阶段）。

---

## 7. 其它机器码补充事实（边界补全）

1. **`EP13`（`REVOKE_SAPT_MULTIPAGE`）是 27.0 不可调用桩**：`0xfffffff0270f317c` 在函数前 0x24 字节内即把字符串 `"%s: SAPT Revocation is not supported (no SAPT)."` 的 VA 装入 `x0` 并 `bl` 到 `0x270f34fc`（panic）。SPTM 调它必 panic，不能作为卸载或 SAPT 失效原语。
2. **`IOUAT` 卸载是延迟队列，不是入队即清 PTE**：`IOUAT::doUnmap`（`0xfffffff00a9ae1c0`）只做 `queueUnmap`（`0xfffffff00a9ae2b0`）——把 40 字节一项的描述符/VA/长度写入 `IOUAT+64` 的 **32 槽队列**（计数在 `IOUAT+1344`，递归锁在 `IOUAT+1352`），满 32 时才就地触发 `commitUnmaps`（`0xfffffff00a9acb50`）。否则清 PTE 的 `EP8`/`EP9`（经 `pmap_iommu_unmap_internal` → PPL `0x367180`）要等到后续某个 `commitUnmaps` 触发点才执行。
3. **`doMap` 和 `prepareFWUnmap` 进门第一件事就是调 `commitUnmaps()`**，在拿 `this+40` 做各自 PPL 调用之前先清 32 槽队列；队列计数为 0 时 `commitUnmaps` 直接空返回（不跑 `EP9`、不动 `flush` 槽）。`commitUnmaps` 非空时按 VA 的第 `byte_FFFFFFF00ACD03A0`（=`39`）位分组排序后分批加锁/放锁调用 PPL unmap。本机 Private Mode（`agx-address-space-mgmt-mode=1`，三版 DT 均为 `1`）下这些 `IOUAT` 方法统一使用 `IOUAT+40` 实例锁。
4. **`commitUnmaps` 末尾调度的工作循环回调（`0x9ac10c`）不是异步 `commitUnmaps`**：它只消费回收队列（`IOUAT+1360` 数组）释放回收的 `IOMemoryDescriptor` 对象，不清页表。
5. **DT 三版对照复核**（脚本重新解析本地 27.0 与 b3 `DeviceTree.d27ap` 验证，`end == filesize` 精确对齐）：`/arm-io/sgx` 总属性数 27.0 为 **51**（含 `name`，非 `name` 为 50）、b3 为 **54**（非 `name` 为 53）；b3 新增非 `name` 属性恰好为 `gmmu-tlbi-verification-bit=16`、`gmmu-tlbi-verification-reg=0x204017038`、`verify-gmmu-tlbis-at-sync=1` 三项；`agx-address-space-mgmt-mode` 在两版中均为 **`1`**；`issue-gmmu-tlbis-at-retype` 在两版中均**不存在**（故 SPTM `G+0x80` 默认 0）。

---

## 8. English Executive Summary

**Scope & status**: Offline machine-code deep-dive and bit-exact Python simulation companion to `UAT_STATIC_MODEL_COMPLETE_27_0.md`. **Still no working SPTM bypass, no working PoC, and no newly triggered on-device assertions reported here.** No Apple binaries are redistributed.

**New verified contributions (all reproducible via `verify_uat_unmap_pte_handoff.py`, Python stdlib only):**
1. **PTE bit-3 self-marking explains why same-batch VA hammering never hits `EP7` `uat.c:2729`**: `EP7` (`0xfffffff0270ad5a4`) persists `pte |= 8` (AttrIndx = 2) into the page table and marks `state+0x38` (`byte56`) = 1 only for PTEs with `(pte&3)==3`, `w = ((pte>>4)&0xc)|((pte>>53)&3) ∈ {2,3,5,6,7}` and `(pte & 0x1c) == 0`. Because `EP7` itself flips `(pte & 0x1c)` to nonzero, **every subsequent `EP7` pass over the exact same VA batch skips all previously marked PTEs, leaves `byte56 == 0`, and exits early returning `0` without touching `flush[ctx]`**. Sub-batch pauses (`G+0x1b8` page limit) return `1` and resume via cursor `state+0x28`; they never skip unmarked tail pages. Hammering the same VA batch (including our published 26.65 s / 56,183 `prepareFWUnmap` run and later higher-rate runs) therefore self-masks mathematically; `2729` verification designs require disjoint fresh VA batches.
2. **Exact `EP5` PTE formula and `options` classification (`range(4096)` exhaustive)**:
   - `idx10 = ((options&3)<<2) | ((options&0x200)>>8) | ((options&0x100)>>8)`. Indices with `(1<<idx10) & 0x4ac0` (i.e. `{6,7,9,11,14}`) hit a panic stub at `uat.c:727` (`0x0400001f`); they match **exactly** the indices holding `0xff` in table `0xfffffff0270199b0` (`[0,8,9,10,4,1,255,255,5,255,2,255,6,7,255,3]`).
   - `w` recovered from the constructed PTE equals table entry `T` exactly, and `(pte & 0x1c) == 0` iff `(options & 4)==0` and `(options & 8)==0`. Classification depends **only on `options & 0x30f`** (bits 4–7 are ignored).
   - In `uuc_unmap_pte_update` (`0xfffffff0270ad0c0`): invalid `(pte&3)!=3` panics `3153` (`0x0400000e`); `ctx > 64` silently clears PTE valid bits; for `ctx <= 64` (64 included) `w ∈ {2,3,5,6,7}` with `(pte & 0x1c)==0` panics **`3178`** (`0x04000015`), with nonzero AttrIndx sets `byte64` (`state+0x40`) and clears low 2 bits, other `w` clears silently. `EP10`/`EP11` accept `ctx < 64` only (asymmetry).
   - Canonical Set A representatives under `options & 0x30f` are **exactly `{0x2, 0x3, 0x103, 0x202, 0x303}`**. `0x308` (ordinary VA) and `0x108` are plain silent-clear classes, not Set A.
   - Re-mapping an already-valid PTE via `EP5` **panics immediately (line 2398)** — using `doMap` to overwrite an `EP7`-marked VA to reset bit 3 is a self-inflicted assertion path.
3. **User-space `mapOptions` → `EP4` options chain via PAC call-discriminator tracing**: large vtable slots are emitted as `mov x17, #off; add x16, x16, x17; ldr` (invisible to `ldr #off` scans), and each signature has a unique `blraa` salt. Matching salts (`createMemoryMap` slot `vt+0x5a8` salt `0x11da`; `AGXSecureMemoryMap::init` `vt+0x88` salt `0x7585`; allocator `vt+0x668` salt `0x7832`) proves `init`'s 64-bit `x4` (`mapOptions`) comes from parameter `x2` of `IOGPUMemory::createGPUMappingInTaskAtAddressLengthAlignment` (`0xfffffff0099068e4`) — the only caller of secure `createMemoryMap` across AGX kext, IOGPUFamily and kernel. `init` packs `x4` into `byte88`/`byte89`/`qword112`.
4. **`mapInThisGart` vs `mapWithAddress` options behavior (matches device `0x3` vs `0x308` logs)**:
   - `mapWithAddress` (`vt+208`) passes `a4=a5=a6=a7=0` into `vt+424` (`0xfffffff0081efb74`); across 2,880 sampled VA/prot/mask combinations it produces **zero** Set A PTEs, yielding `options: 0x308` on ordinary VAs (matching device syslog) and Set B on window VAs.
   - `mapInThisGart` on window VAs with `byte88 = 0x30` produces `options = 0x3` (matching device window logs). Statically, on non-window VAs with `direction != 2`, `mapOptions = 0x28000000000` (`bit39=1, bit41=1, bit40=0`) forces `byte88 = 0x20` → `options = 0x303` (Set A). Because non-window unmap skips `prepareFWUnmap`, such a page *would* deterministically hit `EP9` `3178` with zero race — **but user-space delivery of bit39/bit41 and `mapInThisGart` placement on a non-window VA are unverified, and `3178` is an SPTM panic (assertion oracle), not a silent cross-owner primitive**.
5. **`state->type` source explains why only `flush[64]` shows `state=1` on device**: pool client `state` objects start at `current_state=0` (initialized by `EP0` mask 5) with `type=4` in Private Mode (`type=1` in Shared Mode), so `(type&5)!=0` forces `EP7` fast-path `state=2` / return `0` (skipping firmware ring submission); `EP10`/`EP11` (mask 5) only operate on these pool states (`ctx < 64`). Only the bootstrap global window state with `type=2` (`ctx=64`, `byte0&5==0`) writes `flush[64].state=1` and returns `2` to trigger firmware ring flush.

**Reproduction**:
- Zero external files: `python3 verify_uat_unmap_pte_handoff.py --self-test` → **16/16 PASS**.
- With local IPSW-extracted `sptm.macho` (27.0 and 24B5099f), AGXG14P Mach-O and `DeviceTree.d27ap` payloads (flags `--sptm27`, `--sptmb3`, `--agx`, `--dt27`, `--dt-b3`): **16/16 simulation + 27/27 binary/DT checks PASS**, byte-identical to `evidence_uat_unmap_pte_handoff.json`, and passes personal-identifier hygiene checks.
