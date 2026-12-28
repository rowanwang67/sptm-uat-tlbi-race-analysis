# iOS 27.0 SPTM UAT 静态竞争模型、权限核查与最小验证参数报告（静态阶段推完版）

- **日期**：2026-12-26
- **基线样本**：A15 `iPhone14,7` (`d27ap`, SoC `t8110`) iOS **27.0 (`24A437`)** SPTM（SHA-256 `92f1f932d0a5bc8b2c47c2b7764f319f9575a04ccb387cc70c3a4d28a2f196e8`）；修后对照 **27.2 beta 3 (`24B5099f`)** SPTM（SHA-256 `6286607ca0b2d24e7c4f7b3cc0e3e7382df508250c2d1226f973289056640359`）；27.0 原生 `com.apple.kernel`、`IOGPUFamily`（2,215/2,215 全量反编译）、`AGXG14P`（3,222/3,222 全量反编译）；GPU 固件 `armfw_g14p`（b2/27.0 同码 vs b3）；M3 (`j607ap` / `t8122`) 27.0 SPTM 与 DeviceTree、iBoot 交叉样本。
- **分析深度声明**：SPTM 27.0 全量反编译 642/642（本阶段另对未列入函数表的 PACIBSP 子入口 `loc_FFFFFFF0270BE6DC` 做了原始机器码级复核）；XNU/IOGPUFamily/AGX kext 均为 27.0 原生全量反编译 + 关键位置逐指令机器码核对。
- **自动化自证脚本**：`verify_uat_static_model.py`（仅依赖 Python 3 标准库，无需 IDA/capstone）在本机四份二进制上 **9/9 PASS**（输出 `evidence_uat_static_model.json`）。

---

> **后续补充深读（2026-12-28）**：[`UAT_UNMAP_PTE_HANDOFF_AND_OPTIONS.md`](./UAT_UNMAP_PTE_HANDOFF_AND_OPTIONS.md) —— 补充 `EP5` PTE 精确构造公式与 `options` 分类、`EP7`/`EP9` PTE bit 3 自标记（解释同批 VA 重复压测为何恒空转）、`mapOptions` → `doMap options` 参数链（PAC 调用盐追踪）与 `state->type`（`byte0`）初始值来源，附独立标准库复算脚本。

## 0. 诚实结论：静态推完了什么，还没证明什么

**本次静态已经完成的部分（代码级证据确凿）**：
1. 纠正了此前端点表读取错位导致的“b3 加锁端点名单”错误：b3 加新 Dekker/门闩/GMMU 校验块的 **UAT 端点是 `ep3 UNMAP_TABLE`、`ep7 PREPARE_FW_UNMAP_CONTINUE`、`ep9 UNMAP_CONTINUE`、`ep11 REMOVE_CTX_ID`**（外加非 UAT 分发表中的 **`SPTM_FUNCTIONID_RETYPE`**），而不是之前公开文档误写的 ep2/6/8/10。
2. 把 **27.0 UAT 端点的状态机与全部锁域**推到了机器码层：`state+0x1A` 门闩 CAS（expected→1，不符即 panic）、`ttbat_lock`、`IOUAT+40` 实例锁、XNU `pmap_iommu_ioctl` 内 **仅 48864/48865 才加的全局锁 `qword_AD84E98`**、AGX GART/context 锁。
3. 把 **XNU ↔ AGX kext ↔ GPU 固件**之间触发缓存刷新的最后一跳闭合：`AGXSecureGart::unmapFromThisGart` → `IOUAT::prepareFWUnmap` → SPTM ep6/ep7 写 `H->flush[ctx]` → `AGXArmFirmwareASC` 槽 `+552`（`insertNewMappingEntry` 写 256×24B 环）与槽 `+568`（`blockForRingEmpty` 自旋等待固件读指针追上写指针）→ 固件消费函数 `sub_29230` → `GENTER` opcode 33 → `_rtk_mmu_uat_flush_request` → `_rtk_cache_clean_invalidate` 并置 `flush_state=2` → SPTM `ep9` 检查 `flush_state`、清零并进入 `iommu_unregister_mapping` + 物理帧引用释放。
4. 逐行读出了 b3 新增的 `G+129` 门控块的**精确插入位置与内部逻辑**，并确认它不是“包住整个端点互斥”，而是**紧跟在 CPU `TLBI + dsb` 之后做 GMMU 硬件寄存器完成位 + 共享标志位核验（失败主动 panic）**。同时确认该块受 DeviceTree 键 `verify-gmmu-tlbis-at-sync` 门控，27.0 DT 无此键、b3 才加 `=1`。
5. 静态核实了 `AGXDeviceUserClient` 的 **权限与 entitlement 门槛**：打开连接无需私有 entitlement（`IOGPU::newUserClient` 对 `clientType` 低 16 位 == **1** 创建 `AGXDeviceUserClient`，== 33 创建 `IOGPUMemoryInfoUserClient`）；普通无 `gpu-restricted` entitlement 的进程使用 **表 A（全 56 个选择子）**；只有带 `com.apple.private.gpu-restricted` 或 `com.apple.developer.gpu-restricted` 的受限客户端才切到表 B，而**表 B 依然保留选择子 6/7/8/25（建队列、建资源、提交命令缓冲）**。
6. 推出了 **3 组精确交错时序（I1/I2/I3）** 和 **5 个互不相同的 panic 原因字符串 Oracle**（可将不同竞争结果区分开）。

**仍未证明（绝不夸大）**：
- **尚未在真机触发过任何一次竞争**（0% 动态验证）。
- 尚未证明能稳定复现“**非 panic 的陈旧 GMMU TLB / 映射残留**”，更**没有证明它能转化为可控任意物理地址写或完整 SPTM 绕过原语**。当前很多失败交错在 27.0 上的第一落点是 **SPTM / XNU panic（设备重启）**；是否能抢在断言之前形成可利用的静默错位，只能靠后续动态实验回答。

---

## 1. 公开文档勘误（必须同步到 GitHub）

| 位置 | 旧说法（错误） | 经核实的新结论（正确） |
|---|---|---|
| `reachability/UAT_REACHABILITY_COMPLETE_27_0.md` §0/§3/§5、`reachability/AGX_UserClient_UAT_Reachability.md` §4 | 按 `{name@0, fn@8, flags@16}` 从 `0x...1c0e0` 读 UAT 表，导致名字与函数错位一项；写成 b3 锁了 `ep2 MAP_TABLE`、`ep6 PREPARE_FW_UNMAP_BEGIN`、`ep8 UNMAP_BEGIN`、`ep10 SET_CTX_ID`，而 `ep11 REMOVE_CTX_ID` 未加锁 | UAT 表真实起点 **`0xfffffff02701c0d0`**，每项 24B **`{fn@0, flags@8, name@16}`**（`0x1c0e0` 是第 0 项的 `name` 字段，不是表头）。用真实布局 14 项函数体内 `sptm_uat_*` 断言字符串与 `name` 100% 对应。b3 实际加新块的是 **`ep3 UNMAP_TABLE`、`ep7 PREPARE_FW_UNMAP_CONTINUE`、`ep9 UNMAP_CONTINUE`、`ep11 REMOVE_CTX_ID`**，外加非 UAT 表的 **`SPTM_FUNCTIONID_RETYPE`**。`ep2`、`ep6`、`ep8`、`ep10` **均未加锁** |
| 同上 §0/§5 对“不同 XNU 锁域并发”的表述 | 暗示 ep10 `SET_CTX_ID` 与 ep11 `REMOVE_CTX_ID` 与其他路径无全局串行，且端点之间可因状态门闩并发改同一对象 | 补充实测：**`pmap_iommu_ioctl` 对 ioctl `48864`（SET_CTX）与 `48865`（REMOVE_CTX）在 GENTER 前后额外获取并持有全局锁 `qword_AD84E98`**；而且 **12 个 UAT 端点都会先 CAS 抢 `state+26` 状态门闩，失败直接 SPTM panic**（不允许同一 `state_object` 并发跑两个端点）。真正没被互斥挡住的是：**（a）SPTM CPU vs GPU 固件/GMMU（固件不读 `state+26`、`ttbat_lock`、`IOUAT+40`、`qword_AD84E98` 中的任何一把）；（b）`48870 PREPARE_FW_UNMAP` 与 `pmap_iommu_map/unmap` 不进 `qword_AD84E98` 全局锁，跨 `IOUAT` 实例/跨 `state_object` 并发时共享 `H` 的全局字段（`H+24`、`H+1592`、`H+16/17/20`）与 GMMU TLB 状态** |
| 根 `README.md` §可达性 / `reachability` 中“`userClientType` 未确认” | `IOServiceOpen` 的 `userClientType` 留作真机枚举 | 已从 `IOGPU::newUserClient`（`0xfffffff009937110`，`AGXAcceleratorG14P` 主虚表字节槽 `+0x468`）静态锁定：**`clientType`（低 16 位）= 1** 分配 `AGXDeviceUserClient`，**= 33** 分配 `IOGPUMemoryInfoUserClient`，其余返回 `0xE00002C2`；服务侧类名 `IOGPU`（`IOGPU` 子类 `AGXAcceleratorG14P`/`AGXAcceleratorG14` 均继承此虚槽） |

---

## 2. SPTM 权威 UAT 端点表与 b3 修改面（100% 自证）

### 2.1 表结构与 14 项精确映射

每项 24 字节：**`+0 fn_ptr, +8 flags (全 0), +16 name_ptr`**（链式修复 raw 低 32 位加 `__TEXT` vmaddr `0xfffffff027004000` 解码）。验证方法：每个函数自身的断言字符串 `sptm_uat_*` 与表项 `name` 一一吻合。

| ep | 表项名称 | 27.0 A15 函数 VA | 27.0 函数体自证名 | b3 函数 VA | 27.0→b3 字节长度 | b3 是否新增 G+129 块 |
|---|---|---|---|---|---|---|
| 0 | `SPTM_UAT_ENDPOINT_INIT_STATE` | `0xfffffff0270aeed4` | `sptm_uat_init_state` | `0xfffffff0270af568` | 未加锁 | 否 |
| 1 | `SPTM_UAT_ENDPOINT_DESTROY_STATE` | `0xfffffff0270aeb0c` | `sptm_uat_destroy_state` | `0xfffffff0270af1a0` | 未加锁 | 否 |
| 2 | `SPTM_UAT_ENDPOINT_MAP_TABLE` | `0xfffffff0270ae830` | `sptm_uat_map_table` | `0xfffffff0270aeec4` | 未加锁 | **否** |
| 3 | `SPTM_UAT_ENDPOINT_UNMAP_TABLE` | `0xfffffff0270ae534` | `sptm_uat_unmap_table` | `0xfffffff0270aea24` | **764B → 1184B（+420B）** | **是** |
| 4 | `SPTM_UAT_ENDPOINT_MAP_BEGIN` | `0xfffffff0270ae210` | `sptm_uat_map_begin` | `0xfffffff0270ae700` | 未加锁 | 否 |
| 5 | `SPTM_UAT_ENDPOINT_MAP_CONTINUE` | `0xfffffff0270ada40` | `sptm_uat_map_continue` | `0xfffffff0270adf30` | 未加锁 | 否 |
| 6 | `SPTM_UAT_ENDPOINT_PREPARE_FW_UNMAP_BEGIN` | `0xfffffff0270ad8a4` | `sptm_uat_prepare_fw_unmap_begin` | `0xfffffff0270add94` | 未加锁 | **否**（尾部直接调 ep7） |
| 7 | `SPTM_UAT_ENDPOINT_PREPARE_FW_UNMAP_CONTINUE` | `0xfffffff0270ad5a4` | `sptm_uat_prepare_fw_unmap_continue` | `0xfffffff0270ad8f0` | **768B → 1188B（+420B）** | **是** |
| 8 | `SPTM_UAT_ENDPOINT_UNMAP_BEGIN` | `0xfffffff0270ad28c` | `sptm_uat_unmap_begin` | `0xfffffff0270ad5d8` | 未加锁 | **否** |
| 9 | `SPTM_UAT_ENDPOINT_UNMAP_CONTINUE` | `0xfffffff0270ac614` | `sptm_uat_unmap_continue` | `0xfffffff0270ac7b8` | **624B → 1048B（+424B）** | **是** |
| 10 | `SPTM_UAT_ENDPOINT_SET_CTX_ID` | `0xfffffff0270ac298` | `sptm_uat_set_ctx_id` | `0xfffffff0270ac43c` | 未加锁 | **否** |
| 11 | `SPTM_UAT_ENDPOINT_REMOVE_CTX_ID` | `0xfffffff0270abc74` | `sptm_uat_remove_ctx_id` | `0xfffffff0270abc74`（VA 不变） | **1036B → 1456B（+420B）** | **是** |
| 12 | `SPTM_UAT_ENDPOINT_GET_INFO` | `0xfffffff0270ab9e0` | `sptm_uat_get_info` | `0xfffffff0270ab9e0` | 未加锁 | 否 |
| 13 | `SPTM_UAT_ENDPOINT_REVOKE_SAPT_MULTIPAGE` | `0xfffffff0270f317c` | `sptm_uat_revoke_sapt_multipage` | `0xfffffff0270f3d60` | 不支持 panic 桩 | 否 |

第 5 个新增代码面（非 UAT 表）：
- `SPTM_FUNCTIONID_RETYPE`（27.0 表项起始 VA `0xfffffff027022268`，函数 `0xfffffff0270e8d9c`）与别名项 `TXM_TO_SPTM_ENDPOINTID_RETYPE` 指向同一个处理函数；在 b3 中表项位于 `0xfffffff027022278`，函数 **`0xfffffff0270e96f8`**，字节长度 **`2440B → 3108B（+668B）`**。其内部是 **`sptm_retype`**（含内联的 `perform_gmmu_tlbi_if_needed`），不是单纯页表操作——它对物理帧做页类型（FTE `frame_type`）转换前会按需发 GMMU/CPU TLBI。

---

## 3. SPTM 27.0 状态机、锁域与并发边界

### 3.1 `acquire_uat_state_object`（`0xfffffff0270be6dc`）

该子入口位于 IDA 归并的 `sub_BE4E0` 尾部，带独立 `PACIBSP` 开头（`0xbe6dc`）。参数：
- `x0` = 传入的 UAT 状态标识/页地址（端点第 1 参数 `a1`），内部经 `sub_BE6DC` 校验合法页对齐与范围后解析出状态对象指针 `state`（返回 `state` 指针给调用者）；
- `w1` = **`expected_state`**；`w2` = **允许的 `state->type` 掩码**。

关键机器码（`0xfffffff0270be85c` 起，字节级核实）：
```
0xbe85c: ADD  X8, X0, #0x1a        ; &state->current_state (offset 26)
0xbe860: MOV  W9, #1
0xbe864: MOV  X10, X19             ; X19 = w1 expected_state
0xbe868: CASAB W10, W9, [X8]       ; [state+26]: expected_state -> 1 (UAT_STATE_LOCKED)
0xbe86c: CMP  W10, W19
0xbe870: B.NE #0xbe98c             ; 失败 -> 断言 panic
```
`0xbe98c` 分支构造 `state_object->current_state` / `expected_state` / `"UAT_STATE_LOCKED"` / `"acquire_uat_state_object"` / `"uat_validation.c"` 调用 **`0xfffffff0270f353c`（SPTM panic/assert）**，不是返回可恢复错误码。在进入 CAS 之前还会检查 `(*state & type_mask) != 0`（类型不符同样走 panic）。

释放由每个端点用 `atomic_compare_exchange_strong_explicit(&state[26], expected=1, target)` 写回目标状态，写回不符再触发 `"release_uat_state_object: state_guard_release"` panic。

### 3.2 12 个端点的门闩期望态、类型掩码与状态机

`state+26`（`current_state`）取值语义（结合门闩转移推导）：
- `0`：未初始化状态对象（`INIT_STATE` 专属入口）
- `1`：`UAT_STATE_LOCKED`（端点执行中临时占用态）
- `2`：就绪/空闲态（`READY`）
- `3`：`MAP_BEGIN` 后的批量映射进行中（`MAP_CONTINUE` 期待值）
- `4`：`PREPARE_FW_UNMAP_BEGIN` 后的固件卸载准备进行中（`PREPARE_FW_UNMAP_CONTINUE` 期待值）
- `5`：`UNMAP_BEGIN` 后的批量卸载进行中（`UNMAP_CONTINUE` 期待值）

| ep | 端点 | acquire `w1` (`expected_state`) | acquire `w2` (`type` 掩码) | 完成/继续时写回 `state+26` | 返回给 XNU 的含义 |
|---|---|---|---|---|---|
| 0 | `INIT_STATE` | `0` | `5` (type 1/4/5) | `2` | 设置根表物理地址、改变根页 subtype |
| 1 | `DESTROY_STATE` | `2` | `5` | `2` / 销毁 | 释放状态 |
| 2 | `MAP_TABLE` | `2` | `15` | `2` | 映射下级页表描述符（`*ttep = paddr\|3`） |
| 3 | **`UNMAP_TABLE`** | `2` | `15` | `2` | 清 `*ttep = 0`、`dsb(2)`、`sub_AC080` TLBI、`dsb(3)`、递减父/子页表引用计数；**b3 在 `sub_AC080` 后插门闩核验** |
| 4 | `MAP_BEGIN` | `2` | `15` | `3`（继续） | 保存段数组与 map 参数 |
| 5 | `MAP_CONTINUE` | `3` | `15` | `3`（未完）或 `2`（完） | 批量填 PTE |
| 6 | `PREPARE_FW_UNMAP_BEGIN` | `2` | `15` | 先置 `4`，尾调 ep7 后由 ep7 写回 | 校验 `H+8 micro_magic == 0x4B1D000000000002`；把 `a2`/`a3` 写入 `state+32`（起始 VA）/`+48`（页数 `num_mappings`）、`+40=0`（cur 页索引）、`+56=0`，释放到 4 后**直接尾调 `sub_AD5A4`（ep7）** |
| 7 | **`PREPARE_FW_UNMAP_CONTINUE`** | `4` | `15` | 未完回 `4`（返回 `1`）；完成回 `2`（返回 `2` 或 `0`） | 见 §3.3；**b3 在 `sub_AC080`/`dsb(3)` 与 `*v20=v22`（写 flush_state）之后插门闩核验** |
| 8 | `UNMAP_BEGIN` | `2` | `15` | `5` | 校验 `micro_magic == ...0002`、初始化卸载段与 `state+32` 阶段=1，尾调/驱动 ep9 |
| 9 | **`UNMAP_CONTINUE`** | `5` | `15` | 未完回 `5`（返回 `1`）；完成回 `2`（返回 `0`） | 见 §3.3；**b3 在阶段 2 的 `sub_AC080` TLBI + `dsb(3)` 之后、写阶段 3/4 之前插门闩核验** |
| 10 | `SET_CTX_ID` | `2` | `5` | `2` | 校验 `ctx_id < 0x40`、当前 `context_id == 0xFFFF`；拿 `ttbat_lock` 写 `state->context_id` 与 TTBAT 两项 `(paddr & mask) \| (ctx<<48) \| 1` |
| 11 | **`REMOVE_CTX_ID`** | `2` | `5` | `2` | 见 §3.4；**b3 在 TLBI ASID + `dsb(3)` 之后、检查 `H+24` 之前插门闩核验** |

> 重要推论：**同一个 `state_object` 上不可能“安静地并发执行两个端点”**——第二个端点的 CAS `expected→1` 会立即失败并触发 SPTM panic。因此把“同一 state 上两个端点并发改 `state+32` 字段而不 panic”当作模型是错误的。真正的跨域无保护窗口发生在：
> 1. **SPTM（CPU/GL2）与 GPU 固件/RTK 线程/GMMU**之间：固件根本不读 `state+26`、`ttbat_lock`、`IOUAT+40`、`qword_AD84E98`；
> 2. **不同 `state_object` / 不同 `IOUAT` 实例**同时操作共享 `H` 全局字段（`H+24`、`H+1592`）或同一段 GMMU 翻译缓存；
> 3. **XNU 显式断言检查之间的时间窗口**（panic 本身就是断言检查失败的表现，若竞争对手在检查窗口之后改写状态则可能漏过检查）。

### 3.3 `PREPARE_FW_UNMAP`（ep6+ep7）与 `UNMAP`（ep8+ep9）精确数据流

**`state_object` 字段（实测伪代码复核）**：
- `+0` u8 `type`（位掩码校验：`type&5` 表示特定上下文类型类；`type&0xE` 与 TTBR 根表有效性相关）
- `+8` / `+16`：`ttbr0` / `ttbr1` 根表物理地址
- `+24`（u16）：`context_id`（缺省 `0xFFFF`）
- `+26`（u8）：`current_state` 门闩
- `+32`：ep7 中 = `start_vaddr`（起始虚拟地址）；ep9 中 = **阶段号**（1/2/3/4/0）
- `+40`（qword）：ep7 中 = `cur_mapping`（当前页索引）；ep9 中 = `num_segments`（段循环数）
- `+48`（qword）：ep7 中 = `num_mappings`（本次 prepare 总页数）
- `+56`（u8）：ep7 中 `bit0` = 是否修改了 PTE（需发 TLBI/flush）
- `+64`（u8）：ep9 中 `bit0` = 卸载的 PTE 中是否存在需要 cache flush 的类型（决定是否进 phase 3）
- `+72` 起：16B/段的 `{start_vaddr, num_mappings_pages}` 数组（ep9 phase 2 按段循环发 TLBI）

**ep7 `PREPARE_FW_UNMAP_CONTINUE`（27.0 `0xad5a4`）逐行要点**：
1. 遍历 `cur = state->qword[5] (+40)` 到 `end = state->qword[6] (+48)`，当前页 VA `v7 = start_vaddr + cur*0x4000`；按 `G+417`（`uat-vaddr-size - 1`，默认 `39`）选择 TTBR0/TTBR1 并定位 PTE。
2. 若 PTE 有效（`(*pte & 3) == 3`）且特定类型编码满足、且 `(pte & 0x1C) == 0`（AttrIndx 当前为 0），写 **`pte |= 8`**（将 AttrIndx 置为非 0 的 `2`，为后续非缓存/非缓存一致卸载做准备），并设 `state[56] = 1`。
3. 批次达到 `G+440`（`uat-mapping-limit`，**DT 缺省值实测为 256**，不是 64）且还有剩余：保存 `cur` 进度，状态写回 `4`，返回 `1`（XNU 继续循环）。
4. 全部完成且 `state[56]&1 != 0` 时：`dsb(2)` → 调 **`sub_AC080`**（CPU 侧 `TLBI` 表分发器，含 `TLBI VAE1OS / VALE1OS / RVAE1OS ...` 等 ARM 指令序列，不是固件消息也不是直接 GMMU MMIO 写）→ 然后**无任何锁**地：
   - 读 `ctx_id = *(u16*)(state+24)`（若 `>0x40` 直接返回 `v15=0`）；
   - 取 `flush = H + 32 + 24*ctx_id`，**断言 `flush->flush_state == 0`**（非 0 立即 panic：`sptm_uat_prepare_fw_unmap_continue`，`uat.c:2729`）；
   - 写 `flush->start = start_vaddr`（`+8`）、`flush->size = total_pages << 14`（`+16`）；
   - 读 `H+24`（固件活跃 context_id）和 `H+1592`（`powered_off`）：若 **`powered_off & 1`** 或 **`(state->type & 5) != 0 && H->active_ctx != ctx_id`**，则 `flush->start = (flush->start & 0xFFFFFFFFFFFF) | 0xDEAD000000000000`，并写 **`flush->flush_state = 2`**，函数返回 **`0`**；否则写 **`flush->flush_state = 1`**，函数返回 **`2`**。
5. 状态写回 `2`，返回 `v15`（`0` 或 `2`）。XNU 外层循环 `*out_byte = (i == 2)`，即只有 `flush_state` 被置为 `1` 时 `prepareFWUnmap` 才对 AGX 返回 `true`。

**ep9 `UNMAP_CONTINUE`（27.0 `0xac614`）阶段机**：
- `state+32 == 1`（初始）：walker `sub_AC884(state, &processed, sub_AD0C0)`：
  - 回调 `sub_AD0C0`（`uuc_unmap_pte_update`）先断言 `(*ptep & 3) == 3`（有效 PTE，否则 panic `uat.c:3153`）；对 `ctx_id <= 0x40` 且特定属性类型，**若 `(prev_pte & 0x1C) == 0`（AttrIndx 仍为 0）则 panic `uat.c:3178`**，否则置 `state[64] = 1`（需要 cache flush）；最后写 **`*ptep = prev_pte & ~3ULL`**（清低 2 位使描述符无效，保留高位地址与属性供 phase 4 读）。
  - walker 返回 1 或批达 `G+440`：返回 `1`（状态保持 5）。
  - 否则置 `state+32 = 2` 落入下段。
- `state+32 == 2`：按 `state+40` 段数遍历 `state+72` 段数组，对每段调用 **`sub_AC080(state, seg_start, seg_pages << 14, 1)`（CPU `TLBI`）**，之后 `dsb(3)`，计算阶段 **`4 - (state[64] & 1)`**（需要 flush → 阶段 `3`，否则 → 阶段 `4`）并写入 `state+32`。
  - **b3 的新增门闩核验块就插在这段 `dsb(3)` 之后、`4 - (state[64]&1)` 计算与写阶段号之前。**
- 阶段 `3`（仅 `state+64&1` 时进入）：
  - 读 `ctx_id = *(u16*)(state+24)`（要求 `<0x41`），取 `slot = H + 32 + 24*ctx_id`；
  - 检查 **`if ((*(u8*)(H+1592) & 1) == 0 && *slot == 1)` → SPTM panic（`sptm_uat_unmap_continue`，`uat.c:3460`）**；
  - 通过后 **SPTM 自己写 `*slot = 0`**、`dmb ish`（`dmb(3)`）、置 `state+32 = 4`（无 Dekker 锁）。
- 阶段 `4`：walker `sub_AC884(state, &processed, sub_ACA80)`：
  - `sub_ACA80` 从 PTE 提取物理地址 `paddr` 和类型编码：若 `G+128`（`issue-gmmu-tlbis-at-retype`）置位则更新 `cpu_page_tsd` ASID 簿记；随后调用 **`sub_FFFFFFF0270E0A18(paddr, 1 或 2)`** —— 该函数串自证为 **`iommu_unregister_mapping`**（`sptm_iommus.c:900` 区域），把物理页从对应 IOMMU（含 GPU）注销映射；最后递减父页表与目标物理帧的引用计数（`loc_DFF8C` 减计数、`sub_DFC5C` 释放帧）。
  - walker 返回 1 则返回 `1`（继续 phase 4）；全部完成则 `state+32 = 0`、状态释放回 `2`、返回 `0`。

> 这里看清了 **ep7 与 ep9 的契约**：
> - ep7 把 AttrIndx 改成非 0 并写 `flush_state = 1`，是为了在 `unmap` 时满足 `uuc_unmap_pte_update` 的 `(prev & 0x1C) != 0` 条件而置 `state+64=1`（从而进入 phase 3 的固件 flush 检查）。
> - SPTM 预期：**在 `prepareFWUnmap` 返回 true 之后、`commitUnmaps` 跑到 ep9 phase 3 之前，固件必须把 `flush->flush_state` 从 `1` 推进到 `2`（或 `powered_off` 被置 1）**。phase 3 一旦发现 `powered_off==0` 且 `flush_state` 仍是 `1`，立刻 panic `uat.c:3460`。

### 3.4 `SET_CTX_ID`（ep10）/ `REMOVE_CTX_ID`（ep11）精确顺序与锁

- **ep10 `SET_CTX_ID`**：`acquire(expected=2, type_mask=5)` → 校验 `ctx_id < 0x40` → 校验 `state->context_id == 0xFFFF` → CAS 抢 `ttbat_lock`（`G+96`，锁值 `(2*cpu_slot)|1`，抢不到立即 panic 而非自旋）→ 写 `state->context_id = ctx_id` → 检查 TTBAT 槽 `G+120` 的 16 字节两项低 bit 未置位 → 写两项 `(paddr & 0x3FFFFFFC000) | ((ctx&0x7FFF)<<48) | 1` 及 TTBR1 项 → `dmb ish` → 释放 `ttbat_lock` → 释放 `state+26` 回 `2`。
- **ep11 `REMOVE_CTX_ID`**（27.0 `0xabc74`）：
  1. `acquire(expected=2, type_mask=5)`，`ctx = *(u16*)(state+24)`，校验 `ctx < 0x40`；
  2. **先检查 `H->flush[ctx].flush_state == 0`**（非 0 panic `uat.c:3623`）；
  3. CAS 抢 `ttbat_lock`；
  4. 校验 TTBAT 槽两个 qword 低 bit 有效后写 `& ~1ULL` 清有效位；
  5. 若 `G+128 & 1` 递增计数器字节，`dsb(2)`；
  6. 对该 `ctx` 发 ASID TLBI（`G+416`（`uat-enforce-gpu-carveout`，默认 1）非 0 时走 `sub_AC080`，否则内联 `TLBI ASIDE1OS`），`dsb(3)`；
  7. 若 `G+128 & 1` 递增第二计数器字节；
  8. **然后才检查 `*(u32*)(H+24) == ctx`**（若固件当前活跃 context_id 等于正在移除的 `ctx`，panic **`uat.c:3705`**）；
  9. 写 `state->context_id = 0xFFFF`（-1），释放 `ttbat_lock` 与 `state+26`。
  - **b3 把 `G+129` 门控的新块精确插在步骤 6 的 `dsb(3)` 之后、步骤 7/8 的 `H+24` 检查与清 `context_id` 之前。**

---

## 4. `H`（`gfx-handoff-base`）与全局对象 `G` 的精确偏移

`H` 是 DT `/arm-io/sgx` 下 **`gfx-handoff-base`** 指向的物理共享区（16KB 页，SPTM bootstrap 把 `gfx-handoff-base` 经页帧转 VA 存到 `G+312`（27.0）/ `G+328`（b3））。固件中的 `H` 指针全局变量为 `qword_FFFFFF80000581F0`（b2 与 b3 同址）。

| `H` 偏移 | 类型 | 含义与写入者（27.0） | 读取者 |
|---|---|---|---|
| `+0` | u64 | 主 magic `0x4B1D000000000002`（SPTM bootstrap 写；b3 写 `...0003`） | 固件 `sub_4873C` 校验 `*(H)==*(H+8)` |
| `+8` | u64 | `micro_magic` 镜像（**固件 bootstrap 写** `0x4B1D000000000002`，b3 为 `...0003`） | SPTM ep6/ep8 `*_BEGIN` 校验；不等即 `VIOLATION` panic |
| `+16` | u8 | Dekker `flag[0]`（CPU/SPTM 方标志；27.0 SPTM 不写，b3 SPTM 写 `1→0`） | Dekker 算法双方 |
| `+17` | u8 | Dekker `flag[1]`（固件方标志；27.0 固件 `dekkerlock_lock(H+16, 1)` 写 `1`、解锁清 `0`；b3 固件删除） | Dekker 算法双方 |
| `+20` | u32 | Dekker `turn`（SPTM init 写 `1`；27.0 固件解锁写 `0`；b3 SPTM 释放时写 **`1`**） | Dekker 算法双方 |
| `+24` | u32 | **固件当前活跃 `context_id`**（SPTM init 写 `0xFFFF`；固件 bootstrap 写 `-1` 并将 FW 全局镜像 `dword_FFFFFF80000581F8` 置 `-1`；固件 setter 函数 `sub_48810`(b2)/`sub_487C0`(b3) 写此字段同步更新镜像，但该 setter 在两个固件镜像中均无直接调用者/静态表引用） | SPTM ep7 和 ep11（无锁读） |
| `+32 + 24*ctx` | 24B 槽 ×65（`ctx` 0..64） | `flush[ctx]` 槽：`+0` u32 `flush_state`（`0` 空闲 → SPTM 写 `1` 请求 flush / `0xDEAD` 路径写 `2` → 固件消费后写 `2` → SPTM ep9 phase 3 清 `0`）、`+8` u64 `start`、`+16` u64 `size` | SPTM ep7/ep9/ep11、固件 `_rtk_mmu_uat_flush_request` |
| `+1592` (`0x638`) | u8 | `powered_off`（SPTM init 写 **`1`**；固件 bootstrap 写 **`0`**；固件 `idle` 写 `1`、`wake` 写 `0`） | SPTM ep7、ep9 phase 3（无锁读） |
| `+1608` (`0x648`) | u8 | **b3 新增校验读取的字节**（SPTM init 清 `0`；对 SPTM、AGX FW 全二进制、XNU、iBoot 的 `STRB/LDRB #0x648` 指令全扫描：**除 init 清 0 外没有任何软件写该字节的指令**，因此 `1` 只能来自 GMMU/GPU 硬件侧对共享页的写入或未在该配置启用的写者——此项标注为硬件写入推断） | b3 SPTM 5 个门闩核验块（27.0 不读） |

`G`（全局实例指针变量 `qword_FFFFFFF0270921B8`）27.0 与 b3 因 b3 头部插入新字段而整体后移 16B 的关键偏移：

| 字段含义 | 27.0 偏移 | b3 偏移 | DT 来源 / 缺省值（A15 与 M3 27.0 实测） |
|---|---|---|---|
| `mode`（0 Shared / 1 Private） | `+16` | `+16` | `agx-address-space-mgmt-mode`：A15/M3 27.0 DT 均为 **1（Private Mode）** |
| 共享模式对象 | `+24` | `+24` | — |
| `ttbat_lock` | `+96` | `+96` | CAS 字节锁 |
| TTBAT 基址 | `+120` | `+120` | 每项 16B（两个 qword） |
| `issue-gmmu-tlbis-at-retype` 开关 | `+128` | `+128` | **A15 27.0 与 M3 27.0 静态 DT 均无此属性，iBoot 二进制也无此字符串 → 27.0 缺省为 `0`** |
| `verify-gmmu-tlbis-at-sync` 开关 | 不存在 | **`+129`** | 27.0 二进制无此代码；b3 二进制解析该 DT 属性，缺省 `0`，b3 `DeviceTree.d27ap` 新增 **`1`** |
| GMMU 核验寄存器指针 / bit 号 | 不存在 | `+136` / `+144` | b3 DT：`0x204017038` / bit `16` |
| SPTM 全局门闩 CAS 字节（`uat_dekker_gate_lock`） | 不存在 | **`+145`** | b3 专用跨 CPU CAS 门闩 |
| ASID TLBI 前后计数器字节数组 | `+130` 起 | `+146` 起 | `G+128` 置 1 时维护 |
| `uat-enforce-gpu-carveout` | `+416` | `+432` | 缺省 `1`（控制 `issue_tlbi_by_asid` 走 `sub_AC080` 还是内联 `TLBI ASIDE1OS`） |
| `uat-vaddr-size - 1` | `+417` | `+433` | 缺省 `39`（即 vaddr size 40） |
| 段数上限 / 批处理映射上限 | `+432` / **`+440`** | `+448` / **`+456`** | `uat-segment-limit` 缺省 `64`；`uat-mapping-limit` 缺省 **`256`** |
| `H` 指针 | **`+312`** | **`+328`** | `gfx-handoff-base` |

`uat_is_enabled()`（`0xfffffff0270b04d8`，已对 SecureDT `off_FFFFFFF027090600` 读代码核实）：先查 `/arm-io/sgx` 节点是否存在（不存在返回 0），再查 `/chosen` 的 **`gpu-iouat`**（4 字节）；**属性缺失直接返回 `1`（开启）**，存在则返回 `*value != 0`。静态 `DeviceTree.d27ap.payload` / `DeviceTree.j607ap.payload` 里都不含 `gpu-iouat`——它由 **iBoot 在启动时写入 `/chosen`**（先前 iBoot 逆向已核实：M3 27.0 路径硬编码返回 1、永不写 0；A15 d27 仅在特定熔丝位条件时写 0）。

---

## 5. b3 补丁块的精确内部语义（与 27.0 对比的真正含义）

b3 在 5 个函数里新增的块 **全部紧跟在 `TLBI` + `__dsb(3)` 之后**，门控条件均为 `(*(uint8_t*)(G + 129) & 1)`：

1. 读 `H = *(G+328)`；读 `DAIF`（若 IRQ/FIQ/SError 有未屏蔽位则 `MSR DAIFSet, #7` 全屏蔽），`dsb sy`。
2. 用 `CNTVCT_EL0` + `CNTFRQ_EL0` 计算 **200,000 ns（200 µs）超时截止时间**，进入 `uat_dekker_gate_lock`：对全局字节 **`G+145` 做 CAS `0→1`**（所有 CPU 共用一把外层 CAS 门），自旋等 `G+145` 为空，超时不做恢复、**直接 panic `"UAT Dekker gate acquisition timed out after %llu ns (spun for %llu cycles)"`**。
3. 执行 SPTM 侧 Dekker（`party_id = 0`，结构基址 `H+16`）：
   - 写 `H[16] = 1`（CPU flag[0]），`dmb sy`；
   - 当 `H[17] != 0`（对端 flag[1]）循环：若 `*(u32*)(H+20) == 1`（turn 为 1），清 `H[16]=0`、自旋等 `H+20 != 1`，再断言 `H[16]=1`；200 µs 超时也 panic `"UAT Dekker lock acquisition timed out..."`。
4. **临界区内唯一的核验动作**：
   ```c
   if ( (H[1608] & 1) != 0
     && ((*(uint64_t *)G[136] >> G[144]) & 1) != 0 )   // GMMU MMIO 0x204017038 bit 16
       panic("%s: Failed to verify TLBI", "uat_sync_outer_tlb_sapt_flush");
   ```
   在 `RETYPE` 的 `ALLE1OS` 分支中逻辑等价（先检查不满足或 bit 已清则放行，否则也跳 `Failed to verify TLBI` panic）。
5. 释放：`dmb sy` → **`*(u32*)(H+20) = 1`（turn 交给 1）** → **`H[16] = 0`** → `G[145] = 0` → 若先前 `DAIF != 448` 恢复 DAIF。

**固件侧 b3 对照改动**（已在 b3 `armfw_g14p` 逐函数核实）：
- `_rtk_mmu_uat_flush_request`、`__rtk_mmu_uat_idle`、`__rtk_mmu_uat_wake`、setter（`sub_487C0`）**全部删除了 `dekkerlock` 加锁与解锁尾部的 `dmb sy; H+20=0; H+17=0`**。现在：
  - `idle`：关共享区、`_rtk_mmu_region_disable(0)`、直接写 `H[1592] = 1`（无锁无 dmb 收尾）；
  - `wake`：`_rtk_mmu_set_shared_region()`、直接写 `H[1592] = 0`；
  - `flush_request`：直接读/改 `flush[ctx]`（`flush_state==1` → 视 `ctx` 做 cache clean/invalidate → `flush_state=2`），删除 `H+20/17` 写；
- `_dekkerlock_lock` 函数在 b3 二进制中仍存在并保留符号，但 **B/BL 直接调用者为 0**（无内联 Dekker 特征函数），故 b3 固件里 `H+17` 实际不再被置 1。

**机制解读（证据分级）**：
- **已证实的代码事实**：b3 加的不是“保护 `flush` 槽读写不被覆盖”的锁（ep7 写 `flush` 槽在门闩块**之前**；ep9 phase 3 清 `flush` 槽和 ep11 检查 `H+24` 在门闩块**之后**）。b3 加的是 **TLBI 发出后立刻核验 GMMU 硬件同步位（`0x204017038` bit 16）与共享标志 `H+1608` 的状态检查 + 全局 CAS 门闩 + 关中断窗口**，失败时以受控的 `Failed to verify TLBI` panic 终止，阻止 SPTM 在 GMMU 同步未完成/状态异常时继续推进破坏性操作（清 `flush_state`、清 TTBAT、改 `context_id`、注销 IOMMU 映射并释放物理帧、RETYPE 改帧类型）。同时 b3 固件把原本各自为政的 `idle/wake/flush` 无锁化（去掉无效的单方 Dekker）并升级握手协议魔数 `micro_magic` 2→3，说明 Apple 把同步责任重新收敛到了 **SPTM 在 TLBI 边界的统一核验**。
- **对 27.0 的直接推论（已证实）**：27.0 完全没有这段核验，也没有 `G+145` 门闩与 `verify-gmmu-tlbis-at-sync` 代码；SPTM 发完 CPU `TLBI` + `dsb` 后**默认认为 GMMU 侧失效已同步完成**，直接进入上述破坏性状态推进。
- **未证明（需动态）**：GMMU `0x204017038` bit 16 的精确微架构语义（在忙/待同步/脏位方向）与 `H+1608` 的硬件写入时序无法仅靠静态固件代码 100% 判定，因为苹果把验证寄存器与 bit 通过 DT 注入且写入方在 GMMU 侧。

---

## 6. 端到端触发与固件缓存同步链（最后一跳完整闭合）

### 6.1 用户态到 XNU `IOUAT` 的入口与参数

- 打开连接：`IOServiceOpen(service, task, clientType, &conn)`，目标 `IOService` 类为 **`IOGPU`**（或子类 `AGXAcceleratorG14P`/`AGXAcceleratorG14`/`AGXAcceleratorG14P_A0`，其主虚表字节槽 `+0x468` 均为 `IOGPU::newUserClient` `0xfffffff009937110`）。`clientType` 低 16 位 **`1`** → 分配 **`AGXDeviceUserClient`**（经 provider 虚槽 `+0x638` 元类 `alloc`）；低 16 位 **`33`** → `IOGPUMemoryInfoUserClient`；其他类型返回 `0xE00002C2`。`type` 高 16 位传给 `init` 存入 `this+296`。
- `AGXDeviceUserClient` 实例主虚表 `0xfffffff007c88188`，`externalMethod` 字节槽 `+0x540` 的函数 `0xfffffff008192ab0` 只特判选择子 **`0x107`（263）**，其余尾跳父类 `IOGPUDeviceUserClient` 分发器 `0xfffffff00990d8f4`。
- AGX 默认使用 XNU `IOUAT` 后端：`byte_FFFFFFF00ADE5928` 源字段 `AGXAccelerator+67920` 只有唯一写入（`0x1cd064: STRH W8(=1), [X23,#0x360]`）→ 恒走 `IOUAT` C 桥（GOT 跳板 `sub_20A4EC`–`sub_20A56C`）。

### 6.2 AGX `unmapFromThisGart` 中的 UAT 专用同步分支（27.0 `0x81efeac`）

普通 `AGXSecureMemoryMap` 的 unmap 流程：先 `IOUAT::doUnmap`（`0x9ae1c0` → `queueUnmap` `0x9ae2b0`），视类型与标志调 `IOUAT::commitUnmaps`（`0x9acb50` → `pmap_iommu_unmap_internal` → `pmap_iommu_unmap` `0x367180` → GENTER ep8/ep9）。

其中有一条 **只在特定高虚拟地址窗口执行** 的“安全卸载前准备 + 等固件刷缓存”分支：
```
条件（全部满足）：
  va = map->vslot152(map)            (GPU 虚拟地址)
  va >= 0xFFFFFFA000000000
  && (map->byte88 & 8) == 0
  && va >= 0xFFFFFFA0C0000000
  && (unsigned)(va + 0x5E76C00000) <= 0xFFFFFFFFF7FFFFFF   // 16 位页偏移范围内不越界包装
  && va <= 0xFFFFFFA17FFFFFFF
即有效窗口 [0xFFFFFFA0C0000000, 0xFFFFFFA17FFFFFFF]（区间大小 0xBC0000000 ≈ 47.25 GB）
```
满足上述条件且 `byte_ADE5928 & 1` 时：
1. 调 **`IOUAT::prepareFWUnmap(IOUAT*, va, map->length(vslot+200))`**（`0x9ae574`）：
   - 开头先 `commitUnmaps()`；
   - 按模式拿锁（Private Mode `mode==1` 时取 **`IOUAT+40` 实例锁**；Shared Mode 下若 `va` 命中 `byte_ACD03A0` 对应地址位则取全局锁 `qword_AD97620`，否则 `a1+40`）；
   - 调 `pmap_iommu_ioctl` 包装发 ioctl **`48870`（`0xBEE6`）**，输入 16B `{start_vaddr = a2, num_pages = a3}`（XNU `v20[0]=a2, v20[1]=a3` 原样传入；SPTM ep6 内 `sub_BEBF0(a2, a3 << 14, ...)` 校验范围并保存 `state+48 = a3`（页数），页单位 `0x4000` 即 `a3 << 14` 字节），输出 1B `v19`；返回 `v19 != 0`（`v19 = (i == 2)`）。
2. 若 `prepareFWUnmap` 返回 **`true`（`flush_state` 已被 SPTM 置为 `1`）**，AGX 立即对 `obj = *(accel + 1192)` 调两个虚函数：
   - **`accel+1192` 的对象类已锁定为 `AGXArmFirmwareASC`**：它在 `AGXAccelerator::start` 体内由 `this->vslot+2184` 工厂分配，三个 `AGXAcceleratorG14P`/`G14`/`G14P_A0` 虚表的 `+2184` 工厂（`0x81d2700` 等）全部执行 `(qword_ADE25B8 metaclass + 104)()`，`qword_ADE25B8` 正是 **`AGXArmFirmwareASC`** 的元类全局（主虚表 `0xfffffff007c8a2c0`）。
   - **槽 `+552`** → `0xfffffff0081bd658`：加锁后构造 **24B `AGFAMemDescriptorEntry`**：
     - `+0`（8B）：调 `this->vslot+520(this, va, 0)`，该函数（`0x1bdae4`）实测为 **`return a2;` 恒等返回**，故 `+0 = va`；
     - `+8`（u32）：`a3 >> 12`（此处调用传入 `a3=0` → `0`）；
     - `+12`（u32）：`a4` = **`context_id`**（调用时第 4 参为 `ctx_id`）；
     - `+16`（u16）：`1 << (dword_ADE181C - vslot648(this))` 位掩码；`+18`（u16）：若地址在 `0xFFFFFFA0C0000000..0xFFFFFFA180000000` 且 `this[657]` 标志清则写 `2`，否则 `0`；
     随后调 **`0xfffffff0081bd7ac`（日志自证函数名 `AGXArmFirmware::insertNewMappingEntry(const AGFAMemDescriptorEntry &)`，源文件 `agxk_fwc_arm.cpp:5652`）** 写入 **256 项 × 24B 环形队列**（控制结构 `this+5296`：`read_index` 在 `+0`、`write_index` 在 `+16`；环基址 `this+5304`），`dmb ish` 后更新 `write_index`。当 `(write - read) & 0xC0 == 0`（队列满阈值）时还会调用 `this+5216` 对象虚槽 `+1384`（参数 `0x85000000000000`）触发固件通知/门铃。
   - **槽 `+568`** → `0xfffffff0081bd544`（日志自证 **`virtual void AGXArmFirmware::blockForRingEmpty(uint32_t)`**，`agxk_fwc_arm.cpp:5703`）：
     - 循环检查 `*(*(this+5296) + 16) == **(this+5296)`（`write_index == read_index`）；不满足则自旋并在超时后调用 **`sub_FFFFFFF00820AE3C`**（GOT `0x7c99ec8` 解码目标为 `0xfffffff00aa0c4f8` —— **`com.apple.kernel` 的 `__noreturn` `panic()` 包装函数**）。
     - 因此 **等待超时不是普通日志，而是内核 panic**，原因字符串为：
       `"AGXk: %s:%d:%s: !!! AGXSecureGart::unmap Timed out waiting for FW to process secure unmap after %llu ns\n"`（`agxk_fwc_arm.cpp:5703`）。
   - **只有 `blockForRingEmpty` 正常返回（固件读指针追上写指针）之后**，AGX 才继续往下执行 `IOUAT::doUnmap` / `commitUnmaps`（进入 SPTM ep8/ep9 的破坏性卸载与 `phase 3` 检查）。

### 6.3 固件侧消费环与执行 GXF 33（AGX 固件内部闭环）

- **消费函数 `sub_FFFFFF8000029230`** 访问的正是该 256×24B 环：控制结构 `*(qword_FFFFFF80000EC0F0 + 19424)`（`*v1` 为当前读索引 `v3`，字节 `*(u8*)(v1+16)` 为写索引），环条目基址 `v2 = *(qword_FFFFFF80000EC0F0 + 19432)`（每条 24B）。
- 对每条目读 `ctx_id = *(u32*)(entry + 12)`（与 AGX `insertNewMappingEntry` 把 `ctx_id` 放在 `+12` 完全吻合）：
  - 当 `*(*(qword_FFFFFF80000EBBF8) + 4232) != 0`（UAT 安全缓存刷新模式启用）时，调用 `sub_361D8(ctx_id)`：
    - `sub_361D8` 在栈上构造 GXF 消息（opcode = **`33`**，`payload+4 = ctx_id`），调用 **`sub_35FE0`** → 屏蔽 FIQ（`DAIFSet #2`）→ 执行 **`_mmu_gxf_enter`（机器指令 `GENTER #1`）** 进入本核 GXF 域；
    - 入口 `_rtk_mmu_gxf_dispatcher_entry`（`0x...0adc`，写入 `GXF_ENTRY_EL1` 寄存器）在 `w1 & 1` 时调 `__rtk_mmu_gxf_dispatcher`，case `33`（`0x21`）尾跳（`B`）到 **`__rtk_mmu_uat_flush_request(*(payload+4))`**（唯一调用来源就是 GXF opcode 33）。
- `sub_29230` 只在**处理完当前读到的整批条目之后**才写回 `*v1 = v3`（推进 `read_index`）。因此 **`blockForRingEmpty` 看到 `read_index == write_index` 时，这批条目对应的 GXF 33 调用已经全部执行完毕**——正常流程的时序闭合点就在这里。
- `_rtk_mmu_uat_flush_request(ctx_id)`（`0xffffff800004865c`）精确行为：
  - 先经 `sub_4873C` 校验 `H` 非空且 `H[0] == H[8]`（`micro_magic` 一致）；
  - `ctx_id > 0x40` 返回错误码 `-2147483647`（`0x80000001`）；
  - **27.0/b2**：`dekkerlock_lock(H+16, party_id=1)`（拿固件方 Dekker，SPTM 从不参与）；
  - 若 `flush[ctx_id].flush_state == 1`：
    - **仅当 `ctx_id == 64` 或 `ctx_id == dword_FFFFFF80000581F8`（固件活跃上下文镜像）** 时，执行 **`_rtk_cache_clean_invalidate(flush->start, flush->size, &_gxf_cache_info)`** 并返回 `0`；
    - **否则（`ctx_id != 固件当前活跃上下文` 且 `!= 64`）跳过 `_rtk_cache_clean_invalidate`，返回 `2`**；
    - **无论上面哪一条，`flush_state` 都被无条件写成 `2`**！
  - 若 `flush_state != 1`：置 `_gxf_err_info = 4` 与错误详情（触发后续 `"UAT bad flush: %d %x"` RTK abort 分支）。
  - 27.0 末尾写 `H+20 = 0`、`H+17 = 0`（释放固件侧 Dekker）。b3 删掉首尾 Dekker，主体 `flush_state==1 → (视条件)clean_invalidate → flush_state=2` 逻辑保留。
- 固件调用方对返回码 `2` 的处理（`sub_29230`）：`if ((ret & 0xFFFFFFFD) != 0) RTK_abort("Unable to perform secure cache flush...")` —— `2 & 0xFFFFFFFD == 0`，所以 **返回码 `2`（上下文不匹配、跳过了 cache clean/invalidate 的那条路径）被固件 drain 循环当作可接受结果静默吞掉，照常推进 `read_index`**！
- 固件触发该 drain（`sub_29230`）的执行体有 3 个（通过 B/BL 全扫确认）：
  1. 固件主事件循环 `sub_2DCA4`（等待事件位掩码后第一轮就调 `sub_29230`）；
  2. 命令/通道处理函数 `sub_2E3D0`；
  3. **专用后台刷新线程 `sub_35B30`**（`while(1)` 睡眠在事件 `&qword_...EBE10` 上，被唤醒就调 `sub_29230`）。
  - 另外 `idle`（GXF opcode `2`）与 `wake`（GXF opcode `3`）由固件其他包装函数（`0x37c3c`/`0x37c88` 等 GXF client 路径）触发 `_rtk_mmu_uat_idle` / `_rtk_mmu_uat_wake`，与 drain 线程是**不同执行上下文**。

---

## 7. 27.0 未互斥交错模型与特征 Oracle（可直接用于动态实验设计）

### 7.1 XNU/SPTM 已经互斥掉的路径（不要在这些组合上空耗）

| 已互斥组合 | 机制 |
|---|---|
| 同一 `state_object` 上并发跑任意两个 UAT 端点 | `state+26` CAS `expected→1`；撞上的线程/端点立即在 `acquire_uat_state_object` panic（非静默窗口） |
| `SET_CTX_ID`(ep10) 与 `REMOVE_CTX_ID`(ep11) 并发（无论从哪个 IOUAT 实例发起） | 两者都经 `pmap_iommu_ioctl` 48864/48865，**XNU 在该函数内对二者持有同一全局锁 `qword_AD84E98`**（外加各自的 `IOUAT+40`），SPTM 内还有 `ttbat_lock` |
| TTBAT 写入/清除的物理位级同时写 | `ttbat_lock`（`G+96`）只保护 SPTM 内部 TTBAT 数组，保护不了固件读 `H` 或 GPU 硬件 TLB |

### 7.2 未被互斥的真实交错序列

**I1 — `PREPARE_FW_UNMAP` / `UNMAP_CONTINUE` 与固件上下文切换（`ctx_id` 活跃值改变）交错 → “未做 cache clean 但 `flush_state` 变成 `2`” 的静默路径**
- 前提：SPTM `state_object` 的 `context_id` 为 `ctx`（`1..63` 常规上下文），ep7 写 `flush` 槽时读到的 `H+24` 或 `state->type` 使代码走了非 `0xDEAD` 分支（注意 ep7 写 `1` 的条件是 `!(powered_off&1)` 且 `(!((type&5)) || H->active_ctx == ctx)`；若 `type` 不在 `5` 掩码内，**ep7 甚至不检查 `H+24 == ctx`** 就写 `flush_state = 1`）。
- 时序：
  1. 线程 A 进入 `prepareFWUnmap` → SPTM ep7 写完 `H->flush[ctx]`（`state=1, start, size`），返回 `2`（XNU `prepareFWUnmap` 返回 true），随后 AGX 把 `ctx` 的 `AGFAMemDescriptorEntry` 塞进固件环并进入 `blockForRingEmpty`。
  2. 在固件 drain（`sub_29230`）处理该槽之前，GPU 发生上下文切换/电源事件，FW 活跃上下文镜像 **`dword_FFFFFF80000581F8` 变成别的值 `ctx2 != ctx`**（且 `ctx != 64`）。
  3. 固件 `_rtk_mmu_uat_flush_request(ctx)` 读到 `flush_state == 1`，因 `ctx != dword_581F8` **跳过 `_rtk_cache_clean_invalidate`**，却仍把 **`flush_state` 写成 `2`** 并返回 `2`。
  4. `sub_29230` 容忍返回 `2`，推进 `read_index` → AGX `blockForRingEmpty` 正常返回（无 panic、无超时）→ AGX 调 `commitUnmaps` → SPTM `ep9` phase 3 看到 `flush_state == 2`（不是 `1`）**检查通过**，清 `0` 并执行 `iommu_unregister_mapping` + 释放物理帧引用。
- **性质**：这条路径在静态代码上**不需要触发任何 `uat.c` 断言**，其安全性依赖于“跳过 cache clean/invalidate 是否会产生残留 GPU cache/TLB 脏状态”。这是当前**最值得优先动态检验的非断言窗口**（能否造成陈旧缓存/陈旧映射取决于 GMMU 与 GPU cache 对该 range 的后续一致性维护）。
- 注意：在 A15 27.0 上 `G+128`（`issue-gmmu-tlbis-at-retype`）为 0，CPU 侧 `TLBI` 由 `sub_AC080` 发出，GMMU 是否还持有旧翻译即为本补丁核心关注点（b3 正是加了 TLBI 后的 GMMU 寄存器核验来拦截这类“以为已同步”的推进）。

**I2 — `UNMAP_CONTINUE` phase 3 与固件 `idle`/`wake`（`powered_off` 抖动）及 GXF 33 flush 消费时延交错 → 区分明确的 panic Oracle**
- 时序分支 A：AGX `blockForRingEmpty` 自旋期间，固件环未被及时消费（例如固件正忙于长操作或上下文切换导致事件循环延迟），`blockForRingEmpty` 自身超时先到 → **XNU 内核 panic，字符串含 `AGXSecureGart::unmap Timed out waiting for FW to process secure unmap after`**（`agxk_fwc_arm.cpp:5703`）。
- 时序分支 B：`blockForRingEmpty` 返回（或路径不经过 `blockForRingEmpty`，例如地址不在 `0xFFFFFFA0C0...` 窗口因而跳过了 `prepareFWUnmap`+ring 同步直接 `doUnmap`/`commitUnmaps`，但此前 `state+64` 被置 1 需要 flush —— 注意：不在窗口的地址若 PTE 需要 flush 且 `flush_state` 从未被置 1，phase 3 看 `*slot != 1`（为 `0`）会直接清 0 放行！**这是另一个结构性观察：`flush_state` 槽初值就是 `0`，而 ep9 phase 3 只拒绝 `==1`、并不强制要求 `==2`！** 所以如果某条 unmap 路径让 `state+64` 变为 1 却**没有先走 `prepareFWUnmap`**，ep9 phase 3 会因为 `*slot == 0` 而直接放行！）
  - 核对 `AGXSecureGart::unmapFromThisGart` 代码：`prepareFWUnmap` 只在 `[0xFFFFFFA0C0000000, 0xFFFFFFA17FFFFFFF]` 窗口调用；窗口外的 unmap 走 `doUnmap` → `queueUnmap`（或 `commitUnmaps`）。窗口外卸载的页若本来就是 AttrIndx 非 0 的特定类型 PTE，`uuc_unmap_pte_update` 会把 `state+64` 置 `1`（进入 phase 3），但 `H->flush[ctx]` 的 `flush_state` 仍是初始的 **`0`** → phase 3 的 `*v11 == 1` 判断不成立 → 清 `0` 放行。**这说明 `prepareFWUnmap` 只覆盖特定窗口是有意的（窗口内是 GPU 私有/缓存敏感 carveout 映射），窗口外映射按设计不需要该 flush 槽握手**。因此不能把“窗口外 `flush_state==0` 直接放行”单独当漏洞，必须针对**设计为需要 `flush_state=1→2` 握手的窗口内映射**或 **ep7 与固件状态错位**来做对照。
- 时序分支 C（窗口内且 `prepareFWUnmap` 已置 `1`）：在 AGX `blockForRingEmpty` 返回与 SPTM `ep9` 跑到 phase 3 之间，若固件侧因某种重入/并发使 `flush_state` 再次被置为 `1`（例如另一个槽操作交错；同一 `ctx` 被两个不同 `IOUAT` 实例共享时 `ctx_id` 重用），ep9 phase 3 在 `powered_off==0` 下看到 `*slot == 1` → **SPTM VIOLATION panic：`sptm_uat_unmap_continue` / `uat.c` / 行号 `3460`**。若撞上 `powered_off==1`（固件刚 `idle`）则**不 panic**，直接跳过检查清 `0` 继续卸载。
- ep7 侧对应断言：连续两次 prepare 或上一个槽未清时再次进入 ep7 写槽，`*flush_slot != 0` → **SPTM VIOLATION panic：`sptm_uat_prepare_fw_unmap_continue` / `uat.c:2729`**。

**I3 — `REMOVE_CTX_ID` 与固件活跃上下文 / `flush` 槽状态交错 → `H+24` 与 TTBAT 失效竞争**
- ep11 在步骤 2 检查 `flush_state == 0`，步骤 4 清 TTBAT 有效位，步骤 6 发 TLBI，步骤 8 才读 `H+24` 比较是否等于 `ctx`。
- 与固件 `idle`/`wake`/上下文活跃值更新并发时：
  - 若进入时 `flush_state` 已被另一并发映射/prepare 写成非 `0` → **SPTM panic `sptm_uat_remove_ctx_id` / `uat.c:3623`**（错误参数里会打印 `context_id` 和 `flush_state`）。
  - 若执行过程中 `H+24` 变为 `ctx` → **SPTM panic `sptm_uat_remove_ctx_id` / `uat.c:3705`**（此时 TTBAT 槽已被清无效，GPU 侧上下文表项状态不一致，设备必然 panic 重启）。
  - 若 `H+24` 在步骤 8 读取之后才变为 `ctx`（SPTM 已把 `state->context_id` 置 `-1` 并释放锁），从静态看 SPTM 不会发现（不再有第二次检查）——但后续该 `context_id` 重新分配（`SET_CTX_ID` 要求 `context_id == 0xFFFF` 才能再次设置）并写入新 TTBR 根表时，可能与尚未切换干净的固件状态交错。此条是否可达取决于固件在哪里更新 `H+24`（前面已确认固件里唯一写 `H+24` 的 setter 函数 `sub_48810`/`sub_487C0` 在固件镜像内无直接调用者，固件 bootstrap 将其初始化为 `-1`）——**因此 `H+24` 在运行期的实际写入频率与触发源必须靠真机只读观测（KRW 采样 `H+24`/`dword_581F8`）确认，不能凭空假设它频繁变化**。这是诚实的静态边界。

### 7.3 五个互不混淆的 Crash / 状态 Oracle（按特异性排序）

| 编号 | Oracle 来源 | 精确 panic 字符串 / 断言字段（检索关键词） | 证明什么 |
|---|---|---|---|
| O1 | XNU AGX `AGXArmFirmware::blockForRingEmpty` 超时 → `panic()` | `Timed out waiting for FW to process secure unmap after`（文件 `agxk_fwc_arm.cpp`，行 `5703`） | AGX 已发出 `flush_state=1` 请求并入队，但固件未在超时前推进 `read_index`（跨域握手延迟/卡死直接证据） |
| O2 | SPTM ep9 phase 3 断言 | `sptm_uat_unmap_continue` + `uat.c` + 行号 `3460` + 字段 `flush->flush_state`、`powered_off` | `powered_off==0` 时卸载收尾仍见 `flush_state == 1`（固件 flush 未完成的直接竞争特征，区别于泛 panic） |
| O3 | SPTM ep7 发布槽断言 | `sptm_uat_prepare_fw_unmap_continue` + `uat.c` + 行号 `2729` + 字段 `flush->flush_state` | 发布新 `flush_state=1` 时旧槽非 0（前一个 flush 未被正常消费/清 0，握手状态机错位） |
| O4 | SPTM ep11 断言（两种行号区分） | `sptm_uat_remove_ctx_id` + `uat.c` + 行号 **`3623`**（`flush_state != 0`）或 **`3705`**（`H+24 == context_id`） | 上下文移除与未完成的 flush / 固件活跃上下文撞车 |
| O5 | b3 对照组新增核验（仅移植 b3 SPTM+DT 或 b3 系统对照） | `uat_sync_outer_tlb_sapt_flush` + `Failed to verify TLBI` | b3 补丁专门防的 **GMMU TLBI 硬件核验失败** 被触发（27.0 无此字符串，不会打此签名，用于对照补丁因果性） |

> 辅助对照 Oracle：SPTM `acquire_uat_state_object` 失败（字符串 `UAT_STATE_LOCKED` / `expected_state`）只说明**同一 `state_object` 被并发调用了**（实验线程重叠或重复并发调用），属于实验设计冲突噪声，分析时应把这类 panic 与 O1–O4 严格区分、统计各自命中率，避免把“自己跟自己撞 state 门闩”误判为跨域竞争命中。

---

## 8. `IOGPUDeviceUserClient` / `AGXDeviceUserClient` 权限与沙盒核查

### 8.1 打开连接（`IOServiceOpen`）与 entitlement

- 继承链（A15 27.0 与 G18 27.0.1 均已核实）：`AGXDeviceUserClient` → **`IOGPUDeviceUserClient`** → `IOUserClient`。
- 创建入口：`IOGPU::newUserClient`（`0xfffffff009937110`，`IOGPU` 元类 `unk_AEE1BC0` 由 `OSMetaClass` 初始化，类名字符串 `"IOGPU"`，大小 744；`AGXAcceleratorG14P` 主虚表 `0xfffffff007c8e5a0` 的 `+0x468` 槽即此函数）。
- 在 `newUserClient` 与随后的 `init`（`sub_990A528`）和 `deviceUserClientStart`（`sub_990D4D0`）中，**没有任何 `copyClientEntitlement` / entitlement 字符串检查**：
  - `newUserClient` 只检查 `task != NULL` 和 `clientType`：低 16 位 `1` → provider `vslot+0x638` 工厂分配 `AGXDeviceUserClient`；`33` → `IOGPUMemoryInfoUserClient`；其余返回 `0xE00002C2`。
  - `init` 保存 task 引用、`this+296 = type>>16`，未查权限。
  - `deviceUserClientStart` 创建 stamp memory 与 device（`vslot+1416`），在末尾设置 `this+259`（`0x103`）受限标志。
- `IOServiceOpen` 内核入口层（`IOService` 打开路径）代码未对 `IOGPU` 类附加私有 entitlement 检查；**App 沙盒 `iokit-open` 规则的具体编译文本不在 kernelcache 内（位于根文件系统沙盒 profile 中），因此沙盒 profile 是否放行特定服务名属于“平台默认 Metal 行为已知开放、但本次未从二进制 profile 逐条静态提取”的一项**。由于 Metal 本身在普通沙盒 App 内必须可用，且 `IOGPU`/`AGXAccelerator` 就是 Metal 使用的服务，普通 App 沙盒打开 GPU 连接属于标准可达路径；真机第一步仍建议先用只读 selector 做 30 秒实证（见 §9）。

### 8.2 表 A（完整）与表 B（受限）选择逻辑——结论与直觉相反

- `externalMethod`（`0xfffffff00990d8f4`）逐指令核实：
  - `byte[this+0x100]`（连接启动完成标志，`deviceUserClientStart` 成功后置位，`clientClose` 清零）为 0 → 返回 `0xE00002C2`；
  - `selector > 0x37`（55）走另一分支交给 `IOUserClient` 处理（本报告只分析 0..55 主表）；
  - `*(u64*)(args + 0x10) != 0` → 返回 `0xE00002D8`（拒绝异步参数，强制同步调用）；
  - 读 `byte[this+0x103]`，`&1` 为 **1 时选表 B（`0x7fdd0f0`）**，为 **0 时选表 A（`0x7fdcbb0`）**（机器码 `tst w8,#1; csel x3, x11(B), x12(A), ne`）；
  - 最终尾跳 `IOUserClient` 方法分发器（GOT `off_7FE5178` 指向的虚表 `+0x550` 槽，`braa`），传入 24B 方法描述符地址。
- `this+0x103` 由 `deviceUserClientStart` 调用 `sub_9928F18(device)` 写入，该函数检查两个 entitlement：
  - `com.apple.private.gpu-restricted`
  - `com.apple.developer.gpu-restricted`
  任一存在返回 1 → **受限客户端走表 B**；普通进程（没有这两个受限 entitlement）返回 0 → **走完整表 A**。
- 表 B 把 30 个选择子替换为返回 **`3758097122`（`0xE00002E2`）** 的拒绝桩 `0xfffffff00990cc38`，被封的选择子精确集合为：
  **`{21} ∪ {27..34} ∪ {36..54}`（共 30 个）**。
- **关键**：选择子 **6 (`new_command_queue`)、7 (`delete_command_queue`)、8 (`new_resource`)、9（按 ID 删除资源包装）、25 (`submit_command_buffers`) 在表 A 和表 B 中都是真实处理函数**——即使目标进程带着 `gpu-restricted` entitlement，也能调用它们。
- 真正查私有 entitlement 的功能在别的模块：例如 `com.apple.private.agx.performance-spi`（性能采样/控制类，`AGXCommandQueue` 相关）、`com.apple.private.agx.rt-priority-spi`（RT 优先级，函数 `0x9928264`）、`com.apple.private.ioaccelmemoryinfo`（`IOGPUMemoryInfoUserClient` 相关）。与 UAT map/unmap/ctx 驱动相关的基本 Metal 队列与资源接口**没有私有 entitlement 门槛**。

### 8.3 56 个选择子的精确 ABI 与表 B 限制表

表结构为 24B 的 `IOExternalMethodDispatch2022`：`+0 fn_ptr, +8 uint32 checkScalarInputCount, +12 uint32 checkStructureInputSize, +16 uint32 checkScalarOutputCount, +20 uint32 checkStructureOutputSize`。表中 `-1` 表示 `0xFFFFFFFF`（可变大小/数量）。参数块（`IOExternalMethodArguments *args`）字段偏移经多个处理函数交叉验证：`args+0x10` = async 参数指针（非 0 拒绝）、`args+0x20` = `scalarInput`、`args+0x28` = `scalarInputCount`、`args+0x30` = `structureInput`、`args+0x38` = `structureInputSize`、`args+0x58` = `structureOutput` 指针。

| sel | 选择子名（二进制日志自证；未含名字串的留 `—`） | Table A `fn` VA | `sIn` | `stIn` | `sOut` | `stOut` | 表 B 是否拒绝 |
|---|---|---|---|---|---|---|---|
| 0 | `—` | `0xfffffff00990aa48` | 0 | 0 | 0 | 64 | 否（同表 A） |
| 1 | `—` | `0xfffffff00990ab5c` | 0 | 0 | 0 | 64 | 否（同表 A） |
| 2 | `—` | `0xfffffff00990ab90` | 0 | 0 | 0 | 536 | 否（同表 A） |
| 3 | `—` | `0xfffffff00990ac60` | 0 | 0 | 0 | 8 | 否（同表 A） |
| 4 | `—` | `0xfffffff00990ac94` | 0 | 0 | 0 | 32 | 否（同表 A） |
| 5 | `—` | `0xfffffff00990ad70` | 0 | 0 | 0 | 16 | 否（同表 A） |
| 6 | `s_new_command_queue` | `0xfffffff00990add4` | 0 | -1 | 0 | 16 | 否（同表 A） |
| 7 | `s_delete_command_queue` | `0xfffffff00990b0d8` | 1 | 0 | 0 | 0 | 否（同表 A） |
| 8 | `s_new_resource` | `0xfffffff00990b16c` | 0 | -1 | 0 | -1 | 否（同表 A） |
| 9 | `—（按 ID 资源删除包装：调 `sub_9928F84(device, scalarInput[0])`）` | `0xfffffff00990b2f4` | 1 | 0 | 0 | 0 | 否（同表 A） |
| 10 | `—` | `0xfffffff00990b308` | 2 | 0 | 0 | 0 | 否（同表 A） |
| 11 | `—` | `0xfffffff00990b320` | 2 | 0 | 1 | 0 | 否（同表 A） |
| 12 | `—` | `0xfffffff00990b340` | 2 | 0 | 0 | 16 | 否（同表 A） |
| 13 | `—` | `0xfffffff00990b368` | 1 | 0 | 0 | 0 | 否（同表 A） |
| 14 | `—` | `0xfffffff00990b37c` | 2 | 0 | 0 | 16 | 否（同表 A） |
| 15 | `—` | `0xfffffff00990b39c` | 1 | 0 | 0 | 0 | 否（同表 A） |
| 16 | `—` | `0xfffffff00990b3b0` | 0 | 0 | 0 | 8 | 否（同表 A） |
| 17 | `—` | `0xfffffff00990b3c0` | 0 | 0 | 0 | 4 | 否（同表 A） |
| 18 | `—` | `0xfffffff00990b3d0` | 1 | 0 | 0 | 0 | 否（同表 A） |
| 19 | `—` | `0xfffffff00990b3e4` | 1 | 0 | 0 | 24 | 否（同表 A） |
| 20 | `—` | `0xfffffff00990b3fc` | 1 | 0 | 0 | 0 | 否（同表 A） |
| 21 | `—` | `0xfffffff00990b410` | 0 | 0 | 0 | 48 | **是（返回 0xE00002E2 桩）** |
| 22 | `—` | `0xfffffff00990b420` | 0 | 0 | 0 | -1 | 否（同表 A） |
| 23 | `—` | `0xfffffff00990b430` | 0 | 0 | 1 | 0 | 否（同表 A） |
| 24 | `—` | `0xfffffff00990b440` | 2 | 0 | 0 | 0 | 否（同表 A） |
| 25 | `s_submit_command_buffers` | `0xfffffff00990b4fc` | 4 | -1 | 1 | 0 | 否（同表 A） |
| 26 | `—` | `0xfffffff00990b78c` | 1 | 12 | 1 | 0 | 否（同表 A） |
| 27 | `—` | `0xfffffff00990b834` | 1 | 4 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 28 | `—` | `0xfffffff00990b8d8` | 0 | 0 | 2 | 0 | **是（返回 0xE00002E2 桩）** |
| 29 | `—` | `0xfffffff00990b90c` | 1 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 30 | `s_async_signal_mtlLateEvalevent` | `0xfffffff00990b944` | 2 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 31 | `s_query_mtlLateEvalevent` | `0xfffffff00990ba14` | 1 | 0 | 2 | 0 | **是（返回 0xE00002E2 桩）** |
| 32 | `—` | `0xfffffff00990baec` | 2 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 33 | `—` | `0xfffffff00990bb28` | 2 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 34 | `—` | `0xfffffff00990bb64` | 1 | 0 | 1 | 0 | **是（返回 0xE00002E2 桩）** |
| 35 | `—` | `0xfffffff00990bbcc` | 2 | 0 | 0 | 0 | 否（同表 A） |
| 36 | `—` | `0xfffffff00990bbe4` | 3 | 0 | 1 | 0 | **是（返回 0xE00002E2 桩）** |
| 37 | `—` | `0xfffffff00990bc80` | 1 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 38 | `—` | `0xfffffff00990bc94` | 0 | 24 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 39 | `—` | `0xfffffff00990bca4` | 0 | 24 | 1 | 0 | **是（返回 0xE00002E2 桩）** |
| 40 | `s_create_vniodesc` | `0xfffffff00990bcf4` | 1 | 0 | 2 | 0 | **是（返回 0xE00002E2 桩）** |
| 41 | `—` | `0xfffffff00990be28` | 1 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 42 | `s_create_io_command_queue` | `0xfffffff00990be54` | 2 | 0 | 2 | 0 | **是（返回 0xE00002E2 桩）** |
| 43 | `s_destroy_io_command_queue` | `0xfffffff00990c038` | 1 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 44 | `s_set_io_notification_queue` | `0xfffffff00990c0bc` | 2 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 45 | `s_submit_io_commands` | `0xfffffff00990c20c` | 1 | -1 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 46 | `s_create_io_command_buffer` | `0xfffffff00990c478` | 1 | 0 | 2 | 0 | **是（返回 0xE00002E2 桩）** |
| 47 | `s_destroy_io_command_buffer` | `0xfffffff00990c534` | 2 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 48 | `s_try_cancel_io_command_buffer` | `0xfffffff00990c5f0` | 2 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 49 | `s_perform_io` | `0xfffffff00990c6ac` | 1 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 50 | `s_io_command_buffer_complete` | `0xfffffff00990c754` | 1 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 51 | `s_io_command_buffer_barrier_complete` | `0xfffffff00990c7f8` | 3 | 0 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 52 | `s_group_add_resources` | `0xfffffff00990c8b8` | 2 | -1 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 53 | `s_group_remove_resources` | `0xfffffff00990ca48` | 2 | -1 | 0 | 0 | **是（返回 0xE00002E2 桩）** |
| 54 | `—` | `0xfffffff00990cbd8` | 2 | 0 | 1 | 0 | **是（返回 0xE00002E2 桩）** |
| 55 | `—` | `0xfffffff00990cc2c` | 0 | 0 | 0 | 0 | 否（同表 A） |

---

## 9. 最小验证参数与动态实验设计（为 Phase 4 准备）

### 9.1 用户态连接与选择子最小探针参数（先做无害活性确认）

1. 打开连接：
   - `matching = IOServiceMatching("IOGPU")`（`AGXAcceleratorG14P` 继承 `IOGPU`，可用 `IOServiceGetMatchingServices` 取第一个 `IOGPU` 服务；若枚举失败再试 `"AGXAcceleratorG14P"` / `"AGXAccelerator"`）；
   - `IOServiceOpen(svc, mach_task_self(), 1 /* clientType=1 */, &conn)` —— 期望 `kr == 0`（返回非 0 时记录精确 `kern_return_t` 十六进制值，排除沙盒或 `clientType` 拒绝）。
2. 无害活性验证（**不创建队列、不改任何映射**）：
   - 用 `IOConnectCallMethod(conn, selector, NULL, 0, NULL, 0, NULL, &outCount, outStruct, &outSize)` 调 **选择子 3**（`sIn=0, stIn=0, sOut=0, stOut=8`）或 **选择子 5**（`stOut=16`）：这两个是纯查询型签名（0 输入、固定小结构输出），若返回 `0`（或业务错误而非 `0xE00002E2` 权限拒绝桩）即证明 `AGXDeviceUserClient` 的表 A/B 分发已激活。
   - 负对照：调表 B 专属封锁选择子（如 `21`）不能直接区分 A/B（表 A 中 21 也是合法函数），因此区分 A/B 的正向实验不应盲调危险选择子；可用选择子参数越界返回的错误码与名字空间逻辑判断。
3. 队列与资源接口参数（确认走通后再碰）：
   - **选择子 6 `s_new_command_queue`**：
     - `stIn = -1`（可变结构输入），处理函数内读取 `args+0x38`（`structureInputSize`）为 `v12`、设备配置期望值 `*(uint32*)(IOGPU_device + 624)` 为 `v13`，要求 **`v12 >= 0x408` 且 `v12 == v13`**，否则打日志 `"Invalid newCommandQueueArgsSize (%u) expected (%u)"` 并返回 `0xE00002C2`；
     - `structureInput` 指针在 `args+0x30`，输出 `structureOutput` 为 **16B**（表项 `stOut=16`），写入 `{namespace_id (u32/64 由 *v6 存储), queue_obj_field (v16[170])}`；
     - 队列数量有上限检查（日志 `"exceeding limit (%d), failing IOGPUCommandQueue creation"`），实验应小批量创建、测试后调 **选择子 7**（`sIn=1`：`scalarInput[0]` 传删除目标 ID/句柄）清理，避免泄漏触发上限拒绝。
   - **选择子 8 `s_new_resource`**：`sIn=0, stIn=-1, sOut=0, stOut=-1`（结构输入/输出大小由内部校验，资源 ID 输出）。
   - **选择子 25 `s_submit_command_buffers`**：`sIn=4`（函数内显式检查 `*(args+0x28) == 4`，即 `scalarInputCount` 必须等于 4）、`stIn=-1`（`cmdBufArgSize` 必须与配置一致，否则日志 `"cmdBufArgSize does not match config"`）、`sOut=1`（1 个标量输出）。
   - 驱动 `SET_CTX_ID` / `REMOVE_CTX_ID` 的实际内核入口是 AGX Context ID 分配器 `sub_FFFFFFF0081909FC`（`accel+73192`）驱动的 6 个直接调用者：`AGX3DCommandDescriptor`（`0x15ac40`，受 `byte(desc+577)&1` 控制）、`AGXRemoteNodeCommandDescriptor`（`0x1ea98c`）、`AGXIOSurfaceSharedEventCommandDescriptor`（`0x1f5c7c`）、`AGXPerfCtrSamplerGen11`（`0x1e6384`）、`0x17c380`、`0x200768`。它们经 `registerContextID`（GART 槽 `296` / `AGXSecureGart` `0x1f1440`）调用 `IOUAT::setClientContextID`（先 `commitUnmaps` 再拿锁发 ioctl `48864`）与 `removeClientContextID`（`48865`）。

### 9.2 竞态触发参数要点（基于 SPTM 校验硬编码约束）

- **UAT 地址窗口（进入 AGX `prepareFWUnmap` + `blockForRingEmpty` 同步分支的必要条件）**：
  - 映射的 GPU 虚拟地址 **`va` 落在 `[0xFFFFFFA0C0000000, 0xFFFFFFA17FFFFFFF]`**；
  - `map` 对象 `byte+88` 的 **bit 3 (`0x08`) 必须为 0**（该位不满足则跳过 `prepareFWUnmap`）；
  - 页大小单位恒为 **`0x4000`（16KB）**：SPTM `sub_BEBF0` 页对齐校验、ep7 页步进 `+0x4000`、`flush->size` 计算 `num_pages << 14` 均以此为准。
- **`context_id` 范围**：SPTM `SET_CTX_ID` 与 `REMOVE_CTX_ID` 硬性要求 **`ctx_id < 0x40`（0..63）**，`ep7`/`ep9` 对 `ctx_id == 0x40` 的处理与 `ep11` 不同（`ep11` 拒绝 `>=0x40`）；正常用户上下文由 AGX 分配器分配，实验不要手工注入 `0xFFFF` 或 `>0x40` 的值（会立即触发 SPTM 验证 panic 或静默跳过 flush）。
- **单次批处理粒度**：`G+440`（`uat-mapping-limit`）缺省 **`256` 页**（`256 * 0x4000 = 0x400000` = 4MB）。构造大于 `256 * 0x4000` 的连续映射可让 `MAP_CONTINUE` / `PREPARE_FW_UNMAP_CONTINUE` / `UNMAP_CONTINUE` **在单次系统调用内多次释放/重抢 `state+26` 门闩并返回 1 循环推进**，拉长跨域窗口。注意 `prepareFWUnmap` 的 ep6+ep7 循环在 XNU `pmap_iommu_ioctl` 内连续自旋跑完，不返回用户态，因此用户态无法在 ep7 两次迭代之间插手；**能插入的并发维度是另一条线程的 `IOUAT` 操作（不同实例锁）或固件侧异步活动（上下文切换、命令提交、`idle`/`wake`）**。
- **并发线程编排原则（避免只撞 `state+26` 自噪声）**：
  - 线程 A 针对映射窗口内的内存反复做 `doUnmap`/`commitUnmaps`（以及触发 `prepareFWUnmap` 的卸载路径）；
  - 线程 B 并发推进 GPU 上下文切换 / 命令提交 / Context ID 分配与回收（驱动固件侧 `sub_29230` drain 与活跃上下文变化、`idle`/`wake` 状态转换）；
  - 线程 C（可选）在**另一个 `IOGPUDeviceUserClient` 连接 / 另一个 `IOUAT` 实例**上做映射创建/拆除，使其拥有不同的 `IOUAT+40` 锁和不同 `state_object`，避免第一步就撞 `state+26`（那种 panic 属于 `UAT_STATE_LOCKED`，说明实验撞错了层）。
  - 同时用 Terminus KRW（移植完成后）在内核态**只读采样** `G`（由 SPTM 侧 VA 或运行时查找）所指的 `H`（27.0 `G+312`）以及：
    - `H+24`（固件活跃 ctx）和固件 `dword_581F8` 活跃镜像值的变化频率——**直接验证 I3 中 `H+24` 是否为活跃变量**；
    - `H+1592`（`powered_off`）在压力下的翻转频率；
    - `H+32+24*ctx` 槽的 `flush_state` 分布（观察是否常出现 `1` 滞留、`2` 或 `0xDEAD` 起始地址高位标记）。

### 9.3 动态验证的判据阶梯（什么时候才算“绕过”，什么时候只是 crash）

1. **第 1 级（活性）**：沙盒内能打开 `clientType=1` 连接并调通只读选择子，确认拿到表 A 还是表 B。
2. **第 2 级（特征性竞争证据）**：压力并发下出现 **O1（`Timed out waiting for FW to process secure unmap`）或 O2/O3/O4 中精确对应 `sptm_uat_*` 行号的 panic**，且对照实验（只跑单线程同负载、或去掉固件上下文切换）命中率显著下降/归零；同时记录非竞争噪声 `UAT_STATE_LOCKED` 的比例以证明不是盲撞。
3. **第 3 级（非 panic 的陈旧状态）**：重点寻找**没有触发任何 O1–O4 panic** 的运行中，I1 路径（固件跳过 `clean_invalidate` 却把 `flush_state` 写成 `2`）导致**被释放/注销页在 GPU 侧仍能读到旧数据或被写入后影响到新属主**的现象（需要先通过正常映射写入已知 canary，卸载回收后由另一对象重新占用该物理页，再用残留的 GPU 访问路径探测能否改写新属主的 canary——若需 GPU 直接写新属主页，必须先有映射指向它或 GMMU 陈旧翻译仍在生效）。
4. **第 4 级（原语化）**：把可重复的“对非属主物理页的写”收敛到页表页或高价值内核结构，才谈得上 SPTM 绕过原语。**目前我们处于第 1 级之前的静态完备状态（第 1–4 级均未在 27.0 真机执行）**。

---

## 10. M3 (`j607ap` / `t8122`) 适用性交叉核对状态

- 已核实 **M3 27.0 SPTM 二进制未打补丁**：`sptm_t8122.macho`（1,212,448 字节）中 `dekker` 字符串为 **0**、`verify-gmmu-tlbis-at-sync` 为 **0**、`Failed to verify TLBI` 为 **0**，但 UAT 端点名与 `sptm_uat_*` 代码齐全。
- 已核实 **M3 27.0 DT**：`agx-address-space-mgmt-mode = 1`（Private Mode），无 `issue-gmmu-tlbis-at-retype`、无 `verify-gmmu-tlbis-at-sync`；iBoot 27.0 对 `/chosen` `gpu-iouat` 的门控在 M3 上默认开启（硬编码不返回 0）；M3 27.0 AGX 固件 `armfw_g15g` 的 `flush/idle/wake` 尺寸对应未修 b2（328/200/68B），27.2 正式版才变为已修 b3（296/136/48B）。
- **未单独核对项**：M3 的 AGX kext（G15 系列）尚未像 A15 `AGXG14P` 那样全量反编译核对 `unmapFromThisGart` 的窗口常量与 `AGXArmFirmwareASC` 槽位偏移、`IOGPU` 虚表槽偏移。XNU `com.apple.kernel` / `IOGPUFamily` 的 `clientType=1` 与选择子表逻辑是同源通用层，但 M3 真机触发前需对 G15 kext 快速复核这几个偏移（M3 的 `AGXArmFirmwareASC` 等符号可通过相同元类方法自动定位）。

---

## 附：证据与文件索引

- 自包含校验脚本：`verify_uat_static_model.py`（9/9 PASS）
- 校验输出证据：`evidence_uat_static_model.json`
- 56 选择子结构化数据：`iogpu_selectors_56.json`（含 `fnA`、`fnB`、`blocked_in_B`、精确 `sIn/stIn/sOut/stOut`、已证字符串名）
