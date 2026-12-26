# Re-examining "AGX user client excluded": `AGXDeviceUserClient` inherits the full `IOGPUDeviceUserClient` dispatch table (iOS 27.x)

**Scope / status:** Static analysis on official Apple binaries only — **no working exploit is claimed here**. Every key claim below is verified by a self-contained Python script (`verify_userclient_reachability.py`, **20/20 checks PASS** on macOS, no IDA required) with exact instruction decoding, chained-fixup pointer decoding, vtable membership, `getMetaClass()` resolution, and function-bounded string attribution.

> **Chinese summary (中文摘要)**：本文复核 `IvanIVGrozny/iOS27.0.1-SPTM-Research` §11（“Reachability — AGX user client excluded”）。在**与该文完全相同的官方二进制**（iPhone18,4 / T8150 / iOS 27.0.1 `24A446` 官方 IPSW 中的 `kernelcache.release.d23`）上逐字节核对后确认：
> 1. 该文分析的那个“0–17 共 18 个分支、`pre_sample_idx` 采样字符串”的 switch 函数，**并不是 `AGXDeviceUserClient::externalMethod`，而是 `AGXArmFirmwareASC` 的一个功耗/统计字典虚方法**（其所在虚表的 `getMetaClass()` 槽返回 `AGXArmFirmwareASC` 的元类全局）。它在官方非滑动地址空间的真实入口是 `0xfffffe0008534fd0`（`BTI c`）/ `0xfffffe0008534fd4`（`PACIBSP`）；该文给出的 VA 整体多加了固定偏移 `+0x203DC`（`0x8534fd4 + 0x203DC = 0x85553b0`、跳表与错误分支地址同样精确满足 `+0x203DC`），导致其给出的 `0xfffffe00085553b0` 在真实非滑动映射中落在别的代码中段（`movk x17`），不是函数头。
> 2. **真正的 `AGXDeviceUserClient` 在 G18（27.0.1）和 A15（27.0 `24A437`）上都继承自 `IOGPUDeviceUserClient`**。它的 `externalMethod`（虚表字节偏移 `+0x540`）**只特判附加选择子 `0x107`（263）**，其余选择子一律 `BRAA` 尾调用 `IOGPUDeviceUserClient` 的分发函数（`IOGPUFamily` 中，正是原文自己也承认可能存在 UAT 驱动入口的“another kext 的 user client”）。该父类分发器接管 **selector 0..55（`0x37`）**，两张 24 字节步长的 `IOExternalMethod` 表均已验证包含：
>    - **选择子 6**：`s_new_command_queue`（创建命令队列）
>    - **选择子 7**：`s_delete_command_queue`（删除命令队列）
>    - **选择子 8**：`s_new_resource`（创建资源）
>    - **选择子 25**：`s_submit_command_buffers`（提交命令缓冲区）
> 3. 这**不**等于已经拿到 SPTM 绕过 PoC，也**不**等于已经动态证明任意无 entitlement 沙盒 App 能通过 `IOServiceOpen` 直接打开指定 type 并触发特定竞态；它证明的是：**“GPU 驱动 user client 的 `externalMethod` 接口面只有 0–17 功耗采样选择子、够不到映射相关入口”这一静态排除结论不成立**，并把真实可达的继承调用面精确给出。

---

## 1. Prior public claim being checked

Repository: `IvanIVGrozny/iOS27.0.1-SPTM-Research` (§11 "Reachability — AGX user client excluded", Appendix B, Appendix C).

The §11 claim states:
- "`AGXDeviceUserClient` in `com.apple.AGXG18P` [is] the only user client class in the GPU kext" (that part is consistent with AGX kexts using `IOGPUFamily`'s base user client class as superclass).
- Its `externalMethod` (reported at `0xfffffe00085553b0`) bounds-checks selector `<= 17` and jumps through a 32-bit offset table at `0xfffffe0008557020` (branch base `0xfffffe0008555408`), with 12 live handlers and 6 slots routing to error path `0xfffffe00085569ec`.
- The live handlers tail-call a shared body (`0xfffffe00085555ec`) passing constants like `#0x2e60`, `#0x2e58`, string `pre_sample_idx`, and buffer size `#0x20` — hence concluded to be power/statistical sampling and excluded as a driver of UAT stage-2 mapping mutations.

To check whether this is the real `AGXDeviceUserClient::externalMethod`, we downloaded **only** `kernelcache.release.d23` from Apple's official IPSW via HTTP Range ZIP64 slicing (23,513,101 bytes compressed; the 12.5 GB IPSW was not downloaded in full).

### Exact source binary identity (for byte-for-byte independent reproduction)
- IPSW URL: `https://updates.cdn-apple.com/2026FallFCS/91255a6b-fab1-4e33-a38a-6de41a2bb61c/iPhone18,4_27.0.1_24A446_Restore.ipsw`
- Entry name inside IPSW: `kernelcache.release.d23`
- Compressed IM4P file SHA-256: `f5a29260089fe8aea697cdbc6ad58d82a10a22552d7100f18d3aef81b8093240`
- Decompressed `MH_FILESET` kernelcache size: `78,528,512` bytes
- Decompressed kernelcache SHA-256: `45a04444d76557d9c6ec7beb862d16d3cc72b98ddf48f856d58eaca05715232f`
- `AGXG18P` is an embedded fileset kext (`LC_FILESET_ENTRY = 0x80000035`) with `__TEXT_EXEC` unslid VA range `0xfffffe00084c9960 .. 0xfffffe00085a16fc` and `__DATA_CONST` `0xfffffe0007f223f0` (size `0x17490`). Chained-fixup base (`KBASE` for low-32-bit target offsets) is kernelcache `__TEXT` start `0xfffffe0007004000`.

---

## 2. The 18-branch `pre_sample_idx` switch belongs to `AGXArmFirmwareASC`, not a UserClient

### 2.1 Byte-identical jump-table fingerprint
Searching `AGXG18P` for an 18-entry `int32` jump table whose indices `{5, 6, 7, 10, 13, 15}` are all equal and distinct from the other 12 entries (the exact shape printed in Ivan's Appendix B) yields **exactly one match** in the entire `__TEXT_EXEC`:

- Jump table unslid VA: **`0xfffffe0008536c44`**
- Raw 18 `int32` offsets (hex):
  `0xc, 0xa0, 0x44, 0x118, 0x158, 0x15e4, 0x15e4, 0x15e4, 0x68, 0xbc, 0x15e4, 0xec, 0x1b8, 0x15e4, 0x198, 0x15e4, 0x28, 0x84`

These match Ivan's Appendix B "Expected (verified)" table **offset for offset**: e.g. his `sel 0 -> 0x8555414` minus his branch base `0x8555408` is `0xc`; his error target `0x85569ec` minus `0x8555408` is `0x15e4`; the six error indices `{5,6,7,10,13,15}` are identical.

### 2.2 The `+0x203DC` VA shift in the reported addresses
In the unslid official binary, this switch's function starts at **`0xfffffe0008534fd0`** (`BTI c`, followed by `PACIBSP` at `0xfffffe0008534fd4`). Capstone disassembly of its prologue and switch dispatch:

```asm
0xfffffe0008534fd0: bti   c
0xfffffe0008534fd4: pacibsp
...
0xfffffe0008534ffc: cmp   w1, #0x11
0xfffffe0008535000: b.hi  #0xfffffe0008536610     ; error path for selector > 17
...
0xfffffe0008535024: add   x17, x17, #0xc44        ; jump table at 0xfffffe0008536c44
0xfffffe0008535028: ldrsw x16, [x17, x16, lsl #2]
0xfffffe000853502c: adr   x17, #0xfffffe000853502c ; branch base
0xfffffe0008535030: add   x16, x17, x16
0xfffffe0008535034: br    x16
```

Every address reported in Ivan's Appendix B / §11 equals `unslid_VA + 0x203DC` exactly:

| Landmark | Real unslid VA (27.0.1 d23) | Ivan's reported VA | Difference |
|---|---|---|---|
| Function `PACIBSP` | `0xfffffe0008534fd4` | `0xfffffe00085553b0` | `+0x203DC` |
| Jump table | `0xfffffe0008536c44` | `0xfffffe0008557020` | `+0x203DC` |
| `ADR` branch base | `0xfffffe000853502c` | `0xfffffe0008555408` | `+0x203DC` |
| Error path target (`b.hi` and 6 slots) | `0xfffffe0008536610` | `0xfffffe00085569ec` | `+0x203DC` |

At the literal VA `0xfffffe00085553b0` in the unslid binary, the bytes disassemble to `movk x17, #0x7ae5, lsl #48` — mid-instruction stream of unrelated code, with no pointer to it in `AGXG18P`'s vtables. So the disassembled instruction offsets relative to the function start and jump-table values were genuine (matching the real function's layout), while the absolute VA labels carried a fixed `0x203DC` offset error.

### 2.3 Vtable membership and `getMetaClass()` class proof
- The function entry `0xfffffe0008534fd0` appears in **exactly one** qword in `AGXG18P`'s `__DATA_CONST` (after chained-fixup decode with `KBASE = 0xfffffe0007004000`): slot VA **`0xfffffe0007f268c8`**.
- Walking back from that slot to its vtable header zeros (`0xfffffe0007f26558`, `0x...560`, `0x...568`) gives the vtable start (`vptr`) **`0xfffffe0007f26570`**, with our target at byte offset **`0x358`** (slot index 107).
- Slot `vptr + 56` (`0xfffffe0007f265a8`) contains function **`0xfffffe0008541ee0`**, which disassembles to:
  ```asm
  0xfffffe0008541ee0: bti   c
  0xfffffe0008541ee4: adrp  x0, #0xfffffe000b902000
  0xfffffe0008541ee8: add   x0, x0, #0x8f0
  0xfffffe0008541eec: ret
  ```
  returning metaclass pointer global **`0xfffffe000b9028f0`**.
- That exact global (`0xfffffe000b9028f0`) is passed as argument `x0` to the `OSMetaClass` constructor in the metaclass initializer (`bl #0xfffffe000859ffec` at `0xfffffe00085437dc`) whose name string argument (`x1`) is `"AGXArmFirmwareASC"` and size argument `w3 = 0x2038`.

**Therefore the function behind §11's "0–17 sampling switch" is a method (`slot +0x358`) of `AGXArmFirmwareASC` — a GPU firmware statistics/telemetry class — and not a method of `AGXDeviceUserClient`.** The §11 exclusion of `AGXDeviceUserClient` rested on analyzing the wrong function.

---

## 3. The real `AGXDeviceUserClient` inherits `IOGPUDeviceUserClient` (verified on G18 27.0.1 and A15 27.0)

We checked this independently on **two** chip/OS combinations:
- **G18 / T8150**: `iPhone18,4`, iOS **27.0.1 (`24A446`)**, `com.apple.AGXG18P` + `com.apple.iokit.IOGPUFamily` (same build Ivan analyzed).
- **G14 / A15**: `iPhone14,7` (`d27ap`), iOS **27.0 (`24A437`)**, `com.apple.AGXG14P` + `com.apple.iokit.IOGPUFamily` (full Hex-Rays decompilation of all functions + raw machine-code cross-check).

### 3.1 Superclass and real `externalMethod` addresses

| Item | G18 / 27.0.1 (`24A446`) unslid VA | A15 / 27.0 (`24A437`) unslid VA |
|---|---|---|
| `AGXDeviceUserClient` metaclass global | `0xfffffe000b902440` | `0xfffffff00ade21a0` |
| Superclass metaclass global (`IOGPUDeviceUserClient` in `IOGPUFamily`) | `0xfffffe000b9d2f38` (confirmed as `x0` of `IOGPUDeviceUserClient` `OSMetaClass` init) | `0xfffffff00aee1648` (same verification) |
| Class size (`w3` at `OSMetaClass` init) | `0x138` (312) | `0x138` (312) |
| `AGXDeviceUserClient` primary instance `vptr` | `0xfffffe0007f24270` | `0xfffffff007c88188` |
| Real `AGXDeviceUserClient` method at vtable slot byte offset `+0x540` | `0xfffffe0008509fb4` | `0xfffffff008192ab0` |
| Super method called by it (via `[super_vtable + 0x550]` or equivalent slot) | `0xfffffe000a07eaf4` (`IOGPUDeviceUserClient` dispatcher) | `0xfffffff00990d8f4` (`IOGPUDeviceUserClient` dispatcher) |
| Selector tables (24-byte stride, indexed `table + selector*24`) | `0xfffffe000830cf18` and `0xfffffe000830d458` | `0xfffffff007fdcbb0` and `0xfffffff007fdd0f0` |

For `AGXDeviceUserClient` method at slot `+0x540` on G18 (`0xfffffe0008509fb4`), complete disassembly:

```asm
0xfffffe0008509fb4: bti   c
0xfffffe0008509fb8: cmp   w1, #0x107          ; ONLY special-cases selector 263 (0x107)
0xfffffe0008509fbc: adrp  x8, #0xfffffe0007f24000
0xfffffe0008509fc0: add   x8, x8, #0xcc8      ; AGX's own method table at 0xfffffe0007f24cc8
0xfffffe0008509fc4: csel  x4, x0, x4, eq
0xfffffe0008509fc8: csel  x3, x8, x3, eq
0xfffffe0008509fcc: adrp  x8, #0xfffffe0007f39000
0xfffffe0008509fd0: ldr   x8, [x8, #0x7d8]    ; superclass vtable pointer (IOGPUDeviceUserClient)
0xfffffe0008509fd4: add   x6, x8, #0x550
0xfffffe0008509fd8: ldr   x16, [x8, #0x550]   ; [super_vtable + 0x550] -> 0xfffffe000a07eaf4
0xfffffe0008509fdc: mov   x17, x6
0xfffffe0008509fe0: movk  x17, #0xb352, lsl #48
0xfffffe0008509fe4: braa  x16, x17            ; tail-call superclass method
```

And the superclass target `0xfffffe000a07eaf4` (G18) disassembles to:
```asm
0xfffffe000a07eafc: movk  w8, #0xe000, lsl #16
0xfffffe000a07eb00: ldrb  w9, [x0, #0x100]    ; user client started/enabled check
0xfffffe000a07eb04: tbz   w9, #0, ...
0xfffffe000a07eb08: cmp   w1, #0x37           ; selectors 0..55 (0..0x37)
0xfffffe000a07eb0c: b.hi  ...                 ; > 0x37 falls back to IOUserClient super
0xfffffe000a07eb10: ldr   x9, [x2, #0x10]
0xfffffe000a07eb14: cbnz  x9, ...             ; non-async path required
0xfffffe000a07eb18: ldrb  w8, [x0, #0x103]    ; picks table A vs table B
0xfffffe000a07eb1c: mov   w9, #0x18           ; 24-byte IOExternalMethod stride
0xfffffe000a07eb20: umull x9, w1, w9          ; offset = selector * 24 (0-based selector!)
```

So selector numbers are exact **0-based indices** (`offset = selector * 24` with `W1` unmodified since function entry).

### 3.2 Exact selector handlers (both tables, both chip builds)

Names below are not guessed from position — the verification script extracts the `static IOReturn IOGPUDeviceUserClient::<name>(...)` signature strings referenced **strictly inside each handler's own function body** (`[fn, next_handler_fn)`):

| Selector | G18 27.0.1 handler VA (table A & B) | G18 verified name | A15 27.0 handler VA (table A & B) | A15 verified name |
|---|---|---|---|---|
| **6** | `0xfffffe000a07bfd4` | `s_new_command_queue` | `0xfffffff00990add4` | `s_new_command_queue` |
| **7** | `0xfffffe000a07c2d8` | `s_delete_command_queue` | `0xfffffff00990b0d8` | `s_delete_command_queue` |
| **8** | `0xfffffe000a07c36c` | `s_new_resource` | `0xfffffff00990b16c` | `s_new_resource` |
| **25** | `0xfffffe000a07c6fc` | `s_submit_command_buffers` | `0xfffffff00990b4fc` | `s_submit_command_buffers` |

Additionally on A15 27.0, selector **9** (`0xfffffff00990b2f4`) calls `sub_9928F84` which looks up a resource ID in the `IOGPUDevice` namespace and invokes its virtual method at slot `+176` (resource removal/detach by ID).

Note on AGX's extra selector `0x107` (`AGX` table `0xfffffe0007f24cc8` on G18 / `0xfffffff007c88be0` on A15): on A15 it points to `sub_192AE4` (56 insns), which takes a 3-qword user payload and inserts/records it in a locked structure on `IOGPUDevice` (`this+288`), not `pre_sample_idx` power telemetry.

---

## 4. What connects these inherited selectors to UAT mapping state (A15 27.0 context)

Independent of the UserClient selector proof above, on A15 27.0 we traced (full Hex-Rays decompilation of `AGXG14P` (3,222/3,222), `IOGPUFamily` (2,215/2,215), and `com.apple.kernel` (20,579/20,610)) the driver paths down to SPTM UAT GENTER endpoints (see the companion file [`UAT_REACHABILITY_COMPLETE_27_0.md`](./UAT_REACHABILITY_COMPLETE_27_0.md) in this folder):

- `s_new_resource` (selector 8) → `IOGPUDevice::new_resource` → `IOGPUResource::newResourceWithOptions` / `newResourceWithClientAddressRanges` (`IOGPUNewResourceArgs` flags such as `0x8000` / `0x2000` and `resType` selecting restricted mapping paths) → `IOGPUSysMemory` / `IOGPUMemoryMap` mapping.
- `AGXSecureMemoryMap` (`map` at vtable slot `+216`, `unmap` at `+232`) → `AGXGartG14`/`AGXSecureGart` map/unmap wrappers (GART slots `+408`/`+416`) → `AGXSecureGart::mapInThisGart` / `unmapFromThisGart` → XNU `IOUnifiedAddressTranslator` (`IOUAT`) C bridges (`doMap` `0xfffffff00a9adc84`, `doUnmap` `0xfffffff00a9ae1c0`, `commitUnmaps` `0xfffffff00a9acb50`, `prepareFWUnmap` `0xfffffff00a9ae574`).
- On 27.0 A15, `AGX` selects the XNU `IOUAT` backend by default (`byte_FFFFFFF00ADE5928` = `(AGXAccelerator+67920)&1`; single machine-code store writes `1`).
- XNU `IOUAT` calls `pmap_iommu_map_internal` / `pmap_iommu_unmap_internal` / `pmap_iommu_ioctl` (ops table `0xfffffff007be5dd0`, magic `0xBEE5000000010004`), which reach SPTM UAT GENTER stubs in 27.0 `com.apple.kernel` at `0xfffffff00aa04f74 + ep*0x40` (`x16 = 0x700000000 | ep`).
- **Corrected (2026-12-26 static-model audit)**: the UAT endpoint table starts at **`0xfffffff02701c0d0`** with 24-byte entries **`{fn @0, flags @8, name @16}`** (previously read shifted by 16 bytes, which paired names with the wrong function pointers). Verified by matching each handler's own `sptm_uat_*` assert string against its `name`: `b3` added the new `G+129`-gated post-TLBI gate/Dekker + GMMU verification block to **4 UAT endpoints — `ep3 UNMAP_TABLE`, `ep7 PREPARE_FW_UNMAP_CONTINUE`, `ep9 UNMAP_CONTINUE`, and `ep11 REMOVE_CTX_ID`** — plus the non-UAT **`SPTM_FUNCTIONID_RETYPE`** handler (`0xfffffff0270e8d9c` → `0xfffffff0270e96f8`). `ep2 MAP_TABLE`, `ep6 PREPARE_FW_UNMAP_BEGIN`, `ep8 UNMAP_BEGIN`, and `ep10 SET_CTX_ID` were **not** given this block. Full proof, state machine, and post-TLBI gate semantics: [`../static_model/UAT_STATIC_MODEL_COMPLETE_27_0.md`](../static_model/UAT_STATIC_MODEL_COMPLETE_27_0.md).
- `IOUAT::setClientContextID` (`0xfffffff00a9ada3c`) and `IOUAT::prepareFWUnmap` (`0xfffffff00a9ae574`) both call `commitUnmaps()` **before** acquiring the IOUAT lock (`this+40`).

---

## 5. Honest scope boundaries (what is and is not proven)

1. **Proven statically on native binaries (20/20 automated checks):**
   - The 18-branch `pre_sample_idx` switch cited in public analysis is a method of `AGXArmFirmwareASC`, not `AGXDeviceUserClient::externalMethod`.
   - `AGXDeviceUserClient` inherits from `IOGPUDeviceUserClient` on both G18 27.0.1 and A15 27.0.
   - Its real `externalMethod` override only special-cases selector `0x107` and forwards other selectors to `IOGPUDeviceUserClient`'s dispatcher, whose `0..55` tables expose `s_new_command_queue`, `s_delete_command_queue`, `s_new_resource`, and `s_submit_command_buffers`.
2. **Not proven by this document:**
   - A working SPTM bypass exploit or proof that the UAT race can be won into a controlled primitive (only static reachability and candidate concurrent entry paths are established).
   - That an arbitrary sandboxed process with no entitlements can dynamically `IOServiceOpen` a specific GPU service/type and call these selectors without sandbox profile or IOKit entitlement denial. (On iOS, Metal itself drives GPU resource creation, command buffer submission, and SharedEvents through this driver stack; whether direct `IOConnectCallMethod` from a given sandbox profile is permitted, and with which `IOService` name/`userClientType` it instantiates `AGXDeviceUserClient` vs `IOGPUDeviceUserClient`, requires an on-device probe.)
   - That a specific race trigger avoids SPTM panic. On a vulnerable build, exercising UAT state races may trigger an SPTM violation panic and immediate device reboot.

---

## 6. Reproducing the verification (macOS, no IDA)

1. Obtain `kernelcache.release.d23` from the official `iPhone18,4_27.0.1_24A446_Restore.ipsw` (either download the whole IPSW and unzip just that file, or fetch only that ZIP entry via HTTP Range). Decompress is not required beforehand — the script accepts the compressed `.im4p` directly and decodes LZFSE via macOS `libcompression`.
2. Run:
   ```bash
   python3 verify_userclient_reachability.py --g18-kernelcache kernelcache.release.d23
   ```
   Expected result: `SUMMARY: 14/14 checks PASSED` (including G18 jump table uniqueness and exact offset match to Appendix B, vtable uniqueness, `getMetaClass` = `AGXArmFirmwareASC` metaclass global, `AGXDeviceUserClient` superclass = `IOGPUDeviceUserClient`, forwarding to the `<=0x37` / `0x18`-stride dispatcher, and exact `s_*` handler names for selectors 6, 7, 8, 25).
3. Optional A15 27.0 kext slice verification (extract `com.apple.AGXG14P` and `com.apple.iokit.IOGPUFamily` Mach-Os from iPhone14,7 27.0 kernelcache):
   ```bash
   python3 verify_userclient_reachability.py \
     --g18-kernelcache kernelcache.release.d23 \
     --a15-agx com.apple.AGXG14P --a15-io com.apple.iokit.IOGPUFamily \
     --out-json evidence_userclient_reachability.json
   ```
   Expected result: `SUMMARY: 20/20 checks PASSED` (the committed `evidence_userclient_reachability.json` is the exact output of this run).

## Credits / relationship to prior work
- Credit to `IvanIVGrozny` for public SPTM patch diff analysis, Dekker timeout value verification, and Appendix B reproduction tables. §11 itself acknowledged that reachability might exist "by a user client in another kext"; this write-up shows that path is literally where `AGXDeviceUserClient` forwards (`IOGPUFamily` `IOGPUDeviceUserClient`), after a non-UserClient telemetry method (`AGXArmFirmwareASC`) was analyzed in place of its `externalMethod`.
- Also referencing the prior cross-component SPTM UAT TLBI race patch analysis in this repository's root `README.md`.
