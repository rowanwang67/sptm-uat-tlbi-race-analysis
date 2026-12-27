# A15 Retail Runtime Validation: UAT Enabled on iOS 27.0, Sandbox UAT Endpoint Reachability, and a Sustained High-Rate Stress Boundary

**中文版本：[a15_runtime_uat_validation.zh-CN.md](a15_runtime_uat_validation.zh-CN.md)**

> **Status / read first**
> This document extends the static race model (`../static_model/`) and reachability analysis (`../reachability/`) already published in this repository with **on-device runtime measurements** collected on a **retail iPhone 14 (`iPhone14,7`, A15 / T8110)** running **iOS 27.0 (`24A437`)** — a build whose SPTM and AGX firmware are byte-identical to unpatched 27.2b2 at the UAT functions of interest.
>
> **What this establishes:**
> 1. On a retail A15 device on 27.0, **UAT is enabled at runtime** (`uat_mode == 1`, Private Mode), and the `H` handoff page carries the unpatched `micro_magic` `0x4B1D000000000002` (removing reliance on fuse inference for A15 UAT enablement).
> 2. A **normal self-signed, sandboxed app with no private entitlements** can open the GPU user client via `clientType = 1` and reach `IOGPUDeviceUserClient`'s parent selectors **0..55**, including `sel 6/7` (command queue create/delete) and `sel 8/9` (resource create/delete). This adds a concrete boundary correction to the earlier "18 sampling selectors => userland cannot reach UAT" conclusion: those sampling handlers are not the only method table the user client dispatches into.
> 3. Using XNU `IOUAT`'s **own built-in debug logging** (`byte_FFFFFFF00AD97610`), we observed **real kernel-side execution** of `doMap`, `doUnmap`, `queueUnmap`, `commitUnmaps`, `prepareFWUnmap` (on `0xFFFFFFA0C...` UAT-window addresses), `setClientContextID` (EP10) and `removeClientContextID` (EP11). Over a single **26-second, unpaused, flat-memory concurrent run**, kernel IOLog recorded **56,183 `prepareFWUnmap`**, **114,086 `doMap`**, **226,701 `doUnmap`**, and **392,419 `commitUnmaps`** calls.
>
> **What this does NOT establish (honest boundary):**
> - In that 26-second sustained storm (and repeated variants), **SPTM produced zero assertions, zero panics, and zero `UAT PPL ioctl` failures**. We did **not** win the race, trigger a stale-TLB condition, or obtain any SPTM privilege-escalation primitive.
> - This is **not a working SPTM bypass PoC**. It is verified reachability + runtime execution evidence, plus a measured negative boundary that constrains which hypotheses are plausible.

---

## 1. Reproducibility and offline self-check

Included in this repository (no Apple binaries or firmware files committed):

- `evidence_a15_runtime_uat.json` — sanitized machine-readable measurements, static offsets, selector table entries, and boundary outcomes (UDID, signing team ID, and personal identifiers removed).
- `verify_a15_runtime_uat.py` (in this folder) — stdlib-only Python verifier that checks slot geometry (`0x20 + 24*65 == 0x638`), selector table decoding, parameter invariants, per-second rates, and zero-panic boundary integrity:
  ```bash
  python3 runtime_validation/verify_a15_runtime_uat.py   # 26/26 PASS
  ```
- `uat_iokit_trigger.m` (in this folder) — a **standalone userspace harness** (no kernel memory read/write code) that runs in any self-signed sandboxed iOS app and reproduces the selector calibration + 26-second `pthread` UAT stress workload with a fixed pre-allocated Metal buffer pool (flat memory footprint, verified clean with `clang -arch arm64e -fobjc-arc -fsyntax-only -Wall -Wextra` on the iPhoneOS SDK). To count kernel-side `IOUAT` calls with `IOLog` as we did, an **independent** kernel r/w primitive is needed to OR `3` into `byte_FFFFFFF00AD97610` (address is build-specific; see §4). Without that, `uat_iokit_trigger.m` (in this folder) still runs the full userspace UAT driver stress and reports queue/resource/metal counters.

---

## 2. A15 retail runtime UAT baseline (no fuse guesswork)

All unslid VAs below are for the iPhone14,7 `24A437` kernelcache; runtime KASLR slide in the measured boots was `0x2f44c000` for the later series (and `0x44044000` for the first baseline boot — every measurement used `slide`-relocated VAs, never hardcoded slid addresses).

| Item | Unslid VA / offset | Observed value | Meaning |
|---|---|---|---|
| `uat_mode` global (`u32`) | `0xfffffff00ad97600` | **`1`** | UAT enabled (XNU checks `cmp w9, #1` for UAT-active path) |
| `IOUAT` mode global (`u64`, returned by `IOUAT::getMode` `0xfffffff00a9ad984`) | `0xfffffff00ad97608` | **`1`** | `1` = **Private Mode** (`GFX_FW_SHARED_L2`) |
| `H` handoff page global pointer | `0xfffffff00ad58590` | e.g. `0xffffffe5f85f0000` (boot-dependent VA) | Stores mapped kernel VA of `"GPU handoff region"` (DT `gfx-handoff-base`, `0x4000` bytes) |
| `H+0` and `H+8` (`micro_magic` mirror) | `H + 0x0`, `H + 0x8` | **`0x4b1d000000000002`** | Unpatched protocol version (`b3` bumps to `...0003`) |
| `H+24` firmware active `context_id` (`u32`) | `H + 0x18` (qword contains `0x00000000ffffffff`) | **`0xFFFFFFFF`** | No firmware active UAT context registered in `H+24` |
| `H+1592` (`0x638`) `powered_off` (`u8`) | `H + 0x638` | **`0`** | UAT power state is **awake / powered on** |
| `H+1608` (`0x648`) | `H + 0x648` | `0` | Byte inspected by b3's new `G+129` gate; zero here |

**Handoff page geometry (static + runtime cross-checked):**
- Flush slots live at `H + 32 + 24 * ctx_id` (`ctx_id` in `0..64` — EP10 validates `ctx_id < 0x40`, and the table geometry allows `0..64`), **65 slots × 24 bytes**.
- Invariant: `0x20 + 24 * 65 = 0x638` — the 65-slot array ends **exactly** at `powered_off` (`H+0x638`), with zero overlap.
- Per slot: `+0` `u32 flush_state`, `+8` `u64 start`, `+16` `u64 size`.

### How we read kernel state (and its limits)

The kernel reads were performed with an ANE-based kernel read carrier (`Terminus` research codebase) ported to **A15 `24A437`** (`hwxCPUSubtype = 5`):
- `write64Max` (UMAX store via saved X24 plane redirect) performs **exact 64-bit writes** on initially-zero or already-known memory. We verified pointer independence from stale scratch contents by choosing the initial read-context target envelope above any prior envelope so `max(old, target) == target`.
- **`zero64` on A15 does not produce a clean persistent zero**: inside the model's map loop it stores `0` to the target, but a later operation republishes a small non-zero integer (an ID, e.g. `0xf8ad`). Consequently, all read-context initial fields on A15 were written with **pure `write64Max` onto initially-zero scratch**, never `zero64`.
- **Arbitrary exact kernel write was not achieved** (`write_exact6` returned `loaded=1` on A15 but our `chg` verification observed `0` change). Setting `byte_FFFFFFF00AD97610 |= 3` used `write64Max(old | 3)` because for unsigned integers **`max(old, old | 3) == old | 3`** is exact for *every* `old` — it cannot clear bits and cannot alter neighboring bytes (verified by read-back: `old = 0` → `new = 3`).
- Read integrity was self-checked before each run by reading known kernel `__TEXT_EXEC` bytes (`0xd503201f14000a49` at `textExecBase + 0x400 + slide`), which matched every time.

**Safety warning learned on device (important for other researchers):**
Do **not** use a residue-leaving `zero64` on shared `host_statistics64` cache `data_ptr` fields. Temporarily turning a cached pointer into a small integer caused an **unrelated background process** calling `host_statistics64(flavor=3)` to fault in kernel `memcpy` (e.g. `far = 0x4763`), panicking the whole device. Monotonic pure-max pointer updates with permanently frozen cache timestamps — or simply not touching the cache at all — are the safe rules.

---

## 3. Correcting the selector-table reachability picture (with exact ABI)

### 3.1 Why "18 sampling selectors" is not the full picture

Static vtable and dispatch analysis on `iogpufamily_27_0` + `agxg14p_27_0` shows:
- `IOGPU::newUserClient` (`0xfffffff009937110`, `IOGPU` / `AGXAcceleratorG14P` vtable byte offset `+0x468`) creates **`AGXDeviceUserClient` for `clientType` low16 == 1**, and `IOGPUMemoryInfoUserClient` for `clientType` == 33 (other types return `0xE00002C2`).
- `AGXDeviceUserClient` attaches selector `0x107` (263) of its own, but inherits from **`IOGPUDeviceUserClient`**, whose dispatch path (`0xfffffff00990d8f4`) handles **`selector <= 0x37` (0..55)** via 24-byte `IOExternalMethod` tables:
  - Table A: `0xfffffff007fdcbb0` (normal process branch — no restricted entitlement; Table B at `0xfffffff007fdd0f0` used when `this+0x103` selects restricted branch).
  - Entries decode in `__DATA_CONST` chain format (low 32 bits + `0xfffffff007004000` give exact function VA: e.g. sel 6 `0x2906dd4` → `0xfffffff00990add4` = `s_new_command_queue`).

Context & credit: prior public analysis reported a telemetry-only selector set (`0–17`) and a negative reachability conclusion, and **our own earlier static reports (`reachability/` and `static_model/`) already proved statically** that `AGXDeviceUserClient` inherits `IOGPUDeviceUserClient` selectors 0–55 (Table A) with `clientType = 1`. What is new here is **on-device runtime confirmation from an ordinary self-signed sandboxed app**: `IOServiceOpen("AGXAccelerator", clientType=1)` succeeded (note: `IOServiceMatching("AGXAccelerator")` matches the concrete `AGXAcceleratorG14P` service class), selectors 3 and 5 returned `kr = 0`, and selectors 6/7/8/9 were driven to full success using empirically calibrated arguments.

### 3.2 Exact `IOExternalMethod` dispatcher rule (the #1 reason naive probes fail)

`IOExternalMethod` entry fields are `count0` (`+8`), `size0` (`+12`), `count1` (`+16`), `size1` (`+20`) after the 8-byte function pointer:
- `count0` = expected `scalarInputCount`; `size0` = expected `structureInputSize`; `count1` = expected `scalarOutputCount`; `size1` = expected `structureOutputSize`.
- **Rule**: a field equal to **`0xffffffff` (`-1`) is variable/any**; **any other value is checked by strict equality** (`!=` returns `0xE00002C2` before calling the method function).
- Offsets in `IOExternalMethodArguments` verified by disassembly (`s_new_resource` at `0x990b220..0x990b248`):
  - `+0x20` `scalarInput`, `+0x28` `scalarInputCount`, `+0x30` `structureInput`, `+0x38` `structureInputSize` (u32),
  - `+0x40` `structureInputDescriptor`, `+0x48` `scalarOutput`, `+0x50` `scalarOutputCount` (u32),
  - `+0x58` `structureOutput`, `+0x60` `structureOutputSize` (u32 value; `s_new_resource` passes `x4 = args+0x60`).

Decoded table A rows for the selectors used here:

| Selector | `count0` | `size0` | `count1` | `size1` | Function (unslid VA) | Required `IOConnectCallMethod` arguments |
|---|---|---|---|---|---|---|
| **6** | `0` | `0xffffffff` | `0` | `0x10` | `s_new_command_queue` `0xfffffff00990add4` | `scalarInput=NULL, cnt=0`; `structIn` non-NULL, `inSz` = exact queue size; **`scalarOut=NULL, outCnt=NULL`**; `structOut` non-NULL with **`outSz = 16` exactly** |
| **7** | `1` | `0` | `0` | `0` | `s_delete_command_queue` `0xfffffff00990b0d8` | `scalarIn=in[1]` (`in[0]` u32 queue ID), `cnt=1`; `structIn=NULL, 0`; `scalarOut=NULL, NULL`; `structOut=NULL, NULL` |
| **8** | `0` | `0xffffffff` | `0` | `0xffffffff` | `s_new_resource` `0xfffffff00990b16c` | `scalarInput=NULL, 0`; `structIn` non-NULL, `inSz` (use `0x100`); `scalarOut=NULL, NULL`; `structOut` buffer with `outSz = 0x1000` |
| **9** | `1` | `0` | `0` | `0` | `s_delete_resource` `0xfffffff00990b2f4` | same as selector 7 (`in[0]` = resource ID) |

> Before fixing `count1`, we passed `scalarOutput` non-NULL with `outputCnt = 4` and `sel 6` `outSz = 64`. Every call returned `0xe00002c2`, and our Step 3 test ran 0 resources — nothing had entered the method bodies. After switching to the exact table contract above, all calls succeeded. This is the classic trap that can produce false "unreachable selector" negative results.

### 3.3 Empirically verified parameter values (on device, 27.0 `24A437`)

- **Selector 6 (`s_new_command_queue`)**: expected `structureInputSize` (`*(IOGPU + 624)`) = **`0x410`** (1040). With `qIn` all zero (non-NULL pointer!), `kr = 0` and `structureOutput` qword 0 returns the **queue ID** (`qid = 1` on a fresh connection). **Selector 7** with `in[0] = qid` returns **`kr = 0`** and deletes it.
- **Selector 8 (`s_new_resource`)**: `IOGPUNewResourceArgs` fields verified against `IOGPUDevice::new_resource` (`0xfffffff00992a010`) pseudocode and disassembly:
  - `+0` `u32 resType` (`0` ordinary; `3` group; `64` virtual; `128` specific; `130` IOSurface);
  - `+20` `u32 flags`; `+24` `u64 protectionOptions` (must be `< 0x10` in `newResourceWithOptions`);
  - `+32` / `+40` range hints; `+56` / `+64` **client CPU virtual address / length** (used by `newResourceWithClientBuffer` to wrap user memory — not GPU addresses); `+72` `u64 size` (wire limit checked); `+80` parent resource ID;
  - Output resource ID is at **`structureOutput + 36` (u32)**; `structureOutputSize` check in `new_resource` is `*(IOGPU+556) + 88 <= outSz`, so `outSz = 0x1000` is ample.
- **Measured `sel 8` results** (`size` at `+72` = `0x4000`, `resType = 0`):
  - `inSz = 0x58` or `0x60` → `kr = 0xe00002bc` (passes `s_new_resource`'s `>=0x58` gate but resource `init` fails on struct size); **`inSz = 0x100` → `kr = 0`**, `rid` valid (starts at 1), and **selector 9 delete → `kr = 0`**.
  - One-hot `flags` sweep (16 iterations per flag at `args+20`, `inSz = 0x100`):
    - **16/16 success (all 20 values below succeeded on every one of the 16 iterations)**: `0`, `0x20`, `0x40`, `0x80`, `0x100`, `0x200`, `0x400`, `0x1000`, `0x2000`, `0x4000`, `0x8000`, `0x20000`, `0x40000`, `0x80000`, `0x100000`, `0x200000`, `0x400000`, `0x800000`, `0x1000000`, `0x2000000`.
    - **0/16 success (clean failure, no resource leaked)**: `0x800` (suballocation flag `args+21` bit `0x08` set with parent resource ID at `+80` == 0), `0x10000` (`args+22` bit `0x01` ownership-path branch failing cleanly).
  - `resType = 128` (`flags = 0`, `flags = 0x200000`, `flags = 0x200000|0x8000`, with client buffer `args+56/+64` populated) and `resType = 64` all returned **`kr = 0xe00002be`** (factory returned NULL; clean failure). So directly forcing a `mapAtAddress` mapping into the UAT window via `sel 8` `resType=128` did **not** work from our sandbox.
- **Pure namespace churn baseline (Step 3b)**: `1,704,628` `sel 8/9` create+delete cycles and `182,395` `sel 6/7` create+delete cycles in `17.752` s with **0 failures**, exact matching delete counts, and **no crash/panic**. This confirms namespace-level concurrency alone is not an SPTM stressor.

---

## 4. Kernel-side proof of reaching UAT endpoints (using `IOUAT`'s own logging)

Rather than relying on indirect H-page snapshots or guesses about whether `doMap` ran, we turned on **XNU `IOUAT`'s own built-in debug logging byte**:

- Symbol / variable: `byte_FFFFFFF00AD97610` (static VA `0xfffffff00ad97610` on `iPhone14,7` `24A437`), referenced by **exactly 17 functions in the kernel — all of them `IOUAT` methods**.
- Mask semantics (verified from pseudocode of those 17 functions):
  - `& 1` gates verbose logs in **`doMap`** (`0xfffffff00a9adc84`), **`doUnmap`** (`0xfffffff00a9ae1c0`), **`prepareFWUnmap`** (`0xfffffff00a9ae574`), and `createMappingInAperture`.
  - `& 2` gates verbose logs in **`commitUnmaps`** (`0xfffffff00a9acb50`), `queueUnmap`, **`setClientContextID`** (`0xfffffff00a9ada3c`), and **`removeClientContextID`** (`0xfffffff00a9adb7c`).
- Set via exact OR (`max(old, old|3)` = `old|3`): read-back confirmed `old = 0x0 → new = 0x3`.
- Captured over **USB** with `idevicesyslog -u <device>` (USB proved far more reliable than wireless `-n`, which intermittently exited).

### 4.1 What the kernel logs proved

1. **`doMap` and `doUnmap`/`queueUnmap`/`commitUnmaps` execute constantly from ordinary Metal and IOConnect activity.** Typical `commitUnmaps` rates during heavy compute submission exceeded **10,000–15,000 calls/sec**.
2. **`prepareFWUnmap` (EP6/EP7 entry from XNU) is genuinely invoked on the UAT class-9 window**, exactly matching `AGXSecureGart::unmapFromThisGart` (`0xfffffff0081efeac`) static check (`v6` in `0xFFFFFFA0C0000000 ... 0xFFFFFFA17FFFFFFF` and `(*(_BYTE *)(map + 88) & 8) == 0`):
   - Verbatim kernel log pattern (pointer field is redacted by iOS unified logging; address/length fields are printed):
     ```
     kernel[0] <Notice>: IOUAT prepareFWUnmap:1025: *** IOUAT object <...> prepareFWUnmap entry virt:FFFFFFA0C04A0000 length: 0x4000
     kernel[0] <Notice>: IOUAT prepareFWUnmap:1025: *** IOUAT object <...> prepareFWUnmap entry virt:FFFFFFA0C0918000 length: 0x40
     ```
   - Observed lengths included `0x4000`, `0x8000`, `0xC000` (full page multiples) and small metadata ranges (`0x40`, `0x80`).
3. **Context-ID endpoints execute, though infrequently in these workloads:**
   ```
   kernel[0] <Notice>: IOUAT setClientContextID:728: *** Setting CTXID for IOUAT object <...> to 10
   kernel[0] <Notice>: IOUAT removeClientContextID:748: *** Removing CTXID for IOUAT object <...>
   ```
   - `setClientContextID` assigns CTXIDs such as `9` and `10` (within EP10's `ctx_id < 0x40` range) during Metal context/GART initialization.
   - `setClientContextID` also calls `commitUnmaps()` **before** taking `this+40` (`IOUAT` instance lock), matching `setClientContextID` disassembly (`0xfffffff00a9ada3c`).

---

## 5. The 26-second unpaused sustained storm (Step 7): exact numbers and negative boundary

### 5.1 Why earlier runs died — and how Step 7 eliminated false failures

Several earlier builds "crashed" mid-test. System logs (`CoreDiagnostics`) proved the cause was **jetsam, not SPTM**:
```
Process Terminus [pid] killed by jetsam reason per-process-limit
```
Unthrottled Metal buffer allocation caused CPU submission to outrun GPU retirement, ballooning process `phys_footprint` past the per-process jetsam limit within seconds; the process died via SIGKILL (`IOUAT taskDied` lines in kernel log, no userspace `.ips` crash report). Two additional traps compounded earlier runs:
- **GCD global queue starvation**: queuing 12 infinite-loop IOConnect blocks on `QOS_CLASS_USER_INITIATED` starved subsequently queued Metal blocks (iOS global queues do not overcommit; the Metal tasks never ran before `stop` became 1). Fixed by using **`pthread_create`** threads directly.
- **Hysteresis pause lockup**: a memory monitor pausing workers above a high watermark failed because Metal/driver caches do not release retained memory while paused — footprint stayed above the resume watermark, stalling workers ~90% of the time.

**Step 7 solution:** pre-allocate a **fixed pool of 64 `MTLBuffer`s** on the main thread before starting workers, never allocate new buffers inside worker loops (only lightweight command-buffer objects, bounded by a 16-entry in-flight ring per thread with `waitUntilCompleted` on eviction), and use **14 real `pthread`s with zero pause/throttle logic**.

### 5.2 Step 7 results (verbatim from device logs and USB syslog capture)

- **Wall duration**: `26.646` seconds continuous storm; **memory footprint completely flat**: samples `63, 65, 72, 69, 68` MB (start 25 MB). Zero jetsam kills, zero app crashes, zero device reboots.
- **Userspace-side counters**:
  - Resource `sel 8/9` create/delete: **`826,051`** each (create == delete, **0** failures);
  - Queue `sel 6/7` create/delete: **`28,227`** each (**0** failures);
  - Metal compute submissions: **`550,720`** (**0** Metal exceptions).
- **Kernel `IOUAT` method counts inside the phase** (from `IOUAT` debug logs):
  | Method | Calls in phase | Approx. sustained rate over 26.65 s |
  |---|---|---|
  | `prepareFWUnmap` (EP6/7 path) | **56,183** | **~2,109 / sec** (per-second peaks ~2,400–2,500/s) |
  | `doMap` (EP4/5 path) | **114,086** | ~4,280 / sec |
  | `doUnmap` (EP8/9 path via queue) | **226,701** | ~8,500 / sec |
  | `queueUnmap` | **226,719** | ~8,500 / sec |
  | `commitUnmaps` (pmap_iommu_unmap) | **392,419** | **~14,700 / sec** |
  | `setClientContextID` (EP10) | `1` | context GARTs are allocated once and reused |
  | `removeClientContextID` (EP11) | `0` | no context GART release occurred during the window |

### 5.3 Outcome: a well-defined negative boundary (not an exploit)

- **`sptm_panics = 0`**, **`sptm_assertion_strings = 0`**, **`uat_ppl_ioctl_failures = 0`**, **`Failed to verify TLBI` = 0** (expected absent on 27.0 — that string only exists in b3+).
- H-page snapshots taken *during* the live storm (`H+0x10`, `H+0x18`, `H+0xF8` = slot 9 `flush_state` qword, `H+0x110` = slot 10 `flush_state` qword — slots for CTXIDs 9 and 10) all showed:
  - `H+0x10` (Dekker bytes) = `0`, `H+0x18` (low u32 = `H+24` active ctx) = `0xFFFFFFFF`, slots 9/10 = `0`, `powered_off` (`H+0x638`) = `0`.

**Why H flush slots reading `0` is consistent with static SPTM code, not evidence that `prepareFWUnmap` didn't run:**
1. We saw `prepareFWUnmap` execute **56,183 times** in XNU logs — entry is proven.
2. Per our static analysis of EP7 (`0xfffffff0270ad5a4` on 27.0), when a batch finishes and `(state+56 & 1)` requests TLBI:
   - If `powered_off & 1` **OR** `((state->type & 5) != 0 && H->active_ctx != ctx_id)` → SPTM writes **`0xDEAD...` into `flush->start` and sets `flush_state = 2` immediately**, returning `0` (so `prepareFWUnmap` returns `false` to AGX and AGX does **not** insert a firmware flush ring entry).
   - Because `H+24` (`active_ctx`) was **`0xFFFFFFFF`** throughout (and static analysis of the AGX firmware setter for `H+24` found no direct callers), any `type&5 != 0` state with a small `ctx_id` takes this immediate `flush_state=2` path — it never sits at `1`.
   - On the `flush_state=1` path, firmware `_rtk_mmu_uat_flush_request` consumes it (writing `2`) and EP9 phase 3 clears `flush_state` back to `0` — a sub-millisecond round trip. Sampling once every several seconds (~0.5 s per ANE qword read) cannot catch it.

---

## 6. What this tells us about the b3 patch (constraining hypotheses)

Combining this runtime boundary with static diffing (`ep3`, `ep7`, `ep9`, `ep11` + `SPTM_FUNCTIONID_RETYPE` gaining `G+129` verification blocks; per-state `state+26` CAS latch in SPTM):

1. **Same-`state_object` concurrency is already serialized by SPTM itself.** Every UAT endpoint CAS-locks `state+26` (`expected -> 1`) and panics on mismatch. The fact that hundreds of thousands of concurrent XNU map/unmap/`prepareFWUnmap` calls produced zero CAS/latch panics is consistent with XNU's `IOUAT` locks and `commitUnmaps` batching serializing per state object — and with `48864/48865` (`SET_CTX`/`REMOVE_CTX`) additionally taking global lock `qword_AD84E98`.
2. **Simple sustained `prepareFWUnmap` + map/unmap rate alone does not stress the unprotected cross-domain window.** `48870` (`PREPARE_FW_UNMAP`) and `pmap_iommu_map/unmap` bypass `qword_AD84E98`, yet still did not panic. The gap b3 actually closes is **after CPU TLBI (`dsb`) — whether GMMU hardware TLB invalidation has actually completed before SPTM proceeds to mutate `flush_state` / TTBAT / `context_id` / IOMMU registrations and free physical frames**, and cross-domain races with GPU firmware.
3. **The dimensions our Step 7 workload did not vary (and therefore remain untested, open hypotheses — not findings):**
   - **GPU `idle/wake` (`H+1592 powered_off`) transitions during unmap storms**: our GPU load kept `powered_off == 0` continuously. Firmware `__rtk_mmu_uat_idle` / `__rtk_mmu_uat_wake` write `H[1592]` (`1`/`0`) without SPTM's locks. If `powered_off` flips between EP7 and EP9 phase 3, EP9's `powered_off == 0 && flush_state == 1` check semantics change.
   - **Context-ID allocation / removal churn (EP10/11) on distinct context GARTs**: our queues shared default context GARTs (`setClientContextID` count = 1, `removeClientContextID` = 0 during storm). EP11's unlocked `H+24` check (`uat.c:3705`) and `flush_state` check (`uat.c:3623`) were essentially never exercised concurrently with mapping changes.
   - **Page-table page reclamation (`ep3 UNMAP_TABLE`)**: small page-local PTE churn rarely empties entire lower-level table pages. Larger contiguous mappings that span and empty L2/L3 blocks may reach EP3/EP2 more often.
   - **Firmware cache-skip path**: firmware `_rtk_mmu_uat_flush_request` skips `_rtk_cache_clean_invalidate` (and still writes `flush_state = 2`) when `ctx_id` is neither `64` nor the firmware active-context mirror. Whether that produces exploitable stale cache/TLB state depends on context activation that we did not achieve in these runs.

---

## 7. Platform / false-positive checklist for other researchers

- **VPhone (`vresearch101` research VM) cannot validate this route** (checked on a `27.0.1` `24A446` `variant=jb` VPhone instance): kernelcache lacks `AppleH11ANEInterface` (so the ANE KRW carrier has nothing to talk to), GPU is **`AppleParavirtGPUIOGPUFamily`** (paravirtualized GPU, not real AGX GART / firmware 256-ring / GMMU timing), and the firmware set contains **`txm.iphoneos.research.im4p`** rather than the retail SPTM image. It is at most useful for future UI/IOConnect smoke tests — **real hardware is mandatory**.
- **Distinguish these crash classes before claiming an SPTM hit:**
  | Crash class | How to recognize it | Meaning |
  |---|---|---|
  | **Jetsam `per-process-limit`** | No `.ips` crash file or `ReportSystemMemory` log: `Process <name> [pid] killed by jetsam reason per-process-limit`; kernel `IOUAT` prints `taskDied` during cleanup | App exceeded its own memory budget. Pure userspace side effect, **not** SPTM |
  | **Shared `host_statistics64` cache pointer corruption** | `panic-full` in `memcpy` from another app's process context with tiny `far` (e.g. `0x4763`), stack inside `host_statistics64` | Your KRW corrupted a shared kernel cache pointer (e.g. via residue-leaving `zero64`) |
  | **KRW scratch unmapped** | `panic-full` in `aned` worker thread touching scratch envelope addresses | Chosen scratch page is not mapped/writable at runtime (linker padding sections are not valid scratch!) |
  | **Target SPTM UAT race oracle** | Kernel/SPTM panic or reboot with SPTM `uat.c` / `sptm_uat_*` / `state_guard_release` / `VIOLATION_UAT` signatures (`2729`, `3460`, `3623`, `3705`, `3153`/`3178`) or `Failed to verify TLBI` (on b3+) | Genuine SPTM-side assertion/concurrency oracle — preserve `panic-full` and App progress logs |


---

## 8. Follow-up (same day, 2026-12-27): Step 8 — SharedEvent and idle duty-cycle boundaries

Two targeted hypotheses from §6 were tested next on the same flat-memory, unpaused `pthread` harness (fixed pre-allocated 64-buffer Metal pool, footprint samples 49–60 MB, zero crashes and zero reboots):

- **Phase A — `MTLSharedEvent` signal/wait storm** (109,596 `encodeSignalEvent` commands encoded with non-stalling lagged `encodeWaitForEvent` values; 61,913 kernel `prepareFWUnmap` logs and 435,043 `commitUnmaps` during the 17.544 s phase, which also includes two in-storm H snapshots since workers are never stopped for snapshots): **`setClientContextID` still fired only once** (initial context setup) and `removeClientContextID` zero times. Ordinary user-queue `MTLSharedEvent` synchronization **does not** allocate fresh context GARTs or drive EP10 context-ID churn.
- **Phase B — GPU duty-cycle (`150 ms` busy compute / `400 ms` zero-Metal quiet intervals) with continuous IOConnect queue/resource churn through the quiet gaps** (17.603 s phase; +69,204 compute commits during busy bursts; kernel logged 65,471 `prepareFWUnmap` and 457,440 `commitUnmaps` — rates comparable to continuous load): **`H[1592]` `powered_off` stayed `0` in every snapshot**, including 3 baseline samples taken when our app submitted no Metal work at all. Either the system compositor keeps the GPU awake or firmware idle timeout exceeds 400 ms; natural userspace quiet gaps of this length **do not** reach `__rtk_mmu_uat_idle` (`H[1592] = 1`).

Both phases again produced **zero SPTM assertions, zero panics, and zero `UAT PPL ioctl` failures**. Together with the connection-teardown bursts observed earlier (isolated `removeClientContextID` + `taskDied` coinciding with brief multi-thousand-per-second `prepareFWUnmap` spikes), the remaining plausible triggers narrow to **genuine context-GART / connection lifecycle teardown bursts** and **EP10/11 context-ID alloc/remove cycles on distinct context GARTs**, not steady-state user memory churn.


---

## 9. Follow-up (2026-12-27): Step 9 — connection open/close lifecycle churn and SPTM sysctl telemetry check

- **SPTM event-counter sysctls are not registered on retail 27.0**: all six `kern.sptm.event_counters.*` strings found in the kernelcache (`UAT_UNMAP_PROCESSED`, `UAT_UNMAP_MARKED`, `UAT_UNMAP_UNMARKED`, `RETYPES`, `SWWA_TLBI_ALL`, `SWWA_TLBI_ASID`) returned **`errno = 2` (`ENOENT`)** from sandbox `sysctlbyname` — not `EPERM` (`1`). String presence in the binary does not mean the sysctl node is registered.
- **Unprivileged GPU telemetry via IORegistry works**: `IORegistryEntryCreateCFProperty` for `PerformanceStatistics` returns a live dictionary from the sandbox (`Device/Renderer/Tiler Utilization %`, `Alloc system memory`, and crucially `recoveryCount` / `lastRecoveryTime` for detecting GPU recovery/reset events without KRW).
- **High-rate userclient open/close churn** (`IOServiceOpen(ct=1)` → create 1 queue + 2 resources → delete all → `IOServiceClose` on 5 pthreads, overlapped with persistent-connection map/unmap and Metal compute):
  - Completed **9,750 full open/close cycles with 0 open failures** and zero leaked resources (exact accounting balance).
  - Kernel IOLog recorded **19,179 `IOUAT init` and 9,577 `taskDied`** entries in Phase P2, plus **40,886 `prepareFWUnmap`** and **380,953 `commitUnmaps`** in P2 and **26,062 `prepareFWUnmap`** in P3 — with single-second peaks of **1,646 `prepareFWUnmap`/s** and **19,718 `commitUnmaps`/s**, and **zero `AGXk` firmware-ring timeout messages** and **zero SPTM assertions or panics**.
  - Crucially, teardown unmaps targeted addresses such as `0x6FFFFF8000` (outside the `0xFFFFFFA0C...` UAT range-class-9 window), and `removeClientContextID` was never concurrently churned (0 during P2 and P3 phases). Closing ordinary `clientType=1` userclients therefore tears down shared/non-UAT-window mappings rather than context GARTs holding non-`-1` context IDs.
