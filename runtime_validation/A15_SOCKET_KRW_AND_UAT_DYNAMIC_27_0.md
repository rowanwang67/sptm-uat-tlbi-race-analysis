# A15 Socket-mbuf Exact Kernel R/W and UAT Runtime Tracing on iOS 27.0 (`24A437`)

Chinese detailed report: [`A15_SOCKET_KRW_AND_UAT_DYNAMIC_27_0.zh-CN.md`](./A15_SOCKET_KRW_AND_UAT_DYNAMIC_27_0.zh-CN.md). Self-contained evidence and verifier: `evidence_step10_step14.json`, `python3 verify_step10_step14.py` (22/22 checks).

## Scope

- Device: iPhone 14 (`iPhone14,7`, A15 / T8110), iOS **27.0 (`24A437`)**, SPTM `SPTM-820.0.22`. Build verified unchanged after all runs, including after one documented process-exit panic.
- This document reports **runtime validation and negative boundaries**. **No working SPTM bypass or privilege-escalation exploit is claimed.**

## 1. Socket-mbuf stable exact KRW carrier ported to A15 `iPhone14,7-24A437`

Added to Terminus's `kSocketTargets` table (unslid kernel addresses):

```c
{"iphone14,7-24A437", 0xfffffff00ad941f8ULL,   // pidHashDescriptor (proc_find at 0xfffffff00a6aad5c)
                     0xfffffff007c5f530ULL,   // PAPT count-pointer pointer (phystokv lookup at 0xfffffff00aa025f0)
                     0xfffffff007c5f538ULL,   // PAPT table-pointer pointer (24-byte entries)
                     0xfffffff00ad543b8ULL},  // socket_debug sysctl word
```

Static cross-checks on the exact `24A437` kernelcache:
- `proc+0x18` -> `proc_ro`; `proc_ro+0x8` -> `task`; `task+0x28` -> `map`; `map+0x58` -> `pmap`.
- `proc+0xf8` indexes directly to `fileproc*`; `fileproc+0x10` -> `fileglob`; `fileglob+0x38` -> `socket`.
- `sockbuf` at `socket+0x70` (flags at `sockbuf+0x80` = `socket+0xf0`); first 90 instructions of `sbappendstream` are instruction-for-instruction isomorphic to SE `24B156`.
- Added an extra pre-install guard reading the six live queue words at `socket+0x70..0xa0` to require byte count 0 and zero queue links before the single UMAX store (`write64Max(socket+0x90, pageAlias+0x100)`), on top of upstream's full page-table walk and PAPT alias magic check.

### Measured results (Step 10c, fresh boot)

- Warm ANE read once passed (`0xd503201f14000a49`); socket carrier opened in **4.573 s** with **exactly 1 ANE setup write**; ANE quiesced and marked stopped.
- Exact 16-byte unaligned kernel write/readback/restore all passed. `H` `micro_magic` = `0x4b1d000000000002`, UAT mode and Private Mode both `1`.
- Read benchmark (20,000 qwords): **0.4812 µs/op**, **0 failures**. Write benchmark (2,000 ops including readback and byte-count normalization): **1.6961 µs/op**, **0 failures**, exact restore.
- **12,592,651** internal socket `recv` reads with no carrier fault. Clean queue restore, limit verification, fd close and page unmap at teardown.

## 2. UAT handoff page (`H`) microsecond observations

- **Shared slot `ctx = 64` only**: ordinary `IOServiceOpen` raw connections (selectors 6/7/8/9) place all flush handoff traffic on slot 64 at `H + 32 + 24*64` (`flush_state` u32 at +0, `start` at +8, `size` at +16) with `0xFFFFFFA0C0...` addresses, never on slots 0–63. `H+24` firmware active context mirror stayed `0xFFFFFFFF` (`actChg=0`), `powered_off` (`H+0x638`) stayed `0`, and the `0xDEAD...` skip-cache tag never appeared.
- Sampling aliasing caution: Step 10c's 65-slot scan averaged ~233 µs while individual firmware critical sections last only 5–20 µs. Apparent `1->0` or `0->2` steps in consecutive discrete samples are aliasing of complete `0→1→2→0` cycles between samples, not evidence of state-machine skips; no `uat.c` assertions fired.
- **Firmware Dekker `flag1` directly captured (Step 11)**: pair-read average **7.17–7.25 µs**, 2,718,401 pairs sampled under load with **0 failures** (5,436,809 socket reads total, 0 failures). `H+17` (`flag1`) rose 12,515 times (P0) and 11,471 times (P1) with perfectly balanced rises/falls; **87–88% of holds were 5–20 µs**. Meanwhile **`H+16` (SPTM-side `flag0`) was 0 in every sample**, `H+20` (`turn`) never changed, and **`H+0x648` (`H[1608]`, the byte b3 checks in its `Failed to verify TLBI` gate) stayed 0**.
  - This confirms the 27.0 **asymmetric Dekker structure** on hardware: firmware takes the `H+17` lock around `_rtk_mmu_uat_flush_request`, while 27.0 SPTM never participates in `H+16` locking on these paths. b3 adds SPTM-side acquisition of that same Dekker critical section (`H+16`/`H+20` against firmware `H+17`) plus `H[1608]` and hardware-bit verification after `TLBI` + `dsb`.
- **Negative boundary — full app quiet cannot trigger `powered_off=1` (Step 13)**: sampling averaged **5.04 µs/pair** (7,862,190 pairs, 0 failures). After joining all worker threads and halting UI updates for a continuous **20 s** foreground quiet window (6,540,991 samples), `h17` rises were **0** and `powered_off` stayed **0** (`poffRise = 0` total). App-level idle does not drive firmware UAT `idle`/`powered_off` on this device.
- **Negative boundary — Metal driver caching (Step 14)**: churning `newCommandQueue` and Private `MTLBuffer` create/release produced 567 queues and 3,402 buffers in the first ~2 s, then plateaued at **421 MB** footprint (Metal caches released objects without unmapping) and paused on the 420 MB memory guard. In the 6 s `IOUAT`-logged window there were **5,678 `doMap` and 1,087 `doUnmap` but only 2 `prepareFWUnmap`**, **1 `setClientContextID` (ctx 9)** and **0 `removeClientContextID`**. Slots 0–63 never showed `flush_state != 0`.

## 3. Implications for b3's target window

b3's `uat_sync_outer_tlb_sapt_flush` is added to `ep3 UNMAP_TABLE`, `ep7 PREPARE_FW_UNMAP_CONTINUE`, `ep9 UNMAP_CONTINUE`, `ep11 REMOVE_CTX_ID` and `RETYPE`. In `ep11` b3 additionally checks `flush[ctx].flush_state == 0` (`uat.c:3887`) around TTBAT clearing and ASID-scoped `TLBI ASIDE1OS`. Slot 64 leaf unmaps are already bracketed by XNU's `blockForRingEmpty` wait before `ep9`, explaining why they stay clean under load. Reaching the patched race window requires driving per-context (`ctx_id < 0x40`) allocation/removal and table/retype operations rather than shared-slot-64 leaf churn.

## 4. Process-lifecycle safety boundary of the socket carrier (one non-SPTM panic)

- During one Step 12 run the user locked the screen; the app entered background and was terminated by iOS background-task expiration after ~25 s. The kernel exit path closed its still-armed socket fds before user-space queue restore ran:
  `kern_exit.c` → `fdfree` → `fp_close` → `soclose` → `sbflush` panic at `uipc_socket2.c:1768` (`cc 8 mbcnt 0`, queue links still pointing to the fake header).
- Explicitly **not an SPTM panic**; system rebooted straight back into `24A437`.
- All **5 normal carrier closes** (Steps 10c, 11, 12-run2, 13, 14) restored the queue before closing fds with zero panics.
- Operational rules derived: keep carrier lifetime strictly foreground; never let the process be killed by background expiration or force-quit while armed; register `atexit` and catchable termination-signal hooks (`SIGTERM`/`SIGINT`/`SIGHUP`/`SIGABRT`/`SIGQUIT`) that perform a pure-syscall queue restore guarded by live `_socketCarrierActive` / `_socketCarrierPage` ivars. Uncatchable `SIGKILL` remains a residual risk if the user force-quits mid-probe.
