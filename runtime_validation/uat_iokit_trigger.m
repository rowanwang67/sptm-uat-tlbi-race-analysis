// uat_iokit_trigger.m
//
// Standalone userland UAT reachability + high-rate IOConnect/Metal stress harness
// for iOS 27.0 (verified on iPhone 14 / A15, iPhone14,7, build 24A437).
//
// NO kernel memory read/write primitives are included or required by this source.
// It runs in an ordinary sandboxed, self-signed iOS app with NO private entitlements.
//
// How to build & run:
//   1. Create a standard iOS App target (Xcode or your own signing flow), add this file
//      (ObjC, ARC enabled) and link Metal.framework and QuartzCore.framework.
//   2. From a UI button on a background queue, call:
//        [NSThread detachNewThreadSelector:@selector(runProbe)
//                                toTarget:... ]  -- or simply:
//        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
//            NSString *dir = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
//            UATRunTriggerHarness(dir);
//        });
//   3. Pull <Documents>/uat-trigger-report.txt via Xcode Devices or devicectl.
//
// What was verified with this workload on iPhone14,7 / 24A437 (with kernel IOLog counting):
//   - clientType=1 IOServiceOpen("AGXAccelerator") succeeds in sandbox.
//   - Selector 6 structureInputSize must be exactly 0x410 and structureOutputSize=16;
//     scalarOutput must be NULL / outputCnt NULL (dispatcher's count1 field is 0).
//   - Selector 7 and 9 read ID from scalarInput[0] (u32), count0=1, size0=0, count1=0, size1=0.
//   - Selector 8 with resType=0 needs structureInputSize >= 0x100 (0x58/0x60 failed init with
//     0xe00002bc); resource ID is at structureOutput+36; delete via selector 9.
//   - Over a continuous ~26s unpaused window with fixed pre-allocated buffer pool:
//     kernel IOLog recorded >56k prepareFWUnmap, >114k doMap, >226k doUnmap and >392k
//     commitUnmaps entries, with zero SPTM assertions or panics (negative boundary result).
//
// Optional kernel-side call counting (NOT performed by this code):
//   XNU's IOUAT implementation contains a built-in debug-mask byte at static kernelcache VA
//   0xfffffff00ad97610 on iPhone14,7 24A437 (referenced only by 17 IOUAT functions):
//     bit 0 -> logs doMap, doUnmap, prepareFWUnmap, createMappingInAperture
//     bit 1 -> logs commitUnmaps, queueUnmap, setClientContextID, removeClientContextID
//   Researchers with a separate, independently obtained kernel r/w primitive can OR bit 0|1
//   into that byte and capture `idevicesyslog -u <UDID> | grep IOUAT` over USB.
//   SAFETY: never use a "zero" write that leaves small integer residue on shared kernel
//   cache pointers (e.g. host_statistics64 cached data_ptr), and never unfreeze a cache
//   timestamp after pointing its data_ptr at a non-cache target.

#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <mach/mach.h>
#import <mach/mach_time.h>
#import <mach/task_info.h>
#import <pthread.h>
#import <dlfcn.h>
#import <sys/mman.h>
#import <sys/syslog.h>
#import <stdatomic.h>

typedef CFMutableDictionaryRef (*SvcMatchingFn)(const char *);
typedef mach_port_t (*GetMatchingFn)(mach_port_t, CFTypeRef);
typedef kern_return_t (*SvcOpenFn)(mach_port_t, task_port_t, uint32_t, mach_port_t *);
typedef kern_return_t (*CallMethodFn)(mach_port_t, uint32_t,
                                      const uint64_t *, uint32_t,
                                      const void *, size_t,
                                      uint64_t *, uint32_t *,
                                      void *, size_t *);
typedef kern_return_t (*SvcCloseFn)(mach_port_t);
typedef kern_return_t (*ObjRelFn)(mach_port_t);

typedef struct {
    _Atomic uint32_t stop;
    uint32_t queueInSz;
    mach_port_t conns[12];
    int nConns;
    _Atomic uint64_t qCreate, qFail, qDel;
    _Atomic uint64_t rCreate, rFail, rDel;
    _Atomic uint64_t gpuCommits;
    CallMethodFn callMethod;
    void *poolPtr;   // bridged NSArray<id<MTLBuffer>> (set before threads start)
    void *queuesPtr; // bridged NSArray<id<MTLCommandQueue>>
    void *psoPtr;    // bridged id<MTLComputePipelineState>
} HarnessState;

static double UATNowMs(uint64_t startTicks) {
    uint64_t now = mach_absolute_time();
    static mach_timebase_info_data_t tb = {0, 0};
    if (!tb.denom) mach_timebase_info(&tb);
    return (double)(now - startTicks) * (double)tb.numer / (double)tb.denom / 1000000.0;
}

static uint64_t UATFootprintMB(void) {
    task_vm_info_data_t vi;
    mach_msg_type_number_t cnt = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vi, &cnt) != KERN_SUCCESS) return 0;
    return (uint64_t)(vi.phys_footprint / (1024ULL * 1024ULL));
}

typedef struct {
    HarnessState *st;
    mach_port_t conn;
    int role; // 0 = resource churn, 1 = queue churn, 2 = Metal pool compute
    uint32_t seed;
} WorkerArg;

static void *UATWorkerMain(void *arg) {
    WorkerArg *wa = (WorkerArg *)arg;
    HarnessState *st = wa->st;
    @autoreleasepool {
        if (wa->role == 2) {
            NSArray<id<MTLCommandQueue>> *queues = (__bridge NSArray<id<MTLCommandQueue>> *)st->queuesPtr;
            NSArray<id<MTLBuffer>> *pool = (__bridge NSArray<id<MTLBuffer>> *)st->poolPtr;
            id<MTLComputePipelineState> pso = (__bridge id<MTLComputePipelineState>)st->psoPtr;
            id<MTLCommandQueue> q = queues[wa->seed % queues.count];
            __strong id<MTLCommandBuffer> ring[16];
            for (int i = 0; i < 16; ++i) ring[i] = nil;
            uint32_t idx = 0;
            uint64_t it = wa->seed * 31;
            while (!atomic_load_explicit(&st->stop, memory_order_relaxed)) {
                @autoreleasepool {
                    if (ring[idx]) {
                        [ring[idx] waitUntilCompleted];
                        ring[idx] = nil;
                    }
                    id<MTLBuffer> buf = pool[it % pool.count];
                    id<MTLCommandBuffer> cb = [q commandBuffer];
                    if (!cb) { usleep(200); continue; }
                    id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
                    if (enc && pso) {
                        [enc setComputePipelineState:pso];
                        [enc setBuffer:buf offset:0 atIndex:0];
                        [enc dispatchThreadgroups:MTLSizeMake(1, 1, 1) threadsPerThreadgroup:MTLSizeMake(64, 1, 1)];
                        [enc endEncoding];
                    }
                    [cb commit];
                    ring[idx] = cb;
                    idx = (idx + 1) & 15;
                    ++it;
                    atomic_fetch_add_explicit(&st->gpuCommits, 1, memory_order_relaxed);
                }
            }
            for (int i = 0; i < 16; ++i) {
                if (ring[i]) { [ring[i] waitUntilCompleted]; ring[i] = nil; }
            }
        } else if (wa->role == 1) {
            uint8_t qIn[0x410];
            memset(qIn, 0, sizeof(qIn));
            uint8_t outB[16];
            uint32_t qSz = st->queueInSz;
            while (!atomic_load_explicit(&st->stop, memory_order_relaxed)) {
                memset(outB, 0, sizeof(outB));
                size_t osz = 16;
                // Table A entry 6 = {count0=0, size0=0xffffffff, count1=0, size1=0x10}
                kern_return_t kr = st->callMethod(wa->conn, 6, NULL, 0, qIn, qSz,
                                                  NULL, NULL, outB, &osz);
                if (kr == KERN_SUCCESS) {
                    uint64_t qid = 0;
                    memcpy(&qid, outB, 8);
                    uint64_t din[1] = {(uint32_t)qid};
                    atomic_fetch_add_explicit(&st->qCreate, 1, memory_order_relaxed);
                    st->callMethod(wa->conn, 7, din, 1, NULL, 0, NULL, NULL, NULL, NULL);
                    atomic_fetch_add_explicit(&st->qDel, 1, memory_order_relaxed);
                } else {
                    atomic_fetch_add_explicit(&st->qFail, 1, memory_order_relaxed);
                }
            }
        } else {
            uint8_t rIn[0x100];
            memset(rIn, 0, sizeof(rIn));
            uint64_t sz72 = 0x4000;
            memcpy(rIn + 72, &sz72, 8); // resType=0 at +0, size at +72, inSz=0x100
            uint8_t outB[0x1000];
            while (!atomic_load_explicit(&st->stop, memory_order_relaxed)) {
                memset(outB, 0, sizeof(outB));
                size_t osz = sizeof(outB);
                // Table A entry 8 = {count0=0, size0=-1, count1=0, size1=-1}
                kern_return_t kr = st->callMethod(wa->conn, 8, NULL, 0, rIn, sizeof(rIn),
                                                  NULL, NULL, outB, &osz);
                if (kr == KERN_SUCCESS) {
                    uint32_t rid = 0;
                    memcpy(&rid, outB + 36, 4);
                    if (rid) {
                        atomic_fetch_add_explicit(&st->rCreate, 1, memory_order_relaxed);
                        uint64_t din[1] = {rid};
                        st->callMethod(wa->conn, 9, din, 1, NULL, 0, NULL, NULL, NULL, NULL);
                        atomic_fetch_add_explicit(&st->rDel, 1, memory_order_relaxed);
                    }
                } else {
                    atomic_fetch_add_explicit(&st->rFail, 1, memory_order_relaxed);
                }
            }
        }
    }
    return NULL;
}

int UATRunTriggerHarness(NSString *documentsDir) {
    __block NSString *savedPath = documentsDir
        ? [documentsDir stringByAppendingPathComponent:@"uat-trigger-report.txt"] : nil;
    NSMutableString *report = [NSMutableString string];
    void (^logLine)(NSString *) = ^(NSString *s) {
        NSLog(@"%@", s);
        [report appendFormat:@"%@\n", s];
        if (savedPath) [report writeToFile:savedPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    };

    logLine([NSString stringWithFormat:@"UAT_TRIGGER START %@", [NSDate date]]);
    void *ioKit = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_NOW);
    if (!ioKit) { logLine(@"IOKit dlopen failed"); return 1; }
    SvcMatchingFn svcMatching = (SvcMatchingFn)dlsym(ioKit, "IOServiceMatching");
    GetMatchingFn getMatching = (GetMatchingFn)dlsym(ioKit, "IOServiceGetMatchingService");
    SvcOpenFn svcOpen = (SvcOpenFn)dlsym(ioKit, "IOServiceOpen");
    CallMethodFn callMethod = (CallMethodFn)dlsym(ioKit, "IOConnectCallMethod");
    SvcCloseFn svcClose = (SvcCloseFn)dlsym(ioKit, "IOServiceClose");
    ObjRelFn objRel = (ObjRelFn)dlsym(ioKit, "IOObjectRelease");

    // IOServiceGetMatchingService consumes the matching dictionary (never CFRelease it again).
    mach_port_t svc = 0;
    CFMutableDictionaryRef md = svcMatching("AGXAccelerator");
    if (md) svc = getMatching(MACH_PORT_NULL, md);

    HarnessState st;
    memset(&st, 0, sizeof(st));
    st.callMethod = callMethod;
    mach_port_t ctrlConn = MACH_PORT_NULL;
    if (svc) {
        for (int i = 0; i < 13; ++i) {
            mach_port_t c = MACH_PORT_NULL;
            if (svcOpen(svc, mach_task_self(), 1, &c) != KERN_SUCCESS || !c) break;
            if (i == 0) ctrlConn = c; else st.conns[st.nConns++] = c;
        }
        if (objRel) objRel(svc);
    }
    logLine([NSString stringWithFormat:@"CONNS ctrl=%u workers=%d", (unsigned)ctrlConn, st.nConns]);
    if (!ctrlConn) { logLine(@"ABORT: could not open AGXAccelerator ct=1"); return 2; }

    // Read-only sanity + harmless bad-ID probes (expected kr=0 for sel 3/5, 0xe00002c2 for bad ID).
    uint8_t o8[32] = {0}; size_t os8 = 8;
    kern_return_t k3 = callMethod(ctrlConn, 3, NULL, 0, NULL, 0, NULL, NULL, o8, &os8);
    os8 = 16;
    kern_return_t k5 = callMethod(ctrlConn, 5, NULL, 0, NULL, 0, NULL, NULL, o8, &os8);
    uint64_t badIn[1] = {0x7fffffff};
    kern_return_t k9bad = callMethod(ctrlConn, 9, badIn, 1, NULL, 0, NULL, NULL, NULL, NULL);
    logLine([NSString stringWithFormat:@"SANITY sel3 kr=0x%x sel5 kr=0x%x sel9_badid kr=0x%x", k3, k5, k9bad]);

    // Selector 6 input size discovery (wrong sizes rejected before allocation).
    uint32_t queueInSz = 0;
    uint8_t qBuf[0x1000] = {0}, qOut[16] = {0};
    for (uint32_t sz = 0x408; sz <= 0x800; sz += 8) {
        size_t osz = 16;
        kern_return_t kr = callMethod(ctrlConn, 6, NULL, 0, qBuf, sz, NULL, NULL, qOut, &osz);
        if (kr != (kern_return_t)0xe00002c2u) {
            if (kr == KERN_SUCCESS) {
                uint64_t qid = 0; memcpy(&qid, qOut, 8);
                uint64_t din[1] = {(uint32_t)qid};
                callMethod(ctrlConn, 7, din, 1, NULL, 0, NULL, NULL, NULL, NULL);
            }
            queueInSz = sz;
            break;
        }
    }
    st.queueInSz = queueInSz;

    // Selector 8 resType=0 probe at inSz=0x100.
    uint8_t rIn[0x100] = {0}, rOut[0x1000];
    uint64_t sz72 = 0x4000; memcpy(rIn + 72, &sz72, 8);
    memset(rOut, 0, sizeof(rOut));
    size_t rOutSz = sizeof(rOut);
    kern_return_t kr8 = callMethod(ctrlConn, 8, NULL, 0, rIn, sizeof(rIn), NULL, NULL, rOut, &rOutSz);
    uint32_t rid = 0; memcpy(&rid, rOut + 36, 4);
    uint64_t del8 = 0xdead;
    if (kr8 == KERN_SUCCESS && rid) {
        uint64_t din[1] = {rid};
        del8 = callMethod(ctrlConn, 9, din, 1, NULL, 0, NULL, NULL, NULL, NULL);
    }
    logLine([NSString stringWithFormat:@"CALIB qInSz=0x%x sel8 kr=0x%x rid=%u del kr=0x%llx",
             queueInSz, kr8, rid, (unsigned long long)del8]);

    // Pre-allocate Metal objects on main calling thread.
    id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
    NSMutableArray<id<MTLBuffer>> *pool = [NSMutableArray arrayWithCapacity:64];
    NSMutableArray<id<MTLCommandQueue>> *qs = [NSMutableArray arrayWithCapacity:4];
    id<MTLComputePipelineState> pso = nil;
    @try {
        for (int i = 0; i < 4; ++i) {
            id<MTLCommandQueue> q = [dev newCommandQueue];
            if (q) [qs addObject:q];
        }
        for (int i = 0; i < 64; ++i) {
            id<MTLBuffer> b = [dev newBufferWithLength:0x4000 options:MTLResourceStorageModePrivate];
            if (b) [pool addObject:b];
        }
        NSString *src = @"#include <metal_stdlib>\nusing namespace metal;\n"
                         "kernel void k(device uint *b [[buffer(0)]], uint i [[thread_position_in_grid]]) { b[i] = b[i] + 1; }\n";
        NSError *err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
        if (lib) {
            id<MTLFunction> fn = [lib newFunctionWithName:@"k"];
            if (fn) pso = [dev newComputePipelineStateWithFunction:fn error:nil];
        }
    } @catch (NSException *e) {
        logLine([NSString stringWithFormat:@"Metal init exception: %@", e.reason]);
    }
    st.poolPtr = (__bridge_retained void *)[pool copy];
    st.queuesPtr = (__bridge_retained void *)[qs copy];
    st.psoPtr = (__bridge_retained void *)pso;
    logLine([NSString stringWithFormat:@"METAL pool=%lu queues=%lu pso=%d footMB=%llu",
             (unsigned long)pool.count, (unsigned long)qs.count, pso != nil, UATFootprintMB()]);

    // Sustained 26s pthread stress (no GCD starvation, no memory pause logic).
    uint64_t t0 = mach_absolute_time();
    atomic_store_explicit(&st.stop, 0, memory_order_relaxed);
    enum { NW = 14 };
    pthread_t th[NW];
    WorkerArg args[NW];
    int created = 0;
    for (int w = 0; w < NW; ++w) {
        args[w].st = &st;
        args[w].conn = st.conns[w % (st.nConns ? st.nConns : 1)];
        args[w].seed = (uint32_t)w + 1;
        args[w].role = (w < 4) ? 1 : (w < 8 ? 0 : 2);
        if (pthread_create(&th[w], NULL, UATWorkerMain, &args[w]) == 0) created++;
    }
    for (int tick = 0; tick < 5; ++tick) {
        usleep(5000 * 1000);
        logLine([NSString stringWithFormat:@"PROGRESS t=%.0fms footMB=%llu qC=%llu qD=%llu qF=%llu rC=%llu rD=%llu rF=%llu gpu=%llu",
                 UATNowMs(t0), UATFootprintMB(),
                 atomic_load(&st.qCreate), atomic_load(&st.qDel), atomic_load(&st.qFail),
                 atomic_load(&st.rCreate), atomic_load(&st.rDel), atomic_load(&st.rFail),
                 atomic_load(&st.gpuCommits)]);
    }
    usleep(1000 * 1000);
    atomic_store_explicit(&st.stop, 1, memory_order_relaxed);
    for (int w = 0; w < created; ++w) pthread_join(th[w], NULL);

    logLine([NSString stringWithFormat:@"DONE t=%.0fms qC=%llu qD=%llu qF=%llu rC=%llu rD=%llu rF=%llu gpu=%llu",
             UATNowMs(t0), atomic_load(&st.qCreate), atomic_load(&st.qDel), atomic_load(&st.qFail),
             atomic_load(&st.rCreate), atomic_load(&st.rDel), atomic_load(&st.rFail), atomic_load(&st.gpuCommits)]);

    if (svcClose) {
        for (int i = 0; i < st.nConns; ++i) svcClose(st.conns[i]);
        svcClose(ctrlConn);
    }
    if (st.poolPtr) { CFRelease(st.poolPtr); st.poolPtr = NULL; }
    if (st.queuesPtr) { CFRelease(st.queuesPtr); st.queuesPtr = NULL; }
    if (st.psoPtr) { CFRelease(st.psoPtr); st.psoPtr = NULL; }
    return 0;
}
