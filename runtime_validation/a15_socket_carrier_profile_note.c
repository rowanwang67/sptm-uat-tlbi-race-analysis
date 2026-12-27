// A15 iPhone14,7 iOS 27.0 (24A437) Socket-mbuf carrier profile entry for Terminus.
// Add to static const KRWSocketTarget kSocketTargets[] in sources/krw/krw.m
// (unslid static kernel addresses; KRWContext adds self.slide at use sites).
//
// Verification on exact 24A437 kernelcache:
// - pidHashDescriptor 0xfffffff00ad941f8: read in proc_find-like function
//   at 0xfffffff00a6aad5c (hash constants 0x7feb352d / 0x846ca68b, PID at link-0x40,
//   proc = link-0xa0, hash table = descriptor | 0xff000000000000, shift bits 48..55).
// - PAPT count/table 0xfffffff007c5f530 / 0xfffffff007c5f538 (enable byte 0x...528):
//   phystokv lookup at 0xfffffff00aa025f0; count loaded via ldr x8,[x8,#0x530]; ldr w8,[x8];
//   entries are 24 bytes (+0 physStart, +8 virtStart, +16 u32 pageCount).
// - socketDebug 0xfffffff00ad543b8: sysctl "socket_debug" registered in uipc_socket init
//   (sub at 0xfffffff00a75bf2c) and tested in sbappendstream (0xfffffff00a76c11c).
//
//   {"iphone14,7-24A437", 0xfffffff00ad941f8ULL,
//    0xfffffff007c5f530ULL, 0xfffffff007c5f538ULL,
//    0xfffffff00ad543b8ULL},
//
// Lifecycle warning (measured on device):
// Never let the hosting process exit or get killed in background while the carrier is armed.
// If the kernel closes fds during process exit before closeStableSocketCarrierWithError runs,
// soclose -> sbflush panics at uipc_socket2.c:1768 (cc != 0 / mbcnt == 0 / non-NULL links).
// Keep probe lifetime strictly foreground and close the carrier before returning.

static const unsigned long long kA15SocketPidHashDescriptor   = 0xfffffff00ad941f8ULL;
static const unsigned long long kA15SocketApertureCountPtr    = 0xfffffff007c5f530ULL;
static const unsigned long long kA15SocketApertureTablePtr    = 0xfffffff007c5f538ULL;
static const unsigned long long kA15SocketDebugFlagAddr       = 0xfffffff00ad543b8ULL;
