#!/usr/bin/env python3
"""
Self-contained verifier for the iOS 27.0 A15 SPTM UAT static model and UserClient permissions.
Requires only Python 3 stdlib (no IDA, no capstone).

Usage:
  python3 verify_uat_static_model.py \
    --sptm27 /path/to/24A437/sptm.macho \
    --sptmb3 /path/to/24B5099f/sptm.macho \
    --kernel27 /path/to/com.apple.kernel \
    --iogpu27 /path/to/IOGPUFamily \
    --out evidence_uat_static_model.json

The kernel/IOGPUFamily inputs are the extracted kext Mach-O binaries (not the whole kernelcache).
"""
import argparse, json, struct, sys

EXPECTED_UAT_NAMES = [
    'SPTM_UAT_ENDPOINT_INIT_STATE',
    'SPTM_UAT_ENDPOINT_DESTROY_STATE',
    'SPTM_UAT_ENDPOINT_MAP_TABLE',
    'SPTM_UAT_ENDPOINT_UNMAP_TABLE',
    'SPTM_UAT_ENDPOINT_MAP_BEGIN',
    'SPTM_UAT_ENDPOINT_MAP_CONTINUE',
    'SPTM_UAT_ENDPOINT_PREPARE_FW_UNMAP_BEGIN',
    'SPTM_UAT_ENDPOINT_PREPARE_FW_UNMAP_CONTINUE',
    'SPTM_UAT_ENDPOINT_UNMAP_BEGIN',
    'SPTM_UAT_ENDPOINT_UNMAP_CONTINUE',
    'SPTM_UAT_ENDPOINT_SET_CTX_ID',
    'SPTM_UAT_ENDPOINT_REMOVE_CTX_ID',
    'SPTM_UAT_ENDPOINT_GET_INFO',
    'SPTM_UAT_ENDPOINT_REVOKE_SAPT_MULTIPAGE',
]

UAT_FNS_27 = [
    0xfffffff0270aeed4, 0xfffffff0270aeb0c, 0xfffffff0270ae830, 0xfffffff0270ae534,
    0xfffffff0270ae210, 0xfffffff0270ada40, 0xfffffff0270ad8a4, 0xfffffff0270ad5a4,
    0xfffffff0270ad28c, 0xfffffff0270ac614, 0xfffffff0270ac298, 0xfffffff0270abc74,
    0xfffffff0270ab9e0, 0xfffffff0270f317c,
]
UAT_FNS_B3 = [
    0xfffffff0270af568, 0xfffffff0270af1a0, 0xfffffff0270aeec4, 0xfffffff0270aea24,
    0xfffffff0270ae700, 0xfffffff0270adf30, 0xfffffff0270add94, 0xfffffff0270ad8f0,
    0xfffffff0270ad5d8, 0xfffffff0270ac7b8, 0xfffffff0270ac43c, 0xfffffff0270abc74,
    0xfffffff0270ab9e0, 0xfffffff0270f3d60,
]
# Verified acquire_uat_state_object (0xfffffff0270be6dc) arguments: (expected_state, allowed_type_mask)
ACQUIRE_ARGS_27 = {
    0: (0, 5), 1: (2, 5), 2: (2, 15), 3: (2, 15), 4: (2, 15), 5: (3, 15),
    6: (2, 15), 7: (4, 15), 8: (2, 15), 9: (5, 15), 10: (2, 5), 11: (2, 5),
}
B3_LOCKED_UAT_EPS = [3, 7, 9, 11]
RETYPE_ENTRY_27 = (0xfffffff027022268, 0xfffffff0270e8d9c, 'SPTM_FUNCTIONID_RETYPE')
RETYPE_ENTRY_B3 = (0xfffffff027022278, 0xfffffff0270e96f8, 'SPTM_FUNCTIONID_RETYPE')

SELECTOR_BLOCKED_B = [21] + list(range(27, 35)) + list(range(36, 55))

class MachO:
    def __init__(self, path):
        self.path = path
        self.data = open(path, 'rb').read()
        assert self.data[:4] == b'\xcf\xfa\xed\xfe', f'{path}: not a 64-bit Mach-O (got {self.data[:4].hex()})'
        self.kbase = 0xfffffff007004000
        ncmd = struct.unpack_from('<I', self.data, 16)[0]
        off = 32; self.segs = []
        for _ in range(ncmd):
            cmd, cs = struct.unpack_from('<II', self.data, off)
            if cmd == 0x19:
                nm = self.data[off+8:off+24].split(b'\0')[0].decode()
                vm, vs, fo, fs = struct.unpack_from('<QQQQ', self.data, off+24)
                self.segs.append((nm, vm, vs, fo, fs))
            off += cs
        # text base for chained fixups = lowest __TEXT segment vmaddr
        self.text_vm = min(vm for n, vm, vs, fo, fs in self.segs if n == '__TEXT')

    def va2off(self, va):
        for n, vm, vs, fo, fs in self.segs:
            if vm <= va < vm + fs:
                return fo + (va - vm)
        return None

    def u32(self, va):
        o = self.va2off(va)
        return struct.unpack_from('<I', self.data, o)[0] if o is not None else None

    def rawq(self, va):
        o = self.va2off(va)
        return struct.unpack_from('<Q', self.data, o)[0] if o is not None else None

    def fixptr(self, va, kbase=None):
        q = self.rawq(va)
        if not q: return 0
        if kbase is not None:
            return kbase + (q & 0xffffffff)
        # SPTM __TEXT-linked fixup: tbase = __TEXT vmaddr (0xfffffff027004000)
        c = self.text_vm + (q & 0xffffffff)
        return c if self.va2off(c) is not None else q

    def cstr(self, va):
        o = self.va2off(va)
        if o is None: return None
        e = self.data.find(b'\0', o, o + 256)
        if e < 0: return None
        try:
            s = self.data[o:e].decode('ascii')
            return s if all(32 <= ord(c) < 127 for c in s) else None
        except Exception:
            return None


def decode_mov_const(words):
    # Given a list of u32 instruction words, emulate mov wN,#imm / movk wN,#imm (32-bit W form) and mov xN equivalents.
    reg = {}
    for w in words:
        if (w & 0x7f800000) == 0x52800000:  # MOVZ 32-bit
            rd = w & 31; imm = (w >> 5) & 0xffff; hw = (w >> 21) & 3
            reg[rd] = (imm << (16 * hw)) & 0xffffffff
        elif (w & 0x7f800000) == 0x72800000:  # MOVK 32-bit
            rd = w & 31; imm = (w >> 5) & 0xffff; hw = (w >> 21) & 3
            shift = 16 * hw
            cur = reg.get(rd, 0)
            reg[rd] = (cur & ~(0xffff << shift)) | (imm << shift)
        elif (w & 0x7f800000) == 0xd2800000:  # MOVZ 64-bit
            rd = w & 31; imm = (w >> 5) & 0xffff; hw = (w >> 21) & 3
            reg[rd] = (imm << (16 * hw)) & 0xffffffffffffffff
        elif (w & 0x7f800000) == 0xf2800000:  # MOVK 64-bit
            rd = w & 31; imm = (w >> 5) & 0xffff; hw = (w >> 21) & 3
            shift = 16 * hw
            cur = reg.get(rd, 0)
            reg[rd] = (cur & ~(0xffff << shift)) | (imm << shift)
        elif (w & 0xfc000000) == 0x94000000:
            # BL: registers x0..x18 are caller-clobbered; only reset w1/w2 tracking when target is acquire helper (handled by caller)
            pass
    return reg


def check_uat_table(m, expected_fns, label, checks):
    base = 0xfffffff02701c0d0
    got = []
    for i in range(14):
        va = base + i * 24
        fn = m.fixptr(va)
        flags = m.rawq(va + 8)
        np = m.fixptr(va + 16)
        nm = m.cstr(np)
        ok = (fn == expected_fns[i] and nm == EXPECTED_UAT_NAMES[i])
        got.append({'ep': i, 'entry_va': hex(va), 'fn': hex(fn), 'flags': flags, 'name': nm, 'ok': ok})
    all_ok = all(g['ok'] for g in got)
    checks.append((f'{label}: UAT table 14 entries {{fn@0,flags@8,name@16}} self-consistent', all_ok))
    return got


def check_acquire_args(m, label, checks):
    helper = 0xfffffff0270be6dc
    out = {}
    all_ok = True
    for ep, va in enumerate(UAT_FNS_27[:12]):
        # find first BL to helper within 0x100 bytes of function start
        found = None
        words = []
        for ea in range(va, va + 0x100, 4):
            w = m.u32(ea)
            words.append(w)
            if w is not None and (w & 0xfc000000) == 0x94000000:
                imm = w & 0x3ffffff
                if imm & (1 << 25): imm -= 1 << 26
                if ea + (imm << 2) == helper:
                    found = ea
                    break
        reg = decode_mov_const(words[:-1]) if found else {}
        w1, w2 = reg.get(1), reg.get(2)
        exp = (w1, w2) if ep in ACQUIRE_ARGS_27 else None
        ok = (exp == ACQUIRE_ARGS_27.get(ep))
        if not ok: all_ok = False
        out[str(ep)] = {'call_va': hex(found) if found else None, 'w1_expected': w1, 'w2_type_mask': w2,
                        'expected_pair': list(ACQUIRE_ARGS_27[ep]), 'ok': ok}
    # Exact instruction words at 0xfffffff0270be85c / +0x4 / +0xc:
    # ADD X8, X0, #0x1A (0x91006808) ; MOV W9, #1 (0x52800029) ; MOV X10, X19 (0xaa1303ea) ; CASAB/CASALB W10, W9, [X8] (0x08ea7d09)
    seq = [hex(m.u32(0xfffffff0270be85c)), hex(m.u32(0xfffffff0270be860)),
           hex(m.u32(0xfffffff0270be864)), hex(m.u32(0xfffffff0270be868))]
    cas_ok = (m.u32(0xfffffff0270be85c) == 0x91006808 and m.u32(0xfffffff0270be860) == 0x52800029
              and m.u32(0xfffffff0270be868) == 0x08ea7d09)
    checks.append((f'{label}: acquire_uat_state_object CAS current_state(expected->1) args verified for all 12 endpoints', all_ok and cas_ok))
    return {'args': out, 'cas_sequence': seq}


def verify(args):
    s27 = MachO(args.sptm27)
    sb3 = MachO(args.sptmb3)
    kr = MachO(args.kernel27)
    iog = MachO(args.iogpu27)

    checks = []
    table27 = check_uat_table(s27, UAT_FNS_27, '27.0', checks)
    tableb3 = check_uat_table(sb3, UAT_FNS_B3, 'b3', checks)

    # String marker checks across whole binary
    b3_verify_strings = (s27.data.count(b'dekker') == 0 and sb3.data.count(b'dekker') == 2
                         and s27.data.count(b'verify-gmmu-tlbis-at-sync') == 0
                         and sb3.data.count(b'verify-gmmu-tlbis-at-sync') == 2
                         and b'Failed to verify TLBI' not in s27.data and b'Failed to verify TLBI' in sb3.data)
    checks.append(('SPTM binary string markers: 27.0 has 0 dekker / 0 verify-gmmu-tlbis-at-sync; b3 has 2/2 and "Failed to verify TLBI"', b3_verify_strings))


    # Exact byte spans (next-function VA boundaries verified from IDA full disassembly, all start with PACIBSP = 0xd503237f)
    span_bounds = {
        'ep3_UNMAP_TABLE': (0xfffffff0270ae534, 0xfffffff0270ae830, 0xfffffff0270aea24, 0xfffffff0270aeec4, 420),
        'ep7_PREPARE_FW_UNMAP_CONTINUE': (0xfffffff0270ad5a4, 0xfffffff0270ad8a4, 0xfffffff0270ad8f0, 0xfffffff0270add94, 420),
        'ep9_UNMAP_CONTINUE': (0xfffffff0270ac614, 0xfffffff0270ac884, 0xfffffff0270ac7b8, 0xfffffff0270acbd0, 424),
        'ep11_REMOVE_CTX_ID': (0xfffffff0270abc74, 0xfffffff0270ac080, 0xfffffff0270abc74, 0xfffffff0270ac224, 420),
        'RETYPE': (0xfffffff0270e8d9c, 0xfffffff0270e9724, 0xfffffff0270e96f8, 0xfffffff0270ea31c, 668),
    }
    deltas = {}
    span_ok = True
    for lbl, (s27a, e27a, sb3a, eb3a, exp_delta) in span_bounds.items():
        len27 = e27a - s27a; lenb3 = eb3a - sb3a
        dlt = lenb3 - len27
        ok = (dlt == exp_delta and s27.u32(s27a) == 0xd503237f and s27.u32(e27a) == 0xd503237f
              and sb3.u32(sb3a) == 0xd503237f and sb3.u32(eb3a) == 0xd503237f)
        deltas[lbl] = {'va27': hex(s27a), 'len27_bytes': len27, 'vab3': hex(sb3a), 'lenb3_bytes': lenb3,
                       'delta_bytes': dlt, 'expected_delta_bytes': exp_delta, 'ok': ok}
        span_ok = span_ok and ok
    checks.append(('5 patched functions (UAT ep3/7/9/11 + RETYPE) exact byte-size increases (+420/+420/+424/+420/+668) and PACIBSP boundaries', span_ok))

    # Verify RETYPE non-UAT table entries (fn@0, flags@8, name@16 layout at verified entry start)
    re27_ok = False; reb3_ok = False
    eva, efn, ename = RETYPE_ENTRY_27
    if s27.fixptr(eva) == efn and s27.cstr(s27.fixptr(eva+16)) == ename:
        re27_ok = True
    eva, efn, ename = RETYPE_ENTRY_B3
    if sb3.fixptr(eva) == efn and sb3.cstr(sb3.fixptr(eva+16)) == ename:
        reb3_ok = True
    checks.append(('RETYPE dispatch entries (27.0 0xe8d9c -> b3 0xe96f8) verified with exact SPTM_FUNCTIONID_RETYPE name', re27_ok and reb3_ok))

    # Verify acquire args
    acq = check_acquire_args(s27, '27.0', checks)

    # Verify XNU GENTER table 7 stubs and GENTER machine word 0x00201420
    stubs = {}
    stub_ok = True
    for ep in (6, 7, 10, 11):
        stub = 0xfffffff00aa04f74 + ep * 0x40
        o = kr.va2off(stub)
        w_mov = kr.u32(stub + 0x10); w_movk = kr.u32(stub + 0x14); w_gent = kr.u32(stub + 0x24)
        ok = (o is not None and w_mov == (0xd2800010 | (ep << 5)) and w_movk == 0xf2c000f0 and w_gent == 0x00201420)
        stubs[str(ep)] = {'stub_va': hex(stub), 'mov_x16': hex(w_mov or 0), 'movk_x16': hex(w_movk or 0), 'at_plus_24': hex(w_gent or 0), 'ok': ok}
        stub_ok = stub_ok and ok
    checks.append(('XNU 27.0 UAT GENTER table-7 stubs ep6/7/10/11 have x16=(7<<32)|ep and GENTER 0x00201420 at stub+0x24', stub_ok))

    # Verify IOGPUDeviceUserClient selector tables A and B and externalMethod constants
    kb = 0xfffffff007004000
    def iog_fp(va):
        q = iog.rawq(va)
        return kb + (q & 0xffffffff) if q else 0
    tab_a = [iog_fp(0xfffffff007fdcbb0 + i*24) for i in range(56)]
    tab_b = [iog_fp(0xfffffff007fdd0f0 + i*24) for i in range(56)]
    blocked_b_actual = [i for i, fn in enumerate(tab_b) if fn == 0xfffffff00990cc38]
    sel_ok = (blocked_b_actual == SELECTOR_BLOCKED_B
              and tab_a[6] == 0xfffffff00990add4
              and tab_a[7] == 0xfffffff00990b0d8
              and tab_a[8] == 0xfffffff00990b16c
              and tab_a[25] == 0xfffffff00990b4fc
              and all(tab_b[s] == tab_a[s] for s in (6, 7, 8, 25)))
    checks.append(('IOGPUDeviceUserClient tables A/B exact 24B layout: B blocks only 21,27-34,36-54 and keeps 6/7/8/25', sel_ok))

    # Verify gpu-restricted entitlement strings present in IOGPUFamily binary and newUserClient type constants
    ent_ok = (b'com.apple.private.gpu-restricted\x00' in iog.data and b'com.apple.developer.gpu-restricted\x00' in iog.data)
    # Check IOGPU::newUserClient at 0xfffffff009937110 contains cmp w9,#0x21 and cmp w9,#1
    words_nuc = [iog.u32(0xfffffff009937110 + k*4) for k in range(80)]
    has_cmp33 = any(w is not None and (w & 0xffe0fc1f) in (0x7100841f, 0x71007c1f) or (w is not None and (w & 0x7f00001f) == 0x71000000 and ((w >> 10) & 0xfff) == 0x21 and (w & 31) == 31) for w in words_nuc)
    checks.append(('IOGPUFamily contains gpu-restricted entitlements and newUserClient cmp clientType 33', ent_ok and has_cmp33))

    evidence = {
        'uat_table_27_0': table27,
        'uat_table_b3': tableb3,
        'b3_locked_uat_endpoints': B3_LOCKED_UAT_EPS,
        'b3_also_locked_non_uat_function': 'SPTM_FUNCTIONID_RETYPE (0xfffffff0270e8d9c -> 0xfffffff0270e96f8)',
        'function_size_deltas': deltas,
        'acquire_uat_state_object_args': acq,
        'xnu_genter_stubs': stubs,
        'iogpu_selectors_blocked_in_table_b': blocked_b_actual,
        'iogpu_selectors_kept_in_table_b_for_6_7_8_25': {s: hex(tab_b[s]) for s in (6, 7, 8, 25)},
    }
    failed = [name for name, ok in checks if not ok]
    evidence['checks'] = [{'name': n, 'pass': bool(ok)} for n, ok in checks]
    evidence['summary'] = {'total': len(checks), 'passed': len(checks) - len(failed), 'failed': failed}
    if args.out:
        with open(args.out, 'w') as f:
            json.dump(evidence, f, indent=2)
    for n, ok in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {n}")
    print(f"\nResult: {evidence['summary']['passed']}/{evidence['summary']['total']} passed")
    return 1 if failed else 0

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--sptm27', required=True)
    p.add_argument('--sptmb3', required=True)
    p.add_argument('--kernel27', required=True)
    p.add_argument('--iogpu27', required=True)
    p.add_argument('--out', default=None)
    sys.exit(verify(p.parse_args()))
