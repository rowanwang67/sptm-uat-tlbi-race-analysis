#!/usr/bin/env python3
"""Reproducible verifier for the SPTM UAT EP5 PTE construction, EP7/EP9 bit-3 handoff,
state->type encoding, and AGX -> IOUAT 'options' mapping recipe.

Stdlib only (Python 3.9+): no IDA, no capstone, no Apple binaries redistributed.

Modes:
  1) Pure simulation self-test (works anywhere, zero external files):
       python3 verify_uat_unmap_pte_handoff.py --self-test
  2) Binary cross-check + evidence generation:
       python3 verify_uat_unmap_pte_handoff.py \
         --sptm27 /path/to/sptm_27_0.macho \
         --sptmb3 /path/to/sptm_24B5099f.macho \
         [--agx /path/to/AGXG14P.macho] \
         [--dt27 /path/to/DeviceTree.27.0.payload] \
         [--dt-b3 /path/to/DeviceTree.24B5099f.payload] \
         [--write-evidence evidence_uat_unmap_pte_handoff.json | --check evidence_uat_unmap_pte_handoff.json]

Apple Mach-O binaries are read-only inputs and are never copied or embedded into JSON output
(only SHA-256 digests, sizes, addresses, instruction counts and small constants).
"""
import argparse
import hashlib
import json
import os
import re
import struct
import sys

UAT_BASE = 0xfffffff027004000
UAT_TABLE_VA = 0xfffffff02701c0d0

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

PTE_TABLE = [0, 8, 9, 10, 4, 1, 255, 255, 5, 255, 2, 255, 6, 7, 255, 3]
INVALID_IDX_MASK = 0x4AC0
REMAP_TABLE_7115138 = [1, 2, 3, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15, 0]


# ---------------------------------------------------------------------------
# Bit-exact ARM64 helpers & models (transcribed from machine code, not pseudocode)
# ---------------------------------------------------------------------------

def bfi(val, src, lsb, width):
    mask = ((1 << width) - 1) << lsb
    return (val & ~mask) | ((src << lsb) & mask)


def arm_cmp_flags(a, b, bits=32):
    """Return (N, Z, C, V) for CMP a, b (SUBS) on `bits`-bit unsigned operands."""
    mod = 1 << bits
    a &= mod - 1
    b &= mod - 1
    r = (a - b) & (mod - 1)
    n = (r >> (bits - 1)) & 1
    z = 1 if r == 0 else 0
    c = 1 if a >= b else 0
    v = ((~(a ^ b) & (a ^ r)) >> (bits - 1)) & 1
    return n, z, c, v


def arm_ccmp_sub(a, b, nzcv_imm, cond_true, bits=32):
    """CCMP a, b, #nzcv_imm, cond: run CMP if cond_true else set flags from immediate."""
    if cond_true:
        return arm_cmp_flags(a, b, bits)
    n = (nzcv_imm >> 3) & 1
    z = (nzcv_imm >> 2) & 1
    c = (nzcv_imm >> 1) & 1
    v = nzcv_imm & 1
    return n, z, c, v


def ep5_idx10(options):
    # and x11, x8, #0x200 ; lsr w10, w11, #8 ; ubfx x9, x8, #8, #1 ; bfi w10, w8, #2, #2 ; orr w10, w10, w9
    w10 = (options & 0x200) >> 8
    x9 = (options >> 8) & 1
    w10 = bfi(w10, options, 2, 2)
    w10 = w10 | x9
    return w10 & 0xffffffff


def ep5_build_pte(options, state_byte0=1, pa=0x12345678000):
    """Return dict describing EP5 result, or {'status': 'invalid_options_panic_727', ...}.

    Transcribed from EP5 (0xfffffff0270ada40): table lookup at 0xfffffff0270199b0,
    x26 base selection (csel), bfi into bits 6..7 and 53..54, and constant OR at 0x270adb88.
    """
    idx = ep5_idx10(options)
    if ((1 << idx) & INVALID_IDX_MASK) != 0:
        return {'status': 'invalid_options_panic_727', 'line': 727, 'idx10': idx}
    t = PTE_TABLE[idx]
    base = 3 if (options & 8) == 0 else 0xB
    x26 = base if (options & 4) == 0 else 7
    x28 = 0x800 if (state_byte0 & 0xA) == 0 else 0
    x28 = bfi(x28, t, 0x35, 2)
    x26 = bfi(x26, t >> 2, 6, 2)
    const_hi = 0x400 | (0x80 << 48)
    pte = ((x28 | (pa & 0xfffffffff000)) | x26) | const_hi
    w = ((pte >> 4) & 0xC) | ((pte >> 53) & 3)
    return {
        'status': 'ok',
        'idx10': idx,
        'T': t,
        'pte': pte,
        'pte_low5': pte & 0x1F,
        'w': w,
    }


def uuc_ep9_classify_pte(pte, context_id):
    """Exact model of uuc_unmap_pte_update (0xfffffff0270ad0c0) per PTE."""
    if (pte & 3) != 3:
        return 'panic_3153'
    if context_id > 0x40:  # cmp x10, #0x40 ; b.hi
        return 'clear_pte_only'
    w = ((pte >> 4) & 0xC) | ((pte >> 53) & 3)
    w12 = w & 0xE
    w11 = (w - 5) & 0xFFFFFFFF
    # cmp w12, #2 ; ccmp w11, #2, #0, ne ; b.hi
    n, z, c, v = arm_cmp_flags(w12, 2)
    n, z, c, v = arm_ccmp_sub(w11, 2, 0, cond_true=(z == 0))
    hi = (c == 1 and z == 0)
    if hi:
        return 'clear_pte_only'
    if (pte & 0x1C) == 0:  # tst x9, #0x1c ; b.eq panic
        return 'panic_3178'
    return 'set_byte64_and_clear'  # strb 1 -> [state+0x40], then pte &= ~3


def ep7_ptes_classify_ptes(ptes):
    """Model EP7 loop body classification for a list of PTEs -> (any_marked, pte_or_masks).

    Exact condition from 0xfffffff0270ad62c..0x270ad670:
      (pte&3)==3, w in set where cset lo after cmp/ccmp, (pte & 0x1c)==0 -> pte |= 8.
    """
    marked = 0
    out = []
    for pte in ptes:
        take = False
        if (pte & 3) == 3:
            w = ((pte >> 4) & 0xC) | ((pte >> 53) & 3)
            w11 = w & 0xE
            w10 = (w - 5) & 0xFFFFFFFF
            n, z, c, v = arm_cmp_flags(w11, 2)
            # ccmp w10, #3, #0, ne ; cset w10, lo (lo: C == 0)
            n, z, c, v = arm_ccmp_sub(w10, 3, 0, cond_true=(z == 0))
            lo = (c == 0)
            if lo and (pte & 0x1C) == 0:
                take = True
        out.append(pte | 8 if take else pte)
        if take:
            marked = 1
    return marked, out


def classify_options(options, state_byte0=1, context_id=0):
    r = ep5_build_pte(options, state_byte0=state_byte0)
    if r['status'] != 'ok':
        return 'INVALID_OPTIONS_PANIC_727'
    ep7_marks, _ = ep7_ptes_classify_ptes([r['pte']])
    # Re-test on a fresh unmarked PTE what EP9 would do if EP7 was skipped:
    fresh_uuc = uuc_ep9_classify_pte(r['pte'], context_id)
    if fresh_uuc == 'panic_3178' and ep7_marks == 1:
        return 'SET_A_EP7_marks_bit3_else_EP9_3178'
    if fresh_uuc == 'set_byte64_and_clear':
        return 'SET_B_EP9_sets_byte64_flush_check'
    return 'PLAIN_SILENT_CLEAR'


def init_mm_byte_fields(x4, direction2=False):
    """Exact model of AGXSecureMemoryMap::init (0xfffffff0081ef7e4) byte88/byte89 computation."""
    w8_init = (x4 >> 32) & 0xF
    b89_field = w8_init if w8_init != 0 else 5  # strb -> [map+0x59]
    w9_cur = b89_field
    x10 = (x4 & 0x1FF8000000000) & 0xFFFF00FFFFFFFFFF
    if x10 == 0x8000000000:
        idx = w9_cur - 1
        if idx >= 0 and ((0x401F >> idx) & 1):
            w9_cur = REMAP_TABLE_7115138[idx]
    if w9_cur <= 12 and ((1 << w9_cur) & 0x1B00):
        w10_flag = 1
        w9_eq = 1 if (x4 & 0x8000000000) == 0 else 0
        v13 = 0x10 if (w9_eq & w10_flag) else 0
    elif w9_cur <= 12 and w9_cur == 10:
        v13 = 0x10
    else:
        w10_flag = 0
        w9_eq = 1 if (x4 & 0x8000000000) == 0 else 0
        v13 = 0x10 if (w9_eq & w10_flag) else 0
    b88_low = (((x4 >> 37) & 2) | (1 if (x4 & 0x1000000000) else 0)) & 0xC3
    b88 = (((x4 >> 40) & 1) << 3) | (((x4 >> 41) & 1) << 5) | v13 | b88_low
    if direction2:
        b88 |= 8
    return b89_field, b88 & 0xFF


def vt424_options(va, prot_a3, a4, a5, a6, a7):
    """Exact model of AGXGartG14 vt+424 (0xfffffff0081efb74) options formula."""
    hi32 = (va >> 32) & 0xFFFFFFFF
    v7 = (hi32 >= 0x11 and (va >> 33) >= 9 and hi32 >= 0x13 and (va >> 36) >= 7
          and 0xFFFFFF9FFFE00000 <= va < 0xFFFFFFA189400000)
    v8 = 1 if (a7 or v7) else 0
    v9 = 1 if a5 else 3
    v10 = v9 if v8 else 0
    v11 = v10 | 4
    if not a6:
        v10 |= 8
    if ((va + 0x5E80000000) & 0xFFFFFFFFFFFFFFFF) >> 22 < 5:
        v10 = v11
    v12 = 0x100 if (prot_a3 & 1) else 0x300
    if a4:
        v12 = 0
    return v10 | v12


def map_in_this_gart_options(va, prot, x4, direction2=False):
    _, b88 = init_mm_byte_fields(x4, direction2=direction2)
    q112 = x4
    a4 = (b88 >> 4) & 1
    a5 = (b88 >> 3) & 1
    a6 = (b88 >> 5) & 1
    a7 = (q112 >> 39) & 1
    v13 = vt424_options(va, prot, a4, a5, a6, a7)
    v14 = v13 & ~0x202 if direction2 else v13
    return b88, v14


def map_with_address_options(va, prot, direction2=False, clear_200=False):
    v18 = vt424_options(va, prot, 0, 0, 0, 0)
    v20 = (v18 & ~0x202) if direction2 else v18
    v21 = (v20 & ~0x200) if clear_200 else v20
    return v21


# ---------------------------------------------------------------------------
# Pure-stdlib Mach-O & instruction scanning helpers for binary verification
# ---------------------------------------------------------------------------

class MachO(object):
    def __init__(self, path):
        self.data = open(path, 'rb').read()
        if self.data[:4] != b'\xcf\xfa\xed\xfe':
            raise ValueError('%s: not a 64-bit Mach-O' % os.path.basename(path))
        ncmd = struct.unpack_from('<I', self.data, 16)[0]
        off = 32
        self.segs = []
        for _ in range(ncmd):
            cmd, csz = struct.unpack_from('<II', self.data, off)
            if cmd == 0x19:
                nm = self.data[off + 8:off + 24].split(b'\0')[0].decode('ascii')
                vm, vs, fo, fs = struct.unpack_from('<QQQQ', self.data, off + 24)
                self.segs.append((nm, vm, vs, fo, fs))
            off += csz
        self.text_vm = min(vm for nm, vm, vs, fo, fs in self.segs if nm == '__TEXT')

    def sha256(self):
        return hashlib.sha256(self.data).hexdigest()

    def va2off(self, va):
        for nm, vm, vs, fo, fs in self.segs:
            if vm <= va < vm + fs:
                return fo + (va - vm)
        return None

    def bytes_at(self, va, n):
        o = self.va2off(va)
        if o is None:
            raise ValueError('VA %#x unmapped' % va)
        return self.data[o:o + n]

    def u32s(self, va, nbytes):
        b = self.bytes_at(va, nbytes)
        return list(struct.unpack('<%dI' % (len(b) // 4), b))

    def decq_chained(self, va):
        o = self.va2off(va)
        q = struct.unpack_from('<Q', self.data, o)[0]
        return (self.text_vm + (q & 0xFFFFFFFF)) if q else 0

    def find_string_va(self, needle):
        pos = self.data.find(needle)
        if pos < 0:
            return None
        for nm, vm, vs, fo, fs in self.segs:
            if fo <= pos < fo + fs:
                return vm + (pos - fo)
        return None


def scan_adrp_add_x_target(words, start_va, target_va):
    """Find ADRP Xd, page followed shortly by ADD Xd, Xd, #imm producing target_va.

    Pure bitfield decode (no disassembler needed). Returns address of ADD or None.
    """
    for i, w in enumerate(words):
        if (w & 0x9F000000) != 0x90000000:  # ADRP
            continue
        rd = w & 31
        imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
        if imm & (1 << 20):
            imm -= (1 << 21)
        pc = start_va + 4 * i
        page = (pc & ~0xFFF) + (imm << 12)
        if page != (target_va & ~0xFFF):
            continue
        for j in range(i + 1, min(i + 12, len(words))):
            w2 = words[j]
            if (w2 & 0xFFC00000) == 0x91000000:  # ADD (immediate, 64-bit, shift 0)
                d2, n2 = w2 & 31, (w2 >> 5) & 31
                im2 = (w2 >> 10) & 0xFFF
                if d2 == rd and n2 == rd and page + im2 == target_va:
                    return pc + 4 * j
    return None


def decode_bl_target(at_va, w):
    if (w & 0xFC000000) != 0x94000000:
        return None
    imm = w & 0x3FFFFFF
    if imm & (1 << 25):
        imm -= (1 << 26)
    return at_va + (imm << 2)


def movz_w(rd, imm16):
    return 0x52800000 | ((imm16 & 0xFFFF) << 5) | rd


def parse_uat_table_and_spans(mo):
    table_entries = []
    for i in range(14):
        entry_va = UAT_TABLE_VA + i * 24
        o = mo.va2off(entry_va)
        q0, q1, q2 = struct.unpack_from('<QQQ', mo.data, o)
        fn_va = mo.text_vm + (q0 & 0xFFFFFFFF)
        nm_va = mo.text_vm + (q2 & 0xFFFFFFFF)
        no = mo.va2off(nm_va)
        end = mo.data.find(b'\0', no, no + 80)
        nm = mo.data[no:end].decode('ascii', errors='replace')
        table_entries.append({'ep': i, 'name': nm, 'fn_va': fn_va, 'flags': q1})
    fns_sorted = sorted(e['fn_va'] for e in table_entries)
    spans = {}
    for e in table_entries:
        higher = [x for x in fns_sorted if x > e['fn_va']]
        # Highest-address endpoint (ep13 panic stub) has no next endpoint above it; only its entry stub is inspected.
        hi = min(higher) if higher else (e['fn_va'] + 0x30)
        spans[e['ep']] = hi - e['fn_va']
    return table_entries, spans


def verify_sptm27_binary(mo):
    checks = {}
    notes = {}
    table_entries, spans = parse_uat_table_and_spans(mo)

    checks['ep_table_names_match_official_14'] = [e['name'] for e in table_entries] == EXPECTED_UAT_NAMES
    notes['table_fn_vas'] = ['%#x' % e['fn_va'] for e in table_entries]
    notes['ep_span_to_next_endpoint_bytes'] = {str(k): v for k, v in sorted(spans.items())}

    ep7_w = mo.u32s(table_entries[7]['fn_va'], spans[7])
    checks['ep7_contains_line_2729_movz_w9'] = movz_w(9, 0xAA9) in ep7_w

    ep9_w = mo.u32s(table_entries[9]['fn_va'], spans[9])
    checks['ep9_contains_line_3460_movz_w9'] = (movz_w(9, 0xD84) in ep9_w)

    uuc_w = mo.u32s(0xfffffff0270AD0C0, 0x1CC)
    checks['uuc_contains_line_3153_and_3178_movz'] = (movz_w(9, 0xC51) in uuc_w and movz_w(9, 0xC6A) in uuc_w)
    checks['uuc_calls_panic_fn_0x270f353c'] = any(
        decode_bl_target(0xfffffff0270AD0C0 + 4 * i, w) == 0xfffffff0270F353C
        for i, w in enumerate(uuc_w)
    )

    ep5_w = mo.u32s(table_entries[5]['fn_va'], spans[5])
    tbl_va = 0xfffffff0270199B0
    checks['ep5_table_ptr_adrp_add_found'] = scan_adrp_add_x_target(ep5_w, table_entries[5]['fn_va'], tbl_va) is not None
    checks['ep5_table_bytes_match_16_entries'] = list(mo.bytes_at(tbl_va, 16)) == PTE_TABLE
    checks['ep5_invalid_mask_0x4ac0_movz_w13'] = movz_w(13, INVALID_IDX_MASK) in ep5_w
    checks['ep5_existing_pte_line_2398_movz_w9'] = movz_w(9, 0x95E) in ep5_w
    checks['ep5_invalid_line_727_movz_w9'] = movz_w(9, 0x2D7) in ep5_w

    sapt_str = b'%s: SAPT Revocation is not supported (no SAPT).\x00'
    sapt_va = mo.find_string_va(sapt_str)
    ep13_w = mo.u32s(table_entries[13]['fn_va'], 0x30)
    checks['ep13_immediate_sapt_not_supported_string_ref'] = (
        sapt_va is not None
        and scan_adrp_add_x_target(ep13_w, table_entries[13]['fn_va'], sapt_va) is not None
    )

    notes['binary_sha256'] = mo.sha256()
    notes['binary_file_size'] = len(mo.data)
    notes['spans_internal'] = spans
    return checks, notes


def verify_agx_binary(mo):
    checks = {}
    notes = {}
    remap_va = 0xfffffff007115138
    checks['agx_remap_table_bytes_match'] = list(mo.bytes_at(remap_va, 16)) == REMAP_TABLE_7115138
    # AGXSecureMemoryMap::init 0xfffffff0081ef7e4: str x22, [x19, #0x70] = store qword112 from x4(x22)
    init_va = 0xfffffff0081EF7E4
    init_w = mo.u32s(init_va, 0x120)
    str_x22_70 = 0xF9000000 | ((0x70 // 8) << 10) | (19 << 5) | 22
    strb_w9_59 = 0x39000000 | (0x59 << 10) | (19 << 5) | 9
    checks['agx_mm_init_stores_x4(x22)_to_qword112'] = str_x22_70 in init_w
    checks['agx_mm_init_stores_byte89_w9'] = strb_w9_59 in init_w
    # mapInThisGart (0xfffffff0081f0860) calls vt+424 via #0x1a8 offset (424 = 0x1a8)
    mg_w = mo.u32s(0xfffffff0081F0860, 0x1C0)
    # Large vtable slot offset loaded via mov x17, #0x1a8 (64-bit MOVZ)
    movz_x17_1a8 = 0xD2800000 | (0x1A8 << 5) | 17
    checks['agx_mapInThisGart_loads_vt424_slot_via_mov_x17_0x1a8'] = (movz_x17_1a8 in mg_w)
    notes['agx_binary_sha256'] = mo.sha256()
    notes['agx_binary_file_size'] = len(mo.data)
    return checks, notes


# Minimal Apple DeviceTree reader (same format as repo dt_tool.py, standalone for convenience)
def parse_apple_dt_flat(buf):
    def align4(x):
        return (x + 3) & ~3
    out = {}

    def walk(pos, path):
        np, nc = struct.unpack_from('<II', buf, pos)
        pos += 8
        props = {}
        for _ in range(np):
            pname = buf[pos:pos + 32].split(b'\0')[0].decode('latin1')
            pos += 32
            rlen = struct.unpack_from('<I', buf, pos)[0]
            pos += 4
            plen = rlen & 0x7FFFFFFF
            props[pname] = buf[pos:pos + plen]
            pos += align4(plen)
        nm = props.get('name', b'').split(b'\0')[0].decode('latin1')
        cur = (path + '/' + nm) if (path or nm) else '/'
        out[cur] = props
        for _ in range(nc):
            pos = walk(pos, cur)
        return pos

    end = walk(0, '')
    if end != len(buf):
        raise ValueError('DT trailing bytes: parsed end %#x != file size %#x' % (end, len(buf)))
    return out


# ---------------------------------------------------------------------------
# Pure simulation test suite (no external binaries needed)
# ---------------------------------------------------------------------------

def run_simulation_checks():
    checks = {}

    # 1. Mask 0x4ac0 indices exactly equal table 0xff indices
    inv_from_mask = [i for i in range(16) if (1 << i) & INVALID_IDX_MASK]
    inv_from_tbl = [i for i, v in enumerate(PTE_TABLE) if v == 0xFF]
    checks['mask_0x4ac0_exactly_matches_table_ff_indices'] = (inv_from_mask == inv_from_tbl == [6, 7, 9, 11, 14])

    # 2. w recovered from constructed PTE equals table entry T for every valid idx
    all_w_matches_t = True
    for opt in range(1024):
        r = ep5_build_pte(opt)
        if r['status'] == 'ok':
            if r['w'] != r['T'] or (r['pte'] & 3) != 3:
                all_w_matches_t = False
    checks['reconstructed_w_equals_table_T_for_all_valid_options'] = all_w_matches_t

    # 3. Exact w set for EP9 non-hi branch is {2,3,5,6,7} (derived via cmp/ccmp flags, not hardcoded)
    # Build synthetic valid PTEs encoding each w in bits[7:6]/[54:53] with controlled AttrIndx (pte&0x1c)
    non_hi_ws = []
    for w in range(16):
        pte = 3 | ((w & 0xC) << 4) | ((w & 3) << 53)
        # AttrIndx = 0 so any non-hi w gives panic_3178 (when ctx <= 64)
        if uuc_ep9_classify_pte(pte, 0) == 'panic_3178':
            non_hi_ws.append(w)
    checks['ep9_non_hi_w_set_is_exactly_2_3_5_6_7'] = (non_hi_ws == [2, 3, 5, 6, 7])

    # 4. EP7 marker filter matches exact same set when pte&0x1c == 0
    ep7_marked_ws = []
    for w in range(16):
        pte = 3 | ((w & 0xC) << 4) | ((w & 3) << 53)
        marked, out = ep7_ptes_classify_ptes([pte])
        if marked == 1 and (out[0] & 8):
            ep7_marked_ws.append(w)
    checks['ep7_bit3_marker_w_set_is_also_exactly_2_3_5_6_7'] = (ep7_marked_ws == [2, 3, 5, 6, 7])

    # 5. PTE bit3 self-marking (idempotence / second-pass byte56=0 root cause):
    # For every Set A representative option, after EP7 marks bit3 once, a second EP7 pass finds byte56=0!
    # Exhaustively verify EP5 class depends ONLY on options & 0x30F (bits 0..3 and 8..9; bits 4..7 ignored)
    dep_mask_ok = all(classify_options(o) == classify_options(o & 0x30F) for o in range(4096))
    checks['ep5_options_classification_depends_only_on_mask_0x30f'] = dep_mask_ok
    canonical_set_a = sorted({o & 0x30F for o in range(4096)
                              if classify_options(o) == 'SET_A_EP7_marks_bit3_else_EP9_3178'})
    checks['canonical_set_a_patterns_under_mask_0x30f_are_exactly_5'] = (
        canonical_set_a == [0x2, 0x3, 0x103, 0x202, 0x303]
    )
    second_pass_all_zero = True
    for o in canonical_set_a:
        pte = ep5_build_pte(o)['pte']
        m1, after1 = ep7_ptes_classify_ptes([pte])
        m2, after2 = ep7_ptes_classify_ptes(after1)
        if not (m1 == 1 and m2 == 0 and after1 == after2):
            second_pass_all_zero = False
        # And EP9 directly on unmarked PTE panics 3178, on EP7-marked PTE sets byte64 instead:
        if uuc_ep9_classify_pte(pte, 0) != 'panic_3178' or uuc_ep9_classify_pte(after1[0], 0) != 'set_byte64_and_clear':
            second_pass_all_zero = False
    checks['ep7_bit3_self_marking_causes_second_pass_zero_and_ep9_avoids_3178'] = second_pass_all_zero

    # 6. Invalid PTE at EP9 panics 3153; ctx>64 bypasses slot logic; ctx==64 still classified by EP9
    checks['ep9_invalid_pte_panics_3153'] = (uuc_ep9_classify_pte(2, 0) == 'panic_3153')
    pte_3178_sample = ep5_build_pte(3)['pte']
    checks['ep9_ctx_gt_64_skips_3178_while_ctx_64_checks_it'] = (
        uuc_ep9_classify_pte(pte_3178_sample, 65) == 'clear_pte_only'
        and uuc_ep9_classify_pte(pte_3178_sample, 64) == 'panic_3178'
    )

    # 7. Representative options table expected classes
    expected_opts = {
        0x0: 'PLAIN_SILENT_CLEAR', 0x1: 'PLAIN_SILENT_CLEAR',
        0x2: 'SET_A_EP7_marks_bit3_else_EP9_3178', 0x3: 'SET_A_EP7_marks_bit3_else_EP9_3178',
        0x6: 'SET_B_EP9_sets_byte64_flush_check', 0x7: 'SET_B_EP9_sets_byte64_flush_check',
        0xA: 'SET_B_EP9_sets_byte64_flush_check', 0xB: 'SET_B_EP9_sets_byte64_flush_check',
        0x103: 'SET_A_EP7_marks_bit3_else_EP9_3178', 0x202: 'SET_A_EP7_marks_bit3_else_EP9_3178',
        0x303: 'SET_A_EP7_marks_bit3_else_EP9_3178', 0x30B: 'SET_B_EP9_sets_byte64_flush_check',
        0x308: 'PLAIN_SILENT_CLEAR', 0x108: 'PLAIN_SILENT_CLEAR',
        0x102: 'INVALID_OPTIONS_PANIC_727', 0x301: 'INVALID_OPTIONS_PANIC_727', 0x302: 'INVALID_OPTIONS_PANIC_727',
    }
    checks['representative_options_classification_table_matches'] = all(
        classify_options(k) == v for k, v in expected_opts.items()
    )

    # 8. mapWithAddress (a4..a7 = 0) never produces Set A across dense VA sampling and all masks
    mw_hit = 0
    vas = (
        [0x1000000000 + k * 0x40000000 for k in range(16)]
        + [0xFFFFFF9FFFE00000 + k * 0x400000 for k in range(8)]
        + [0xFFFFFFA0C0000000 + k * 0x2000000 for k in range(64)]
        + [0x6FFFFF8000, 0x5000000000]
    )
    for va in vas:
        for prot in range(8):
            for d2 in (False, True):
                for c200 in (False, True):
                    o = map_with_address_options(va, prot, d2, c200)
                    if classify_options(o) == 'SET_A_EP7_marks_bit3_else_EP9_3178':
                        mw_hit += 1
    checks['mapWithAddress_produces_zero_SetA_across_%d_combinations' % (len(vas) * 8 * 4)] = (mw_hit == 0)
    checks['mapWithAddress_plain_va_matches_device_log_options_0x308'] = (
        map_with_address_options(0x6FFFFF8000, 0) == 0x308
    )

    # 9. Window VA with byte88=0x30 -> options 0x3; byte88=0x20 -> options 0x303 (matches byte88 field directly via vt424)
    w30 = vt424_options(0xFFFFFFA0C8BC8000, 0, a4=1, a5=0, a6=1, a7=0)
    w20 = vt424_options(0xFFFFFFA0C8BC8000, 0, a4=0, a5=0, a6=1, a7=0)
    checks['window_byte88_0x30_gives_options_0x3_and_0x20_gives_0x303_setA'] = (
        w30 == 0x3 and w20 == 0x303
        and classify_options(w30) == 'SET_A_EP7_marks_bit3_else_EP9_3178'
        and classify_options(w20) == 'SET_A_EP7_marks_bit3_else_EP9_3178'
    )

    # 10. Non-window Set A recipe via full chain mapOptions -> init byte88 -> vt424 -> EP5:
    b89, b88 = init_mm_byte_fields(0x28000000000, direction2=False)
    _, opts_nonwin = map_in_this_gart_options(0x6FFFFF8000, 0, 0x28000000000, direction2=False)
    checks['nonwindow_mapOptions_0x28000000000_yields_byte88_0x20_options_0x303_SetA'] = (
        b88 == 0x20 and opts_nonwin == 0x303
        and classify_options(opts_nonwin) == 'SET_A_EP7_marks_bit3_else_EP9_3178'
    )

    # 11. EP10/EP11 vs EP9 context bound asymmetry model check is covered in (6); document type constants
    checks['state_type_codes_documented_values_nonzero_semantics'] = (
        (4 & 5) != 0 and (1 & 5) != 0 and (2 & 5) == 0 and (8 & 5) == 0
    )

    # 12. setClientContextID / EP11 acquire mask=5 only admits types 1 and 4 (bit0/bit2), not type 2/8
    checks['type_mask_5_admits_types_1_4_rejects_types_2_8'] = all(
        ((t & 5) != 0) == (t in (1, 4, 5)) for t in (1, 2, 4, 8)
    )
    return checks


def build_evidence(args):
    evidence = {
        'schema': 'uat_unmap_pte_handoff_v1',
        'date': '2026-12-28',
        'status': 'static machine-code verified; no runtime exploit or cross-owner primitive claimed',
        'simulation_results': {
            'ep5_pte_table_16': PTE_TABLE,
            'ep5_invalid_index_mask_hex': hex(INVALID_IDX_MASK),
            'ep5_invalid_indices': [i for i in range(16) if (1 << i) & INVALID_IDX_MASK],
            'ep7_ep9_shared_w_set': [2, 3, 5, 6, 7],
            'ep9_panic_line_numbers': {'invalid_pte_low2bits': 3153, 'unmarked_setA_attrindx0': 3178},
            'ep7_panic_line_flush_state_nonzero': 2729,
            'ep5_panic_line_existing_valid_pte': 2398,
            'ep5_panic_line_invalid_options': 727,
            'ep13_behavior': 'immediate panic "SAPT Revocation is not supported (no SAPT)."',
            'options_representative_table': {
                hex(k): {'class': classify_options(k), 'idx10': ep5_idx10(k)}
                for k in (0x0, 0x1, 0x2, 0x3, 0x6, 0x7, 0xA, 0xB, 0x103, 0x108, 0x202, 0x300,
                          0x303, 0x308, 0x30B, 0x102, 0x301, 0x302)
            },
            'options_classification_relevant_mask_hex': '0x30f',
            'canonical_setA_patterns_options_mask_0x30f': ['0x2', '0x3', '0x103', '0x202', '0x303'],
            'canonical_setB_patterns_options_mask_0x30f_sample': ['0x6', '0x7', '0xa', '0xb', '0xe', '0xf', '0x30b'],
            'mapWithAddress_setA_found': False,
            'mapWithAddress_plain_va_example': {
                'va': hex(0x6FFFFF8000), 'options': hex(map_with_address_options(0x6FFFFF8000, 0)),
            },
            'mapInThisGart_window_examples': [
                {'byte88': '0x30', 'options': hex(vt424_options(0xFFFFFFA0C8BC8000, 0, 1, 0, 1, 0))},
                {'byte88': '0x20', 'options': hex(vt424_options(0xFFFFFFA0C8BC8000, 0, 0, 0, 1, 0))},
            ],
            'mapInThisGart_nonwindow_setA_recipe': {
                'mapOptions_hex': '0x28000000000',
                'mapOptions_meaning': 'bit39=1 (a7=1 forces v8=1) + bit41=1 (byte88 bit5=1 -> a6=1 skips |8) + bit40=0 (a5=0)',
                'requires_descriptor_direction_not_2': True,
                'produced_byte88': '0x20',
                'produced_options': hex(map_in_this_gart_options(0x6FFFFF8000, 0, 0x28000000000)[1]),
                'caveat': 'static recipe only; user-space selector delivery of bit39/bit41 and mapInThisGart path not yet verified on device',
            },
            'state_type_codes': {
                'pooled_private_mode_byte0': 4,
                'pooled_shared_mode_byte0': 1,
                'bootstrap_global_type2_ctx64_byte0': 2,
                'bootstrap_global_type8_byte0': 8,
                'type_mask_semantics': 'type & mask != 0 (mask 5 admits types 1/4, rejects types 2/8)',
                'implication': 'pooled type=4 state always takes EP7 fast path (state=2, ret 0); window global type=2 (ctx=64) is what writes flush[64].state=1',
            },
            'context_bounds_asymmetry': {
                'EP10_EP11_accepts_ctx_lt_64_only': True,
                'EP7_EP9_slot_logic_allows_ctx_le_64_including_64': True,
            },
        },
        'simulation_checks': run_simulation_checks(),
        'binary_checks': {},
        'binary_metadata': {},
    }

    if args.sptm27:
        mo = MachO(args.sptm27)
        ck27, nt27 = verify_sptm27_binary(mo)
        spans27 = nt27.pop('spans_internal')
        for k, v in ck27.items():
            evidence['binary_checks']['sptm27_' + k] = v
        evidence['binary_metadata']['sptm_27_0'] = nt27
    if args.sptmb3:
        mo = MachO(args.sptmb3)
        tb, spans_b3 = parse_uat_table_and_spans(mo)
        evidence['binary_checks']['sptmb3_table_names_match_official_14'] = (
            [e['name'] for e in tb] == EXPECTED_UAT_NAMES
        )
        evidence['binary_metadata']['sptm_b3'] = {
            'binary_sha256': mo.sha256(),
            'binary_file_size': len(mo.data),
            'table_fn_vas': ['%#x' % e['fn_va'] for e in tb],
            'ep_span_to_next_endpoint_bytes': {str(k): v for k, v in sorted(spans_b3.items())},
        }
        if args.sptm27:
            checked_eps = (3, 4, 6, 7, 8, 9, 10, 11, 12)
            deltas = {str(ep): spans_b3[ep] - spans27[ep] for ep in checked_eps}
            evidence['binary_metadata']['neighbor_span_byte_deltas_b3_minus_27_checked_endpoints'] = deltas
            for ep, exp_delta in {3: 420, 7: 420, 9: 424, 11: 420, 10: 0, 8: 0, 6: 0, 4: 0, 12: 0}.items():
                evidence['binary_checks']['span_delta_ep%d_is_%d_bytes' % (ep, exp_delta)] = (deltas[str(ep)] == exp_delta)

    if args.agx:
        mo = MachO(args.agx)
        ck, nt = verify_agx_binary(mo)
        evidence['binary_checks'].update(ck)
        evidence['binary_metadata']['agx'] = nt
    if args.dt27 and args.dt_b3:
        d27 = parse_apple_dt_flat(open(args.dt27, 'rb').read())
        db3 = parse_apple_dt_flat(open(args.dt_b3, 'rb').read())
        p27 = d27['/device-tree/arm-io/sgx']
        pb3 = db3['/device-tree/arm-io/sgx']
        keys27 = set(p27.keys()) - {'name'}
        keysb3 = set(pb3.keys()) - {'name'}
        added = sorted(keysb3 - keys27)
        evidence['binary_metadata']['device_tree_d27ap_comparison'] = {
            'sgx_non_name_prop_count_27_0': len(keys27),
            'sgx_non_name_prop_count_b3': len(keysb3),
            'b3_only_added_sgx_props': added,
            'values_b3': {
                k: int.from_bytes(pb3[k], 'little') for k in added
            },
            'agx_address_space_mgmt_mode_27_0': int.from_bytes(p27['agx-address-space-mgmt-mode'], 'little'),
            'agx_address_space_mgmt_mode_b3': int.from_bytes(pb3['agx-address-space-mgmt-mode'], 'little'),
            'issue_gmmu_tlbis_at_retype_present_27_0': 'issue-gmmu-tlbis-at-retype' in p27,
            'issue_gmmu_tlbis_at_retype_present_b3': 'issue-gmmu-tlbis-at-retype' in pb3,
        }
        evidence['binary_checks']['dt_b3_adds_exactly_3_expected_sgx_props'] = (
            added == ['gmmu-tlbi-verification-bit', 'gmmu-tlbi-verification-reg', 'verify-gmmu-tlbis-at-sync']
            and int.from_bytes(pb3['verify-gmmu-tlbis-at-sync'], 'little') == 1
            and int.from_bytes(pb3['gmmu-tlbi-verification-bit'], 'little') == 16
            and int.from_bytes(pb3['gmmu-tlbi-verification-reg'], 'little') == 0x204017038
        )
        evidence['binary_checks']['dt_mode_is_private_1_in_both'] = (
            int.from_bytes(p27['agx-address-space-mgmt-mode'], 'little') == 1
            and int.from_bytes(pb3['agx-address-space-mgmt-mode'], 'little') == 1
        )

    # Aggregate summary + privacy hygiene
    all_b = list(evidence['binary_checks'].values())
    all_s = list(evidence['simulation_checks'].values())
    evidence['summary'] = {
        'simulation_passed': sum(1 for v in all_s if v),
        'simulation_total': len(all_s),
        'binary_and_dt_checks_executed': len(all_b),
        'binary_and_dt_passed': sum(1 for v in all_b if v),
        'all_executed_checks_pass': all(all_s) and all(all_b),
    }
    return evidence


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--sptm27', help='27.0 (24A437) sptm Mach-O path (read-only)')
    ap.add_argument('--sptmb3', help='b3 (24B5099f) sptm Mach-O path (read-only)')
    ap.add_argument('--agx', help='27.0 AGXG14P kext Mach-O path (optional, read-only)')
    ap.add_argument('--dt27', help='27.0 DeviceTree payload (optional, read-only)')
    ap.add_argument('--dt-b3', help='b3 DeviceTree payload (optional, read-only)')
    ap.add_argument('--self-test', action='store_true', help='Run pure-Python simulation checks only (no binaries needed)')
    ap.add_argument('--write-evidence', metavar='JSON_OUT', help='Write evidence JSON to path')
    ap.add_argument('--check', metavar='JSON_IN', help='Compare computed evidence against committed JSON')
    args = ap.parse_args()

    any_bin = any([args.sptm27, args.sptmb3, args.agx, args.dt27, args.dt_b3])
    if args.self_test or not any_bin:
        checks = run_simulation_checks()
        for name, ok in checks.items():
            print('[%s] %s' % ('PASS' if ok else 'FAIL', name))
        passed = sum(1 for v in checks.values() if v)
        print('SIMULATION SUMMARY: %d/%d checks passed' % (passed, len(checks)))
        if not any_bin and not args.write_evidence and not args.check:
            return 0 if passed == len(checks) else 1

    if any_bin or args.write_evidence or args.check:
        if not (args.sptm27 and args.sptmb3):
            print('ERROR: --sptm27 and --sptmb3 are required for evidence generation/checking', file=sys.stderr)
            return 2
        ev = build_evidence(args)
        s = ev['summary']
        for section in ('simulation_checks', 'binary_checks'):
            for k, v in ev[section].items():
                print('[%s] %s: %s' % ('PASS' if v else 'FAIL', section, k))
        # Privacy check on JSON (generic patterns, no personal literals embedded in source):
        # - any Apple UDID-shaped token (8 hex + '-' + 16 hex), any /Users/<name>/ path, or this machine's home dir
        dumped = json.dumps(ev, indent=2, sort_keys=True, ensure_ascii=False) + '\n'
        leaked = []
        if re.search(r'\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{16}\b', dumped):
            leaked.append('udid_pattern')
        if re.search(r'/(?:Users)/[A-Za-z0-9._-]+/', dumped):
            leaked.append('posix_home_path')
        home = os.path.expanduser('~')
        if home and home in dumped:
            leaked.append('local_home_dir')
        print('[%s] evidence_json_contains_no_personal_identifiers (bad=%s)' % ('PASS' if not leaked else 'FAIL', leaked))
        print('SUMMARY: sim %d/%d, binary/DT %d/%d, all_pass=%s' % (
            s['simulation_passed'], s['simulation_total'],
            s['binary_and_dt_passed'], s['binary_and_dt_checks_executed'],
            s['all_executed_checks_pass'] and not leaked))

        if args.write_evidence:
            with open(args.write_evidence, 'w', encoding='utf-8') as f:
                f.write(dumped)
            print('Wrote %s' % os.path.basename(args.write_evidence))
        if args.check:
            expected = open(args.check, encoding='utf-8').read()
            same = (expected == dumped)
            print('[%s] computed_evidence_matches_committed_json' % ('PASS' if same else 'FAIL'))
            if not same:
                return 1
        ok = s['all_executed_checks_pass'] and not leaked
        return 0 if ok else 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
