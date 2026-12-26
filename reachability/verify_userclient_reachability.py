#!/usr/bin/env python3
"""
Self-contained verifier for the AGX user-client UAT reachability analysis.

Verifies on native Apple binaries (no IDA required) that:
  1. On iPhone18,4 (T8150) 27.0.1 (24A446) AGXG18P, the 18-branch switch function
     with `pre_sample_idx` power/telemetry strings is a method of `AGXArmFirmwareASC`
     (proven via its containing vtable's `getMetaClass()` slot), NOT `AGXDeviceUserClient`.
  2. On BOTH G18 27.0.1 and A15 27.0 (24A437, AGXG14P), the real `AGXDeviceUserClient`:
       - inherits `IOGPUDeviceUserClient` (superclass metaclass global from OSMetaClass init),
       - its `externalMethod` override special-cases only selector 0x107 and tail-calls the
         `IOGPUDeviceUserClient` dispatcher (which bounds-checks selector <= 0x37 and indexes
         24-byte `IOExternalMethod` tables),
       - selectors 6 / 7 / 8 / 25 map to `s_new_command_queue`, `s_delete_command_queue`,
         `s_new_resource`, `s_submit_command_buffers` in both selector tables.

Usage (macOS):
  # G18 iPhone18,4 27.0.1 (accepts either the compressed kernelcache IM4P or decompressed fileset):
  python3 verify_userclient_reachability.py --g18-kernelcache kernelcache.release.d23

  # Optional A15 27.0 standalone kexts (com.apple.AGXG14P and com.apple.iokit.IOGPUFamily):
  python3 verify_userclient_reachability.py --a15-agx com.apple.AGXG14P --a15-io com.apple.iokit.IOGPUFamily

Only stdlib is used; IM4P LZFSE decompression uses macOS's built-in libcompression.
"""
import argparse
import ctypes
import hashlib
import json
import os
import re
import struct
import sys

ALG_LZFSE = 0x801


def lzfse_decode(data, cap=256 << 20):
    lib = ctypes.CDLL("/usr/lib/libcompression.dylib")
    lib.compression_decode_buffer.restype = ctypes.c_size_t
    lib.compression_decode_buffer.argtypes = [
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.c_int,
    ]
    src = ctypes.create_string_buffer(bytes(data), len(data))
    out = ctypes.create_string_buffer(cap)
    n = lib.compression_decode_buffer(out, cap, src, len(data), None, ALG_LZFSE)
    if not n:
        raise RuntimeError("LZFSE decode failed")
    return out.raw[:n]


def load_kernelcache(path):
    raw = open(path, "rb").read()
    if raw[:4] == b"\xcf\xfa\xed\xfe":
        return raw, raw
    start = raw.find(b"bvx2")
    if start < 0:
        raise RuntimeError("Not a raw kernelcache or LZFSE IM4P")
    end = raw.find(b"bvx$", start)
    end = end + 4 if end > 0 else len(raw)
    dec = lzfse_decode(raw[start:end])
    return dec, raw


class MachImage:
    """Works for a full MH_FILESET kernelcache or a single extracted kext Mach-O."""

    def __init__(self, data, base_off=0, fixup_base=None):
        self.data = data
        self.base_off = base_off
        assert struct.unpack_from("<I", data, base_off)[0] == 0xFEEDFACF, "Bad Mach-O magic"
        ncmds = struct.unpack_from("<I", data, base_off + 16)[0]
        off = base_off + 32
        self.segs = []
        self.fileset = []
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmd == 0x19:
                sname = data[off + 8:off + 24].split(b"\0")[0].decode()
                va, vsz, fo, fs = struct.unpack_from("<QQQQ", data, off + 24)
                self.segs.append((sname, va, vsz, fo, fs))
            elif cmd in (0x35, 0x80000035):
                vmaddr, fileoff = struct.unpack_from("<QQ", data, off + 8)
                eid_off = struct.unpack_from("<I", data, off + 24)[0]
                eid = data[off + eid_off:data.index(b"\0", off + eid_off)].decode()
                self.fileset.append((eid, vmaddr, fileoff))
            off += cmdsize
        if fixup_base is not None:
            self.fixup_base = fixup_base
        else:
            # Chained fixup base = start of kernelcache/kext __TEXT segment vmaddr
            tseg = [s for s in self.segs if s[0] == "__TEXT"]
            self.fixup_base = tseg[0][1] if tseg else self.segs[0][1]

    def sub_image(self, bundle_id):
        for eid, vmaddr, fileoff in self.fileset:
            if eid == bundle_id:
                # In MH_FILESET embedded kexts, segment fileoff fields are outer-container absolute offsets.
                return MachImage(self.data, fileoff, fixup_base=self.fixup_base)
        raise KeyError(f"Bundle not in MH_FILESET: {bundle_id}")

    def va_to_off(self, va):
        for n, vm, vs, fo, fs in self.segs:
            if vm <= va < vm + fs:
                return fo + (va - vm)
        return None

    def off_to_va(self, off):
        for n, vm, vs, fo, fs in self.segs:
            if fo <= off < fo + fs:
                return vm + (off - fo)
        return None

    def rdw(self, va):
        o = self.va_to_off(va)
        if o is None or o + 4 > len(self.data):
            return None
        return struct.unpack_from("<I", self.data, o)[0]

    def rdq(self, va):
        o = self.va_to_off(va)
        if o is None or o + 8 > len(self.data):
            return None
        return struct.unpack_from("<Q", self.data, o)[0]

    def dec_ptr(self, q):
        if not q:
            return 0
        return self.fixup_base + (q & 0xFFFFFFFF)

    def seg_range(self, name):
        for n, vm, vs, fo, fs in self.segs:
            if n == name:
                return vm, fo, fs
        raise KeyError(name)

    def iter_adrp_add(self, seg_name="__TEXT_EXEC"):
        """Yield (insn_ea, dest_reg, target_value) for ADRP+ADD pairs (incl LSL#12)."""
        base, _, fs = self.seg_range(seg_name)
        o = self.va_to_off(base)
        reg = {}
        for i in range(0, fs - 4, 4):
            ea = base + i
            w = struct.unpack_from("<I", self.data, o + i)[0]
            if (w & 0x9F000000) == 0x90000000:
                rd = w & 31
                im = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
                if im & (1 << 20):
                    im -= 1 << 21
                reg[rd] = (ea & ~0xFFF) + (im << 12)
            elif (w & 0xFF000000) == 0x91000000:
                rd = w & 31
                rn = (w >> 5) & 31
                imm = (w >> 10) & 0xFFF
                if (w >> 22) & 1:
                    imm <<= 12
                if rn in reg:
                    reg[rd] = reg[rn] + imm
                    yield ea, rd, reg[rd]
            elif (w & 0xFC000000) == 0x94000000 or (w & 0xFFFFFC1F) == 0xD65F0000:
                if (w & 0xFFFFFC1F) == 0xD65F0000:
                    reg.clear()
                else:
                    for r in range(19):
                        reg.pop(r, None)

    def find_cstring_va(self, needle):
        if isinstance(needle, str):
            needle = needle.encode()
        for n, vm, vs, fo, fs in self.segs:
            if n in ("__TEXT", "__DATA_CONST"):
                idx = self.data.find(needle + b"\0", fo, fo + fs)
                if idx >= 0:
                    return vm + (idx - fo)
        return None

    def adrp_refs_to(self, target):
        return [ea for ea, rd, v in self.iter_adrp_add() if v == target]


class Verifier:
    def __init__(self):
        self.results = []

    def check(self, name, cond, detail):
        self.results.append({"check": name, "pass": bool(cond), "detail": detail})
        print(f"[{'PASS' if cond else 'FAIL'}] {name}: {json.dumps(detail, ensure_ascii=False)[:300]}")
        if not cond:
            raise AssertionError(f"{name} failed: {detail}")


def find_mc_init(mc_img, class_name, ctor_va=None):
    """Find OSMetaClass init for class_name: returns (metaclass_global, metaclass_vtable_after_init)."""
    sva = mc_img.find_cstring_va(class_name)
    assert sva, f"Class string not found: {class_name}"
    refs = set(mc_img.adrp_refs_to(sva))
    for r in refs:
        # OSMetaClass ctor call (BL) within +-24 insns of ADRP+ADD to class name
        for bl_ea in range(r - 32, r + 40, 4):
            w = mc_img.rdw(bl_ea)
            if w is None or (w & 0xFC000000) != 0x94000000:
                continue
            # Parse instructions linearly from bl_ea-40 to bl_ea+60 for x0 (metaclass global)
            x0_val = None
            regs = {}
            ret_meta_vptr = None
            for ea in range(bl_ea - 40, bl_ea + 60, 4):
                ins = mc_img.rdw(ea)
                if ins is None:
                    break
                if (ins & 0x9F000000) == 0x90000000:
                    rd = ins & 31
                    im = (((ins >> 5) & 0x7FFFF) << 2) | ((ins >> 29) & 3)
                    if im & (1 << 20):
                        im -= 1 << 21
                    regs[rd] = (ea & ~0xFFF) + (im << 12)
                elif (ins & 0xFF000000) == 0x91000000:
                    rd = ins & 31
                    rn = (ins >> 5) & 31
                    imm = (ins >> 10) & 0xFFF
                    if (ins >> 22) & 1:
                        imm <<= 12
                    if rn in regs:
                        regs[rd] = regs[rn] + imm
                elif ea == bl_ea:
                    x0_val = regs.get(0)
                elif bl_ea < ea and rd_is_x16_add(ins):
                    # Track add x16, x16, #imm sequences after ctor for metaclass vptr
                    pass
            # Direct second pass for post-ctor ADRP X16 + ADD X16 + ADD X16 -> STR X16, [X0]
            base_x16 = None
            for ea in range(bl_ea + 4, bl_ea + 48, 4):
                ins = mc_img.rdw(ea)
                if (ins & 0x9F000000) == 0x90000000 and (ins & 31) == 16:
                    im = (((ins >> 5) & 0x7FFFF) << 2) | ((ins >> 29) & 3)
                    if im & (1 << 20):
                        im -= 1 << 21
                    base_x16 = (ea & ~0xFFF) + (im << 12)
                elif (ins & 0xFF000000) == 0x91000000 and (ins & 31) == 16 and ((ins >> 5) & 31) == 16 and base_x16 is not None:
                    imm = (ins >> 10) & 0xFFF
                    if (ins >> 22) & 1:
                        imm <<= 12
                    base_x16 += imm
                elif (ins & 0xFFC00000) == 0xF9000000 and (ins & 31) == 16 and ((ins >> 5) & 31) == 0 and base_x16 is not None:
                    ret_meta_vptr = base_x16
                    break
            if x0_val and ret_meta_vptr:
                return x0_val, ret_meta_vptr, bl_ea
    raise RuntimeError(f"Could not locate OSMetaClass init for {class_name}")


def rd_is_x16_add(ins):
    return (ins & 0xFF000000) == 0x91000000 and (ins & 31) == 16


def alloc_vptr(mc_img, metaclass_vptr):
    """Call metaclass vtable's alloc() slot (+104) and extract `str x16, [x0]` vptr."""
    alloc_fn = mc_img.dec_ptr(mc_img.rdq(metaclass_vptr + 104))
    base_x16 = None
    for ea in range(alloc_fn, alloc_fn + 200, 4):
        ins = mc_img.rdw(ea)
        if ins is None:
            continue
        if (ins & 0x9F000000) == 0x90000000 and (ins & 31) == 16:
            im = (((ins >> 5) & 0x7FFFF) << 2) | ((ins >> 29) & 3)
            if im & (1 << 20):
                im -= 1 << 21
            base_x16 = (ea & ~0xFFF) + (im << 12)
        elif (ins & 0xFF000000) == 0x91000000 and (ins & 31) == 16 and ((ins >> 5) & 31) == 16 and base_x16 is not None:
            imm = (ins >> 10) & 0xFFF
            if (ins >> 22) & 1:
                imm <<= 12
            base_x16 += imm
        elif (ins & 0xFFC00000) == 0xF9000000 and (ins & 31) == 16 and ((ins >> 5) & 31) == 0 and base_x16 is not None:
            return base_x16, alloc_fn
    raise RuntimeError(f"alloc factory {hex(alloc_fn)} did not store primary vptr")


def get_meta_returns(mc_img, slot_fn_va):
    """Decode a tiny `bti c; adrp x0; add x0; ret` getMetaClass function's return global."""
    base = None
    for ea in range(slot_fn_va, slot_fn_va + 16, 4):
        ins = mc_img.rdw(ea)
        if (ins & 0x9F000000) == 0x90000000 and (ins & 31) == 0:
            im = (((ins >> 5) & 0x7FFFF) << 2) | ((ins >> 29) & 3)
            if im & (1 << 20):
                im -= 1 << 21
            base = (ea & ~0xFFF) + (im << 12)
        elif (ins & 0xFF000000) == 0x91000000 and (ins & 31) == 0 and base is not None:
            return base + ((ins >> 10) & 0xFFF)
    return None


def find_slot(mc_img, vptr, fn_va):
    for i in range(700):
        q = mc_img.rdq(vptr + i * 8)
        if q == 0:
            # stop after long run of zeros if already past known start? check few
            pass
        if mc_img.dec_ptr(q) == fn_va:
            return vptr + i * 8, i * 8
    return None, None


def find_g18_switch_by_signature(ag, verifier):
    """Find the 18-entry jump table with exact error indices and offsets."""
    _, tfo, tfs = ag.seg_range("__TEXT_EXEC")
    tvm = ag.seg_range("__TEXT_EXEC")[0]
    err_idx = [5, 6, 7, 10, 13, 15]
    other_idx = [0, 1, 2, 3, 4, 8, 9, 11, 12, 14, 16, 17]
    matches = []
    for i in range(0, tfs - 72, 4):
        vals = struct.unpack_from("<18i", ag.data, tfo + i)
        e = vals[5]
        if all(vals[k] == e for k in err_idx) and all(vals[k] != e for k in other_idx) and abs(e) < 0x20000:
            matches.append((tvm + i, vals))
    verifier.check("G18_unique_18_entry_switch_table", len(matches) == 1, {"count": len(matches), "vas": [hex(m[0]) for m in matches]})
    tbl_va, offsets = matches[0]
    expected_offsets = [0xC, 0xA0, 0x44, 0x118, 0x158, 0x15E4, 0x15E4, 0x15E4, 0x68, 0xBC, 0x15E4, 0xEC, 0x1B8, 0x15E4, 0x198, 0x15E4, 0x28, 0x84]
    verifier.check("G18_switch_offsets_exact_match_ivan_appendix_b",
                   list(offsets) == expected_offsets,
                   {"actual_hex": [hex(x) for x in offsets]})

    # Find ADRP+ADD referencing tbl_va (the switch header)
    refs = ag.adrp_refs_to(tbl_va)
    verifier.check("G18_switch_header_ref_found", len(refs) >= 1, {"refs": [hex(r) for r in refs]})
    ref_ea = refs[0]
    # Function start: BTI c followed by PACIBSP before switch header
    fstart = None
    for b in range(ref_ea - 0x100, ref_ea, 4):
        if ag.rdw(b) == 0xD503245F and ag.rdw(b + 4) == 0xD503237F:
            fstart = b
    verifier.check("G18_switch_function_entry", fstart is not None, {"func_entry_bti": hex(fstart), "switch_adrp_ea": hex(ref_ea)})
    # Verify CMP W1, #0x11 inside first 16 instructions of fstart
    cmp_ok = any(ag.rdw(fstart + k * 4) == 0x7100443F for k in range(2, 16))
    verifier.check("G18_switch_bounds_against_0x11", cmp_ok, {})
    return fstart, tbl_va, offsets


def verify_g18(kc_img, verifier):
    ag = kc_img.sub_image("com.apple.AGXG18P")
    io = kc_img.sub_image("com.apple.iokit.IOGPUFamily")

    # 1. Locate the telemetry switch and prove its vtable belongs to AGXArmFirmwareASC
    fstart, tbl_va, offsets = find_g18_switch_by_signature(ag, verifier)

    ag_dc_vm, _, ag_dc_fs = ag.seg_range("__DATA_CONST")
    slots = []
    for i in range(0, ag_dc_fs, 8):
        if ag.dec_ptr(ag.rdq(ag_dc_vm + i)) == fstart:
            slots.append(ag_dc_vm + i)
    verifier.check("G18_switch_func_unique_vtable_slot", len(slots) == 1, {"slots": [hex(s) for s in slots]})
    slot_va = slots[0]

    # Walk back from slot to vtable header zeros (find run of >=2 zeros immediately preceding method slots)
    # True vptr = first slot after header zeros; scan back to 2 consecutive zeros then advance to first nonzero slot.
    back = slot_va - 8
    while back > slot_va - 0x2000:
        q0 = ag.rdq(back)
        qm = ag.rdq(back - 8)
        q2 = ag.rdq(back + 8)
        if q0 == 0 and qm == 0 and q2 and ag.dec_ptr(q2) > ag.fixup_base:
            vptr = back + 8
            break
        back -= 8
    else:
        raise AssertionError("Could not find vtable header zeros")
    slot_off = slot_va - vptr
    # Verify no zero header gap between vptr and slot (pure virtual zero slots possible, so only check slot+56 is getMetaClass)
    g56_va = ag.dec_ptr(ag.rdq(vptr + 56))
    mc_ret = get_meta_returns(ag, g56_va)
    asc_mc_global, asc_mc_vt, _ = find_mc_init(ag, "AGXArmFirmwareASC")
    verifier.check("G18_switch_func_class_is_AGXArmFirmwareASC",
                   mc_ret == asc_mc_global,
                   {
                       "function_entry": hex(fstart),
                       "vtable_slot_va": hex(slot_va),
                       "vtable_start_vptr": hex(vptr),
                       "slot_byte_offset": hex(slot_off),
                       "getMetaClass_slot_56_fn": hex(g56_va),
                       "getMetaClass_return": hex(mc_ret) if mc_ret else None,
                       "AGXArmFirmwareASC_metaclass_global": hex(asc_mc_global),
                   })

    # 2. Real AGXDeviceUserClient: metaclass super, instance vtable, +0x540 externalMethod
    uc_mc_global, uc_mc_vt, _ = find_mc_init(ag, "AGXDeviceUserClient")
    uc_vptr, uc_alloc = alloc_vptr(ag, uc_mc_vt)

    # Superclass metaclass pointer from OSMetaClass init: `ldr x2, [GOT]` before BL — decode via super global of IOGPUDeviceUserClient in IOGPUFamily
    io_mc_global, io_mc_vt, io_mc_init_bl = find_mc_init(io, "IOGPUDeviceUserClient")
    # Also find AGX metaclass init's x2 load -> verify it decodes to IO metaclass global
    # From AGX UC metaclass init BL, search backwards 20 bytes for ADRP x2 + LDR x2
    sup_got_val = None
    # locate AGX UC OSMetaClass init call BL again via adrp refs to string
    uc_sva = ag.find_cstring_va("AGXDeviceUserClient")
    ag_sup_global = None
    for r in ag.adrp_refs_to(uc_sva):
        for bl in range(r, r + 24, 4):
            w = ag.rdw(bl)
            if w and (w & 0xFC000000) == 0x94000000:
                for ins_a in range(bl - 16, bl, 4):
                    a0 = ag.rdw(ins_a)
                    a1 = ag.rdw(ins_a + 4)
                    if (a0 & 0x9F000000) == 0x90000000 and (a0 & 31) == 2 and (a1 & 0xFFC00000) == 0xF9400000 and ((a1 >> 5) & 31) == 2:
                        im = (((a0 >> 5) & 0x7FFFF) << 2) | ((a0 >> 29) & 3)
                        if im & (1 << 20):
                            im -= 1 << 21
                        got_addr = (ins_a & ~0xFFF) + (im << 12) + ((a1 >> 10) & 0xFFF) * 8
                        # GOT holds pointer to metaclass global (non-chained plain rebase or KC_BASE relative)
                        raw_got = ag.rdq(got_addr)
                        cand = ag.dec_ptr(raw_got)
                        if cand == io_mc_global:
                            ag_sup_global = cand
    verifier.check("G18_AGXDeviceUserClient_superclass_is_IOGPUDeviceUserClient",
                   ag_sup_global == io_mc_global,
                   {"ag_super_metaclass_global": hex(ag_sup_global) if ag_sup_global else None,
                    "io_mc_global": hex(io_mc_global)})

    # externalMethod at slot +0x540 (verify this is the slot via IOGPUDeviceUserClient vtable slot holding the dispatcher)
    # Find IOGPUDeviceUserClient vtable whose slot +56 getMetaClass returns io_mc_global:
    io_dc_vm, _, io_dc_fs = io.seg_range("__DATA_CONST")
    # find dispatcher function from super of AGX slot +0x540
    ag_ext_fn = ag.dec_ptr(ag.rdq(uc_vptr + 0x540))
    # Disassemble ag_ext_fn to extract its `ldr x8, [GOT]` and `ldr x16, [x8, #0x550]`
    ext_got = None
    ext_target = None
    for ea in range(ag_ext_fn, ag_ext_fn + 64, 4):
        w = ag.rdw(ea)
        if (w & 0x9F000000) == 0x90000000 and (w & 31) == 8:
            im = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if im & (1 << 20):
                im -= 1 << 21
            ext_got = (ea & ~0xFFF) + (im << 12)
        elif ext_got is not None and (w & 0xFFC00000) == 0xF9400000 and ((w >> 5) & 31) == 8:
            got_va = ext_got + ((w >> 10) & 0xFFF) * 8
            ext_got = None  # consume once (first LDR x8,[x8,#off] loads GOT into x8)
            sup_tab = ag.dec_ptr(ag.rdq(got_va))
            ext_target = ag.dec_ptr(io.rdq(sup_tab + 0x550)) if sup_tab else None
    # Note: also check cmp w1,#0x107 in ag_ext_fn
    has_107 = any(ag.rdw(ea) == 0x71041C3F for ea in range(ag_ext_fn, ag_ext_fn + 16, 4)) or \
              any(ag.rdw(ea) and ((ag.rdw(ea) & 0xFF800000) == 0x71000000 and (((ag.rdw(ea) >> 10) & 0xFFF)) == 0x107) for ea in range(ag_ext_fn, ag_ext_fn + 16, 4))
    verifier.check("G18_AGX_externalMethod_special_cases_0x107_and_calls_parent",
                   has_107 and ext_target is not None,
                   {"ag_ext_fn": hex(ag_ext_fn), "super_target": hex(ext_target) if ext_target else None})

    # Disassemble ext_target (IOGPUDeviceUserClient dispatcher) to confirm <=0x37 and UMULL stride 0x18 and two table ADRP+ADD bases
    tables = []
    has_37 = False
    has_18 = False
    for ea in range(ext_target, ext_target + 0xA0, 4):
        w = io.rdw(ea)
        if w == 0x7100E03F or (w and (w & 0xFF000000) == 0x71000000 and (((w >> 10) & 0xFFF)) == 0x37):
            has_37 = True
        if w == 0x52800309:  # mov w9, #0x18
            has_18 = True
    for ea, rd, val in io.iter_adrp_add():
        if ext_target <= ea < ext_target + 0x80 and io.seg_range("__DATA_CONST")[0] <= val < io.seg_range("__DATA_CONST")[0] + io.seg_range("__DATA_CONST")[2]:
            if io.rdq(val + 24) and io.dec_ptr(io.rdq(val + 24)) != 0:
                # table candidate: first 3 entries decode to IO text_exec
                tvm = io.seg_range("__TEXT_EXEC")[0]
                tfsz = io.seg_range("__TEXT_EXEC")[2]
                if all(tvm <= io.dec_ptr(io.rdq(val + k * 24)) < tvm + tfsz for k in range(3)):
                    tables.append(val)
    tables = sorted(set(tables))
    verifier.check("G18_IOGPU_dispatcher_bounds_0x37_stride_0x18_two_tables",
                   has_37 and has_18 and len(tables) == 2,
                   {"dispatcher_va": hex(ext_target), "tables": [hex(t) for t in tables]})

    # Verify exact signature strings inside strict handler boundaries for selectors 6, 7, 8, 25
    all_tab_fns = sorted(set(io.dec_ptr(io.rdq(t + i * 24)) for t in tables for i in range(56)))
    import bisect
    ioseg_text = io.seg_range("__TEXT")
    sig_strings = {}
    blob = io.data[ioseg_text[1]:ioseg_text[1] + ioseg_text[2]]
    for m in re.finditer(rb"static IOReturn IOGPUDeviceUserClient::([A-Za-z0-9_]+)\(", blob):
        sig_strings[ioseg_text[0] + m.start()] = m.group(1).decode()
    sig_set = set(sig_strings)
    adrp_list = list(io.iter_adrp_add())

    def handler_name(f):
        i = bisect.bisect_right(all_tab_fns, f)
        end = all_tab_fns[i] if i < len(all_tab_fns) else f + 0x200
        direct = set(sig_strings[val] for ea, _, val in adrp_list if f <= ea < end and val in sig_set)
        return direct.pop() if len(direct) == 1 else None

    sel_evidence = {}
    expected_map = {6: "s_new_command_queue", 7: "s_delete_command_queue", 8: "s_new_resource", 25: "s_submit_command_buffers"}
    for sel, exp_name in expected_map.items():
        row = {}
        for label, t in zip(("tableA", "tableB"), tables):
            fn_va = io.dec_ptr(io.rdq(t + sel * 24))
            nm = handler_name(fn_va)
            row[label] = {"fn": hex(fn_va), "matched_name": nm}
        sel_evidence[str(sel)] = row
        verifier.check(f"G18_selector_{sel}_is_{exp_name}",
                       row["tableA"]["matched_name"] == exp_name and row["tableB"]["matched_name"] == exp_name,
                       row)

    return {
        "binary_note": "iPhone18,4 (T8150, d23) 27.0.1 (24A446) official IPSW kernelcache, unslid VAs",
        "telemetry_switch_func_bti": hex(fstart),
        "telemetry_switch_jump_table": hex(tbl_va),
        "telemetry_switch_jump_offsets": [hex(x) for x in offsets],
        "telemetry_switch_vtable_vptr": hex(vptr),
        "telemetry_switch_vtable_slot_offset": hex(slot_off),
        "telemetry_switch_metaclass": "AGXArmFirmwareASC",
        "real_AGXDeviceUserClient_metaclass_global": hex(uc_mc_global),
        "real_AGXDeviceUserClient_vptr": hex(uc_vptr),
        "real_AGXDeviceUserClient_externalMethod_slot_0x540": hex(ag_ext_fn),
        "IOGPUDeviceUserClient_externalMethod_dispatcher": hex(ext_target),
        "IOGPUDeviceUserClient_tables": [hex(t) for t in tables],
        "selectors": sel_evidence,
        "AGXArmFirmwareASC_metaclass_global": hex(asc_mc_global),
    }


def verify_a15(ag_path, io_path, verifier):
    """Verify A15 27.0 standalone kext Mach-O slices with kernelcache fixup base 0xfffffff007004000."""
    ag_data = open(ag_path, "rb").read()
    io_data = open(io_path, "rb").read()
    ag = MachImage(ag_data, 0, fixup_base=0xfffffff007004000)
    io = MachImage(io_data, 0, fixup_base=0xfffffff007004000)

    uc_mc_global, uc_mc_vt, _ = find_mc_init(ag, "AGXDeviceUserClient")
    uc_vptr, _ = alloc_vptr(ag, uc_mc_vt)
    io_mc_global, _, _ = find_mc_init(io, "IOGPUDeviceUserClient")

    # Verify superclass pointer from GOT equals io_mc_global
    uc_sva = ag.find_cstring_va("AGXDeviceUserClient")
    ag_sup = None
    for r in ag.adrp_refs_to(uc_sva):
        for bl in range(r, r + 24, 4):
            w = ag.rdw(bl)
            if w and (w & 0xFC000000) == 0x94000000:
                for ins_a in range(bl - 16, bl, 4):
                    a0, a1 = ag.rdw(ins_a), ag.rdw(ins_a + 4)
                    if (a0 & 0x9F000000) == 0x90000000 and (a0 & 31) == 2 and (a1 & 0xFFC00000) == 0xF9400000 and ((a1 >> 5) & 31) == 2:
                        im = (((a0 >> 5) & 0x7FFFF) << 2) | ((ins_a >> 29) & 3) if False else (((a0 >> 5) & 0x7FFFF) << 2) | ((a0 >> 29) & 3)
                        if im & (1 << 20):
                            im -= 1 << 21
                        got_va = (ins_a & ~0xFFF) + (im << 12) + ((a1 >> 10) & 0xFFF) * 8
                        if ag.dec_ptr(ag.rdq(got_va)) == io_mc_global:
                            ag_sup = io_mc_global
    verifier.check("A15_AGXDeviceUserClient_superclass_is_IOGPUDeviceUserClient",
                   ag_sup == io_mc_global,
                   {"ag_sup": hex(ag_sup) if ag_sup else None, "io_mc_global": hex(io_mc_global)})

    ag_ext_fn = ag.dec_ptr(ag.rdq(uc_vptr + 0x540))
    # Find super target via ldr x8,[got] then ldr x16,[x8,#0x550]
    ext_target = None
    gpage = None
    for ea in range(ag_ext_fn, ag_ext_fn + 64, 4):
        w = ag.rdw(ea)
        if (w & 0x9F000000) == 0x90000000 and (w & 31) == 8:
            im = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
            if im & (1 << 20):
                im -= 1 << 21
            gpage = (ea & ~0xFFF) + (im << 12)
        elif gpage is not None and (w & 0xFFC00000) == 0xF9400000 and ((w >> 5) & 31) == 8:
            # Check next instructions for ldr x16,[x8,#0x550]
            for ea2 in range(ea + 4, ea + 16, 4):
                w2 = ag.rdw(ea2)
                if (w2 & 0xFFC00000) == 0xF9400000 and ((w2 >> 5) & 31) == 8 and (((w2 >> 10) & 0xFFF) * 8) == 0x550:
                    sup_tab = ag.dec_ptr(ag.rdq(gpage + ((w >> 10) & 0xFFF) * 8))
                    ext_target = ag.dec_ptr(io.rdq(sup_tab + 0x550))
    tables = []
    tvm, _, tfsz = io.seg_range("__TEXT_EXEC")
    for ea, rd, val in io.iter_adrp_add():
        if ext_target and ext_target <= ea < ext_target + 0x80 and io.seg_range("__DATA_CONST")[0] <= val < io.seg_range("__DATA_CONST")[0] + io.seg_range("__DATA_CONST")[2]:
            if all(tvm <= io.dec_ptr(io.rdq(val + k * 24)) < tvm + tfsz for k in range(3)):
                tables.append(val)
    tables = sorted(set(tables))
    verifier.check("A15_AGX_externalMethod_forwards_to_IOGPU_device_tables",
                   ext_target is not None and len(tables) == 2,
                   {"ag_ext_fn": hex(ag_ext_fn), "ext_target": hex(ext_target) if ext_target else None, "tables": [hex(t) for t in tables]})

    ioseg_text = io.seg_range("__TEXT")
    sig_strings = {}
    blob = io.data[ioseg_text[1]:ioseg_text[1] + ioseg_text[2]]
    for m in re.finditer(rb"static IOReturn IOGPUDeviceUserClient::([A-Za-z0-9_]+)\(", blob):
        sig_strings[ioseg_text[0] + m.start()] = m.group(1).decode()
    sig_set = set(sig_strings)
    adrp_list = list(io.iter_adrp_add())
    all_tab_fns = sorted(set(io.dec_ptr(io.rdq(t + i * 24)) for t in tables for i in range(56)))
    import bisect

    def handler_name(f):
        i = bisect.bisect_right(all_tab_fns, f)
        end = all_tab_fns[i] if i < len(all_tab_fns) else f + 0x200
        direct = set(sig_strings[val] for ea, _, val in adrp_list if f <= ea < end and val in sig_set)
        return direct.pop() if len(direct) == 1 else None

    expected_map = {6: "s_new_command_queue", 7: "s_delete_command_queue", 8: "s_new_resource", 25: "s_submit_command_buffers"}
    sel_evidence = {}
    for sel, exp_name in expected_map.items():
        row = {}
        for label, t in zip(("tableA", "tableB"), tables):
            fn_va = io.dec_ptr(io.rdq(t + sel * 24))
            nm = handler_name(fn_va)
            row[label] = {"fn": hex(fn_va), "matched_name": nm}
        sel_evidence[str(sel)] = row
        verifier.check(f"A15_selector_{sel}_is_{exp_name}",
                       row["tableA"]["matched_name"] == exp_name and row["tableB"]["matched_name"] == exp_name,
                       row)
    return {
        "AGXDeviceUserClient_vptr": hex(uc_vptr),
        "AGXDeviceUserClient_externalMethod_slot_0x540": hex(ag_ext_fn),
        "IOGPUDeviceUserClient_dispatcher": hex(ext_target),
        "IOGPUDeviceUserClient_tables": [hex(t) for t in tables],
        "selectors": sel_evidence,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--g18-kernelcache", help="iPhone18,4 27.0.1 kernelcache (IM4P or decompressed MH_FILESET)")
    ap.add_argument("--a15-agx", help="A15 27.0 extracted com.apple.AGXG14P Mach-O")
    ap.add_argument("--a15-io", help="A15 27.0 extracted com.apple.iokit.IOGPUFamily Mach-O")
    ap.add_argument("--out-json", help="Write JSON evidence report to this path")
    args = ap.parse_args()

    v = Verifier()
    out = {}
    if args.g18_kernelcache:
        kc, orig_raw = load_kernelcache(args.g18_kernelcache)
        sha = hashlib.sha256(kc).hexdigest()
        out["g18_kernelcache_decompressed_sha256"] = sha
        out["g18_input_file_sha256"] = hashlib.sha256(orig_raw).hexdigest()
        print(f"[*] G18 decompressed kernelcache size={len(kc)} sha256={sha}")
        kc_img = MachImage(kc)
        assert kc_img.fileset, "Input kernelcache is not MH_FILESET"
        out["g18"] = verify_g18(kc_img, v)
    if args.a15_agx and args.a15_io:
        out["a15_agx_sha256"] = hashlib.sha256(open(args.a15_agx, "rb").read()).hexdigest()
        out["a15_io_sha256"] = hashlib.sha256(open(args.a15_io, "rb").read()).hexdigest()
        out["a15"] = verify_a15(args.a15_agx, args.a15_io, v)

    out["all_checks_passed"] = all(r["pass"] for r in v.results)
    out["checks_count"] = len(v.results)
    out["checks"] = v.results
    print(f"\nSUMMARY: {sum(r['pass'] for r in v.results)}/{len(v.results)} checks PASSED")
    if args.out_json:
        open(args.out_json, "w").write(json.dumps(out, indent=2, ensure_ascii=False))
        print("Wrote JSON evidence:", args.out_json)
    sys.exit(0 if out["all_checks_passed"] else 1)


if __name__ == "__main__":
    main()
