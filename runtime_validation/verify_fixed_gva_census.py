#!/usr/bin/env python3
"""Stdlib-only verifier for the fixed-GVA, 1840-frame H census, and EP11 carveout follow-up evidence.
Usage:
  python3 runtime_validation/verify_fixed_gva_census.py
  python3 runtime_validation/verify_fixed_gva_census.py --self-test
No Apple firmware/kernelcache or device required. Checks internal consistency of all published measurements and geometry.
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
EV = os.path.join(HERE, "evidence_fixed_gva_census.json")

def run_checks(ev):
    checks = []
    def ck(cond, name):
        if not cond:
            raise AssertionError("FAIL: " + name)
        checks.append(name)

    ck(ev["claims_sptm_bypass"] is False, "explicitly_not_claiming_bypass")
    ck(ev["build"] == "24A437", "build_24A437")

    # 1. H page slot geometry
    hg = ev["h_page_geometry"]
    fb = int(hg["flush_base_offset"], 16)
    po = int(hg["powered_off_offset"], 16)
    ck(fb + hg["slot_stride"] * hg["slot_count"] == po, "h_slots_exact_fit_before_powered_off")
    ck(hg["slot_stride"] == 24 and hg["slot_count"] == 65, "65_slots_24B_stride")
    flush64_off = fb + 24 * 64
    ck(flush64_off == 0x620 and flush64_off + 16 == 0x630, "flush64_offset_0x620")

    # 2. EP11 carveout TLBI range math
    ep = ev["ep11_tlbi"]
    start = int(ep["start_va_hex"], 16)
    length = int(ep["length_bytes_hex"], 16)
    end_ex = int(ep["end_va_exclusive_hex"], 16)
    ck(start == 64 * (1 << 30), "ep11_start_is_64_GiB")
    ck(length == 384 * (1 << 30), "ep11_length_is_384_GiB")
    ck(start + length == end_ex == 448 * (1 << 30), "ep11_end_is_448_GiB")
    tt0_min = int(ep["pool_type4_ttbr0_min_hex"], 16)
    tt0_max = int(ep["pool_type4_ttbr0_max_hex"], 16)
    ck(tt0_min == start and tt0_max == end_ex - 1, "pool_ttbr0_range_exactly_matches_ep11_flush_range")
    ck(ep["pool_type4_ttbr1_enabled"] is False and ep["w3_ep11"] == 0 and ep["w3_ep7_ep9"] == 1, "ep11_w3_and_ttbr1_flags")

    # 3. H census internal counter sums (each distribution must sum to 1840)
    c = ev["h_census_1840"]
    n = c["snapshots"]
    ck(n == 1840 and c["unsafe_krw"] == 0, "census_1840_snapshots_and_safe_krw")
    for key in ["cur_slot_values", "powered_off_values", "b640_values", "b648_H1608_values", "lock_ap_values", "lock_fw_values", "flush64_state_values"]:
        ck(sum(c[key].values()) == n, "histogram_sum_matches_1840_" + key)
    ck(c["cur_slot_values"].get("0xffffffff") == n, "cur_slot_constant_minus1")
    ck(c["lock_fw_values"].get("1") == 2 and c["lock_fw_values"].get("0") == n - 2, "lock_fw_observed_2_frames")
    ck(c["flush64_state_values"]["0"] + c["flush64_state_values"]["1"] + c["flush64_state_values"]["2"] == n, "flush64_states_partition")
    ck(c["frames_with_non64_nonzero"] == 0 and c["frames_with_dead_tag"] == 0 and c["magic_match_all_frames"] is True, "census_non64_and_magic_flags")

    # 4. Fixed GVA arithmetic & selector geometry
    fg = ev["fixed_gva_probes"]
    ck(fg["sel8_in_sz"] == 0x100 and fg["sel8_out_sz"] == 0x1000 and fg["sel11_required_sout"] == 1, "selector_size_contracts")
    ck((fg["fixed_offset_gva_in_inb"], fg["fixed_length_offset_in_inb"], fg["size_offset_in_inb"]) == (32, 40, 72), "inb_offsets_32_40_72")
    for r in fg["results"]:
        if r["tag"] in ("P1_fixed_1510G", "P2_fixed_0x20_0000_0000"):
            ck(int(r["req_gva_hex"], 16) == int(r["ret_gva_hex"], 16) and r["kr"] == 0 and int(r["ret_gva_hex"], 16) > 0, "exact_gva_match_" + r["tag"])
    p1 = [x for x in fg["results"] if x["tag"] == "P1_fixed_1510G"][0]
    ck(p1["sel11_kr_mode_1_5_4"] == [0, 0, 0] and p1["del9_kr"] == 0, "p1_wire_unmap_delete_clean")

    sp = fg["sparse_16"]
    base = int(sp["base_gva_hex"], 16)
    ck(base == sp["base_gva"] == 0x3000000000, "sparse_base_gva")
    ck(sp["stride_bytes"] == 64 * (1 << 20) and sp["stride_bytes"] > 32 * (1 << 20), "sparse_stride_gt_32MiB")
    ck(sp["chunk_bytes"] == 1 * (1 << 20), "sparse_chunk_1MiB")
    last_expected = base + (sp["count"] - 1) * sp["stride_bytes"]
    ck(last_expected == int(sp["last_gva_hex"], 16) == 0x303c000000, "sparse_last_gva_exact_formula")
    ck(start <= base and last_expected + sp["chunk_bytes"] <= end_ex, "all_sparse_gvas_inside_carveout_range")
    ck(sp["ok_create"] == 16 and sp["fail_create"] == 0 and sp["unmapped_kr0_count"] == 16 and sp["all_del9_ok"] is True, "sparse_16_all_success_clean")
    ck(sp["ep3_directly_observed"] is False and sp["pte_options_class_observed"] is False, "honest_ep3_and_options_not_overclaimed")

    # 5. res128 and cmd3 negative consistency
    r128 = ev["res128_probes"]
    ck(r128["returned_kr_hex"] == "0xe00002be" and r128["sandbox_open_denied"] is False, "res128_factory_null_not_sandbox_open_block")
    c3 = ev["cmd3_crosswrite_negative"]
    ck(c3["per_round_writes"] == c3["writers_queues"] * c3["cmds_per_queue_per_round"] == 12800, "cmd3_per_round_math")
    ck(c3["rounds_count"] == 2 and c3["total_cmd3_writes_both_rounds"] == 2 * c3["per_round_writes"] == 25600, "cmd3_total_both_rounds_math")
    ck(len(c3["rounds"]) == 2 and all(r["exact"] == 64 and r["bad"] == 0 for r in c3["rounds"]), "cmd3_two_rounds_all_exact64_bad0")
    ck(c3["task_died"] == 0 and c3["panics"] == 0, "cmd3_zero_panic_no_taskdied")
    return checks

if __name__ == "__main__":
    ev = json.load(open(EV, encoding="utf-8"))
    checks = run_checks(ev)
    print("PASS: %d/%d consistency checks passed (no binaries required)." % (len(checks), len(checks)))
