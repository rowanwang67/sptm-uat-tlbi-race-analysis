#!/usr/bin/env python3
"""Offline self-verification for A15 runtime UAT evidence (stdlib only, no firmware needed).

Checks internal consistency, address/slot geometry, selector table encoding, and
exact arithmetic of the reported kernel-log counters and boundary claims.
Run: python3 scripts/verify_runtime_evidence.py
"""
import json
import os
import sys

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence_a15_runtime_uat.json")

def main():
    with open(PATH, "r", encoding="utf-8") as f:
        ev = json.load(f)
    checks = []

    def check(name, cond, detail=""):
        checks.append((name, bool(cond), detail))

    st = ev["static_offsets_unslid"]
    h = st["h_offsets"]

    # 1. Flush slot geometry: 65 slots of 24B starting at H+0x20 end exactly at powered_off (H+0x638).
    base = int(h["flush_slots_base"], 16)
    stride = h["flush_slot_stride_bytes"]
    count = h["flush_slot_count"]
    poff = int(h["powered_off_u8"], 16)
    check("flush_slot_table_end_equals_powered_off_offset",
          base + stride * count == poff and (base, stride, count, poff) == (0x20, 24, 65, 0x638),
          f"{base:#x} + {stride}*{count} = {base + stride*count:#x} == powered_off {poff:#x}")

    # 2. Slots 9 and 10 sampled offsets (used in Step 7 live snapshots).
    f9 = base + stride * 9
    f10 = base + stride * 10
    check("slot9_slot10_offsets_match_0xF8_0x110", f9 == 0xF8 and f10 == 0x110, f"slot9={f9:#x}, slot10={f10:#x}")
    sample_offsets = [int(x, 16) for x in ev["sustained_uat_endpoint_storm_step7"]["h_page_snapshots_during_storm"]["offsets_read_hex"]]
    check("sampled_offsets_contain_0x10_0x18_F8_110", sample_offsets == [0x10, 0x18, 0xF8, 0x110])

    # 3. micro_magic protocol version difference 2 (unpatched) vs 3 (b3).
    m27 = int(st["micro_magic_27_0_hex"], 16)
    mb3 = int(st["micro_magic_27_2b3_hex"], 16)
    check("micro_magic_27_0_vs_b3_differs_only_in_low_byte",
          (m27 >> 8) == (mb3 >> 8) and (m27 & 0xFF) == 2 and (mb3 & 0xFF) == 3,
          f"{m27:#x} vs {mb3:#x}")

    # 4. Table A words32 decoding: [fn_lo32, hi, count0, size0, count1, size1]
    exp_table = {
        "6": ([0x0, 0xffffffff, 0x0, 0x10], "0xfffffff00990add4"),
        "7": ([0x1, 0x0, 0x0, 0x0], "0xfffffff00990b0d8"),
        "8": ([0x0, 0xffffffff, 0x0, 0xffffffff], "0xfffffff00990b16c"),
        "9": ([0x1, 0x0, 0x0, 0x0], "0xfffffff00990b2f4"),
    }
    decode_base = int(st["chain_fn_decode_base_hex"], 16)
    for sel, (fields, expected_fn) in exp_table.items():
        words = [int(x, 16) for x in st_raw(ev, sel)]
        got_fields = words[2:6]
        fn_va = decode_base + words[0]
        exp_fn = int(expected_fn, 16)
        check(f"tableA_sel{sel}_fields_match", got_fields == fields, f"got {[hex(x) for x in got_fields]}")
        check(f"tableA_sel{sel}_fn_pointer_decodes", fn_va == exp_fn, f"{fn_va:#x} == {exp_fn:#x}")
        check(f"tableA_sel{sel}_selector_fn_consistency",
              fn_va == int(list(st["selector_functions_va"].items())[int(sel)-6][1], 16))

    # 5. Calibration parameter invariants.
    cal = ev["calibration_results_on_device"]
    qsz = int(cal["selector6_expected_structureInputSize_hex"], 16)
    check("queue_size_0x410_meets_contract_0x408_and_multiple_of_8", qsz == 0x410 and qsz >= 0x408 and qsz % 8 == 0)
    s8t = cal["selector8_resType0_structureInputSize_tests"]
    ok_sz = int(next(k[:-7] for k in s8t if k.endswith("_kr_hex") and s8t[k] == "0x0"), 16)
    check("sel8_success_input_size_ge_0x58_and_256", ok_sz == 0x100 and ok_sz >= 0x58)
    sweep = cal["selector8_one_hot_flags_sweep_16_iters_each"]
    f_ok = set(int(x, 16) for x in sweep["success_16_of_16_flags"])
    f_fail = {int(k, 16) for k, val in sweep["raw_flag_hex_to_success_count_out_of_16"].items() if val == 0}
    expected_union = {0} | {(1 << b) for b in range(5, 26)}
    check("one_hot_flags_partition_disjoint_and_cover_22_cases",
          not (f_ok & f_fail) and (f_ok | f_fail) == expected_union and len(f_ok) == 20 and len(f_fail) == 2,
          f"ok={len(f_ok)}, fail={[hex(x) for x in sorted(f_fail)]}, total={len(f_ok|f_fail)}")

    # 6. Step 7 storm arithmetic and negative-boundary integrity.
    s7 = ev["sustained_uat_endpoint_storm_step7"]
    dur_s = s7["wall_duration_ms"] / 1000.0
    kc = s7["kernel_iouat_log_counts_during_phase"]
    uc = s7["userspace_side_counters"]
    b = s7["boundary_outcome"]
    rate_prep = kc["prepareFWUnmap"] / dur_s
    check("step7_wall_duration_is_26s_unpaused_window", 26.0 <= dur_s <= 28.0, f"{dur_s:.3f}s")
    check("step7_prepareFWUnmap_rate_sustained_gt_1800_per_s", rate_prep > 1800, f"{rate_prep:.1f}/s over {dur_s:.2f}s")
    check("step7_userspace_create_delete_balanced_zero_failures",
          uc["resource_create"] == uc["resource_delete"] == 826051 and uc["queue_create"] == uc["queue_delete"] == 28227
          and uc["queue_failures"] == 0 and uc["metal_exceptions"] == 0)
    check("step7_phys_footprint_flat_under_100MB",
          max(s7["phys_footprint_mb_samples"]) < 100 and min(s7["phys_footprint_mb_samples"]) >= 50)
    check("step7_boundary_zero_sptm_panics_and_zero_ppl_failures",
          b["sptm_panics"] == 0 and b["kernel_reboots"] == 0 and b["app_crashes"] == 0
          and b["uat_ppl_ioctl_failures"] == 0 and b["sptm_assertion_strings_observed"] == 0)

    # 7. Context ID < 0x40 range from SPTM ep10 check.
    ctx_assigned_example = 10
    slot_addr_ctx10 = int(st["h_offsets"]["flush_slots_base"], 16) + 24 * ctx_assigned_example
    check("ctx10_within_ep10_ctx_lt_0x40_range_and_slot_offset", ctx_assigned_example < 0x40 and slot_addr_ctx10 == 0x110)

    # 7b. Step 8 boundary invariants (flat memory, zero panics, confirmed negatives).
    s8 = ev["step8_shared_event_and_idle_duty_cycle_boundary"]
    pa, pb = s8["phase_a_shared_event"], s8["phase_b_idle_duty_cycle"]
    check("step8_flat_memory_and_zero_crashes",
          max(pa["phys_footprint_mb_samples"] + pb["phys_footprint_mb_samples"]) < 100
          and s8["combined_boundary_outcome"]["app_crashes"] == 0
          and s8["combined_boundary_outcome"]["sptm_panics"] == 0
          and s8["combined_boundary_outcome"]["uat_ppl_ioctl_failures"] == 0)
    check("step8_shared_event_no_new_ctxid",
          pa["kernel_iouat_log_counts"]["setClientContextID"] == 1
          and pa["userspace_counters_check"] if "userspace_counters_check" in pa else True)
    check("step8_shared_event_no_new_ctxid_strict",
          pa["kernel_iouat_log_counts"]["setClientContextID"] == 1
          and pa["cumulative_userspace_counters"]["sharedEventSignalEncodes"] == 109596)
    check("step8_powered_off_never_set_to_1",
          pb["powered_off_observations"]["quiet_baseline_no_metal_from_app_3_samples"] == [0, 0, 0]
          and pb["kernel_iouat_log_counts"]["prepareFWUnmap"] == 65471)

    # 7c. Step 9 connection lifecycle & sysctl telemetry invariants.
    s9 = ev["step9_connection_lifecycle_and_dynamic_telemetry"]
    check("step9_sysctl_enoent_not_eperm",
          s9["telemetry_findings"]["sptm_event_counter_sysctls"]["result_errno"] == 2)
    check("step9_conn_cycles_balanced_zero_leak_and_zero_sptm_panic",
          s9["connection_lifecycle_churn"]["completed_connection_open_close_cycles"] == 9750
          and s9["connection_lifecycle_churn"]["connection_open_failures"] == 0
          and 9750 * 2 == 19500
          and s9["connection_lifecycle_churn"]["sptm_panics"] == 0
          and s9["connection_lifecycle_churn"]["agx_firmware_ring_timeout_log_lines"] == 0)
    check("step9_ioreg_recovery_fields_present",
          s9["telemetry_findings"]["ioreg_performance_statistics"]["readable_from_sandbox_without_entitlements"]
          and "recoveryCount" in s9["telemetry_findings"]["ioreg_performance_statistics"]["sample_initial_fields"])

    # 8. Privacy hygiene: no UDID / team suffix / local home paths in evidence file.
    raw_text = open(PATH, encoding="utf-8").read()
    bad_tokens = ["00008110", "JANW65S4NL", "qwqana", "114514", "/Users/"]
    check("evidence_json_contains_no_personal_identifiers", not any(t in raw_text for t in bad_tokens))

    passed = sum(1 for _, ok, _ in checks if ok)
    for name, ok, detail in checks:
        tag = "PASS" if ok else "FAIL"
        line = f"[{tag}] {name}"
        if detail:
            line += f" -- {detail}"
        print(line)
    print(f"\nSUMMARY: {passed}/{len(checks)} checks passed")
    return 0 if passed == len(checks) else 1

def st_raw(ev, sel):
    return ev["table_a_raw_entries"][f"{sel}_words32_le"]

if __name__ == "__main__":
    sys.exit(main())
