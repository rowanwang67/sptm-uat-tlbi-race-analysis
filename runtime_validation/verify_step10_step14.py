#!/usr/bin/env python3
"""Self-contained verification of Step 10-14 runtime evidence JSON (no external deps)."""
import json
from pathlib import Path

data = json.loads((Path(__file__).resolve().parent / "evidence_step10_step14.json").read_text(encoding="utf-8"))
checks = []
def check(name, cond):
    checks.append((name, bool(cond)))

check("device_is_iPhone14,7", data["device"].startswith("iPhone14,7"))
check("build_is_24A437", data["build"] == "24A437" and data["os_version"] == "iOS 27.0")
sc = data["socket_carrier_profile"]
check("socket_profile_4_globals_set", all(int(sc[k], 16) > 0xfffffff000000000 for k in (
    "pidHashDescriptor", "apertureCountPointer", "apertureTablePointer", "socketDebug")))
check("ane_setup_writes_is_exactly_one", sc["ane_setup_writes"] == 1)

r = data["step10c_socket_rw_validation"]
check("step10c_kread_text_magic_matches", int(r["kread_text_value"], 16) == 0xd503201f14000a49)
check("step10c_h_micro_magic_matches_27_0", int(r["h_micro_magic"], 16) == 0x4B1D000000000002)
check("step10c_unaligned_write_readback_restore_all_1", r["kwrite_unaligned_16B_write_readback_restore"] == [1, 1, 1])
check("step10c_read_bench_zero_fails", r["bench_read_fails"] == 0 and r["bench_read_count"] == 20000)
check("step10c_read_speed_sub_microsecond", r["bench_read_avg_us"] < 1.0)
check("step10c_write_bench_zero_fails_and_restored", r["bench_write_fails"] == 0 and r["bench_write_restored"] == 1)
check("step10c_internal_12m_reads_consistent", r["carrier_total_socket_reads_internal"] > 12_000_000)
check("step10c_clean_close", r["close_queue_restored_and_fds_closed"] is True)

d = data["step11_firmware_dekker_microsecond_observation"]
check("step11_samples_above_2_7m", d["samples_p0"] + d["samples_p1"] > 2_700_000 and d["sample_fails"] == 0)
check("step11_firmware_h17_dekker_active_20k_edges", d["h17_rise_p0"] > 12000 and d["h17_rise_p1"] > 11000)
check("step11_h17_rise_equals_fall_balanced", d["h17_rise_p0"] == d["h17_fall_p0"] and d["h17_rise_p1"] == d["h17_fall_p1"])
check("step11_h17_hold_mostly_5_to_20us", (d["h17_hold_hist_us_p0"]["5-20"] > 10000) and (d["h17_hold_hist_us_p1"]["5-20"] > 10000))
check("step11_h16_never_set_by_sptm_on_27_0", d["h16_flag0_samples_all"] == 0)
check("step11_turn_act_poff_q648_never_changed", (d["turn_changes_all"], d["active_ctx_changes_all"], d["powered_off_rises_all"], d["q648_tlbi_verify_byte_nonzero_samples"]) == (0, 0, 0, 0))

q = data["step13_foreground_quiet_window_negative"]
check("step13_quiet_20s_still_poff_0", q["quiet_20s_samples"] > 6_000_000 and q["quiet_20s_poff_rise"] == 0 and q["powered_off_rises_total"] == 0)

m = data["step14_metal_cache_behavior_negative"]
check("step14_metal_caching_only_2_prepareFWUnmap_for_3402_bufs", m["p0_buffers_created"] == 3402 and m["p0_syslog_counts_6s_debug_window"]["prepareFWUnmap"] == 2)
check("step14_slots_0_to_63_never_active", m["slots_ctx_0_to_63_flush_state_nonzero"] == 0)

inc = data["incident_sbflush_panic_step12_run1"]
check("sbflush_incident_is_socket_not_sptm", "sbflush" in inc["panic_summary"] and "NOT an SPTM panic" in inc["root_cause"])

failed = [n for n, ok in checks if not ok]
for n, ok in checks:
    print(f"{'PASS' if ok else 'FAIL'}  {n}")
print(f"\n{len(checks) - len(failed)}/{len(checks)} checks passed")
raise SystemExit(1 if failed else 0)
