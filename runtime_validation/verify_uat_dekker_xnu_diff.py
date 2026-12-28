#!/usr/bin/env python3
"""Stdlib-only verifier for evidence_uat_dekker_xnu_diff.json and XNU b3 diff claims.

Usage:
  python3 verify_uat_dekker_xnu_diff.py                 # checks bundled evidence JSON
  python3 verify_uat_dekker_xnu_diff.py --self-test     # runs bundled self-test anywhere
  python3 verify_uat_dekker_xnu_diff.py --json <path>   # checks a custom evidence file
"""
import json
import sys
from pathlib import Path

REQUIRED_FUNCS = {
    "prepareFWUnmap": 404,
    "commitUnmaps": 1064,
    "queueUnmap": 436,
    "setClientContextID": 320,
    "removeClientContextID": 264,
    "doUnmap": 240,
    "pmap_iommu_ioctl": 3200,
    "pmap_iommu_unmap": 1076,
}


def verify(data: dict) -> list[str]:
    checks = []
    def ok(name, cond):
        if not cond:
            raise AssertionError(name)
        checks.append(name)

    ok("target ios_build == 24A437", data["target"]["ios_build"] == "24A437")
    ok("method krw safe mode documented", "unsafe_krw=false" in data["method"]["krw_mode"])

    funcs = data["xnu_b3_diff"]["checked_functions"]
    for name, size in REQUIRED_FUNCS.items():
        ok(f"func {name} present size {size}", funcs[name]["size_bytes"] == size)
        ok(f"func {name} normalized pseudo equal", funcs[name]["normalized_pseudo_equal"] is True)
    ok("agx secure_mmu size-equal flag", data["xnu_b3_diff"]["agx_secure_mmu_all_10_size_equal"] is True)

    obs = data["h_page_observations"]
    ok("at least 2 q_churn H-page runs", len(obs) >= 2)
    for idx, run in enumerate(obs):
        ok(f"run{idx} fw_hist sums to n", sum(run["fw_hist"]) == run["n"])
        ok(f"run{idx} st_hist sums to n", sum(run["st_hist"]) == run["n"])
        ok(f"run{idx} st64_nz == nonzero states 1..4", run["st64_nz"] == sum(run["st_hist"][1:]))
        ok(f"run{idx} fw_hi consistent with fw_hist", run["fw_hi"] == sum(run["fw_hist"][1:]))
        ok(f"run{idx} overlap <= fw_hi", 0 <= run["ov_fw_st"] <= run["fw_hi"])
        ok(f"run{idx} overlap <= st64_nz", run["ov_fw_st"] <= run["st64_nz"])
        ok(f"run{idx} SPTM flag H[16] never asserted", run["ap_hi"] == 0)
        ok(f"run{idx} powered_off never asserted", run["pow"] == 0)
        ok(f"run{idx} H+24 active_ctx stayed -1", run["cur_min"] == 4294967295 and run["cur_max"] == 4294967295)
        ok(f"run{idx} zero gpu restarts and panics", run["gpu_restarts"] == 0 and run["panics"] == 0)
        ok(f"run{idx} sample cadence < 4us", run["avg_sample_us"] < 4.0)

    ok("IOUAT debug attribution shows high EP7 rate and zero ctx set/remove",
       obs[0]["ouat_debug_attrib_1_2s"]["prepareFWUnmap"] > 5000 and
       obs[0]["ouat_debug_attrib_1_2s"]["setClientContextID"] == 0 and
       obs[0]["ouat_debug_attrib_1_2s"]["removeClientContextID"] == 0)

    e2 = data["ep3_geometry_crossowner"]["exp2_in_flight_gated_reads"]
    ok("in-flight valid rounds recorded", e2["valid_rounds"] == 13)
    ok("in-flight no Metal cb errors", e2["badcb"] == 0)
    ok("in-flight zero cross-owner contamination", e2["cross_owner_contamination"] == 0 and e2["other_non_magic_non_zero_values"] == 0)

    # Ensure no sensitive per-boot or per-device values were accidentally embedded
    blob = json.dumps(data)
    for forbidden in ["00008110", "slide\":", "ffffffe45b", "427a0000"]:
        ok(f"no sensitive token {forbidden!r}", forbidden not in blob)
    return checks


def main() -> int:
    here = Path(__file__).resolve().parent
    if "--self-test" in sys.argv:
        sample = json.loads((here / "evidence_uat_dekker_xnu_diff.json").read_text())
        checks = verify(sample)
        # Negative self-test: histogram sum mismatch must be caught
        bad = json.loads(json.dumps(sample))
        bad["h_page_observations"][0]["st_hist"][0] += 1
        caught = False
        try:
            verify(bad)
        except AssertionError:
            caught = True
        assert caught, "self-test failed to reject corrupted histogram"
        print(f"SELF-TEST PASS ({len(checks)} positive checks + 1 negative corruption rejection)")
        return 0
    p = Path(sys.argv[sys.argv.index("--json") + 1]) if "--json" in sys.argv else here / "evidence_uat_dekker_xnu_diff.json"
    checks = verify(json.loads(p.read_text()))
    print(f"PASS ({len(checks)} checks verified against {p.name})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
