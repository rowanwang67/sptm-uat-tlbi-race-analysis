#!/usr/bin/env python3
"""
Standard-library verifier for the full patch-diff completeness audit evidence.

Usage (from repo root or any working directory):
    python3 static_model/patch_diff_full_audit/verify_patch_diff_full_audit.py
    python3 static_model/patch_diff_full_audit/verify_patch_diff_full_audit.py --self-test

Default mode checks structural/accounting invariants, cross-module aggregate sums,
whole-database UAT string-set scan flags, mnemonic-hash continuity tables, and
privacy/sanitization of the published files in this directory.

--self-test additionally verifies that 4 targeted evidence tamperings are rejected
and runs an end-to-end smoke test of pseudocode_db_clean_diff.py on synthetic
SQLite databases created in a temporary directory.
"""
import copy
import importlib.util
import json
import os
import re
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
EVIDENCE_PATH = os.path.join(HERE, 'evidence_patch_diff_full_audit.json')


class CheckFailure(Exception):
    pass


def check_invariants(ev):
    passed = 0

    def ck(cond, msg):
        nonlocal passed
        if not cond:
            raise CheckFailure(msg)
        passed += 1

    ck(isinstance(ev, dict) and ev.get('schema_version') == 1, 'schema_version must be 1')
    builds = ev['target']['builds']
    ck(builds['ios_27_0'] == '24A437' and builds['beta_3_27_2'] == '24B5099f', 'expected build IDs')

    # 1. XNU clean diff accounting identities (4 hops x 5 checks)
    xnu = ev['xnu_full_kernel_clean_diff']
    ck(set(xnu.keys()) == {'27_0_to_b1', 'b1_to_b2', 'b2_to_b3', '27_0_to_b2'}, 'four XNU clean diff hops present')
    for hop in ['27_0_to_b1', 'b1_to_b2', 'b2_to_b3', '27_0_to_b2']:
        s = xnu[hop]
        ck(s['identical'] + s['imm_only'] + s['callee_only'] + s['flow_diff'] == s['matched'], f'{hop} bucket sum')
        ck(s['matched'] + s['unmatched_a'] == s['funcs_a'], f'{hop} funcs_a accounting')
        ck(s['matched'] + s['unmatched_b'] == s['funcs_b'], f'{hop} funcs_b accounting')
        ck(s['identical'] <= s['matched'] and s['flow_diff'] >= 0, f'{hop} non-negative bucket bounds')

    # 2. Mnemonic-hash continuity table
    mh = {row['label']: row for row in ev['mnem_hash_continuity']}
    for prefix, expected_deltas in [
        ('IOUnifiedAddressTranslator.cpp', [0, 0, 0]),
        ('t8110dart.c', [0, 0, 0]),
        ('pmap.c / pmap_data.c', [0, 0, 0]),
    ]:
        rows = [v for k, v in mh.items() if k.startswith(prefix)]
        ck(len(rows) == 1, f'mnem_hash row present for {prefix}')
        ck(rows[0]['new_mnem_hash_counts_hops_27_0_to_b1_b1_to_b2_b2_to_b3'] == expected_deltas, f'mnem_hash deltas zero for {prefix}')
        ck(len(set(rows[0]['funcs_per_build_27_0_b1_b2_b3'])) == 1, f'constant tagged function count for {prefix}')

    # 3. 118-kext per-module invariants + aggregate consistency
    kb = ev['kext_b2b3_full_clean_diff']
    per = kb['per_kext']
    ck(len(per) == 118 and kb['hash_diff_population_breakdown']['hash_changed_non_kernel_reviewed_with_clean_hexrays'] == 118,
       'exactly 118 non-kernel changed kexts reviewed')
    names = [r['kext'] for r in per]
    ck(len(set(names)) == 118 and 'com.apple.kernel' not in names, '118 unique non-kernel kext names')

    sum_keys = ['funcs_a', 'funcs_b', 'matched', 'identical', 'imm_only', 'callee_only', 'flow_diff', 'unmatched_a', 'unmatched_b']
    recomputed = {k: 0 for k in sum_keys}
    for r in per:
        ck(r['identical'] + r['imm_only'] + r['callee_only'] + r['flow_diff'] == r['matched'], f"{r['kext']} bucket sum")
        ck(r['matched'] + r['unmatched_a'] == r['funcs_a'] and r['matched'] + r['unmatched_b'] == r['funcs_b'],
           f"{r['kext']} total funcs accounting")
        ck(r['flow_diff_eq_0'] == (r['flow_diff'] == 0), f"{r['kext']} flow_diff_eq_0 flag consistent")
        ck(r['uat_string_set_equal'] is True and r['uat_new_string_count_b3'] == 0, f"{r['kext']} UAT string set equality")
        ck(r['uat_tagged_func_count_b2'] == r['uat_tagged_func_count_b3'], f"{r['kext']} UAT tagged func count equal")
        for k in sum_keys:
            recomputed[k] += r[k]

    for k in sum_keys:
        ck(recomputed[k] == kb['totals'][k], f'aggregate sum matches for {k}')
    ck(sum(1 for r in per if r['flow_diff'] == 0) == kb['kexts_with_flow_diff_eq_0'] == 78, 'kexts with flow_diff==0 count')
    ck(sum(1 for r in per if r['flow_diff'] <= 5) == kb['kexts_with_flow_diff_le_5'] == 98, 'kexts with flow_diff<=5 count')
    ck(sum(1 for r in per if r['flow_diff'] > 50) == kb['kexts_with_flow_diff_gt_50'] == 2, 'kexts with flow_diff>50 count')
    ck(kb['total_new_uat_strings_in_b3_across_118_kexts'] == 0 and kb['kexts_with_uat_string_set_change_b2_to_b3'] == 0,
       'global zero new UAT strings across 118 kexts')
    hp = kb['hash_diff_population_breakdown']
    ck(hp['zero_function_count_no_code_segment'] + hp['nonzero_kexts_with_zero_function_hash_change'] + hp['hash_changed_including_kernel'] == hp['total_kexts_in_hash_diff_list'] == 251,
       '251-kext population partition sums correctly')

    # 4. Early transitions and AGXG14P spot-check invariants
    ag = ev['early_kext_transitions_27_0_to_b1_and_b1_to_b2']['agxg14p_b1_b2_hexrays_clean_diff_summary']
    ck(ag['identical'] + ag['imm_only'] + ag['callee_only'] + ag['flow_diff'] == ag['matched'], 'AGXG14P b1->b2 bucket sum')
    ck(ev['early_kext_transitions_27_0_to_b1_and_b1_to_b2']['agxg14p_b1_b2_uat_event_counter_or_agxk_uat_functions_in_flow_diff'] == 0,
       'AGXG14P UAT string functions not in flow_diff')
    dart = ev['early_kext_transitions_27_0_to_b1_and_b1_to_b2']['dart_kext_flow_change_counts']
    ck(dart['27_0_to_b1']['com.apple.driver.AppleT8110DART'] == 0 and dart['b1_to_b2']['com.apple.driver.AppleT8110DART'] == 0,
       'AppleT8110DART zero flow_change on both early hops')

    # 5. Final verdict / privacy flags
    sp = ev['claims_correction_and_final_verdict']['sptm_b3_patch_surface_verdict']
    ck(sp['xnu_or_kext_new_uat_endpoints_found'] == 0 and len(sp['sptm_changed_functions_b2_b3']) == 6
       and len(sp['firmware_uat_changed_functions']) == 3 and len(sp['dt_new_properties_on_b3_d27ap']) == 3,
       'three-piece-set verdict structure intact')

    # 6. Privacy / leak scan on published files in this directory (patterns built via concatenation to avoid self-match)
    forbiddens = [
        '000081' + '10-',
        '/Use' + 'rs/',
        'qwa' + 'na',
        'SPTM_COMPLETE_' + 'LEDGER',
        '/Library/Caches/' + 'com.apple.xbs/',
    ]
    udid_re = re.compile('000081' + r'\d{2}-[0-9A-Fa-f]{16}')
    for fn in sorted(os.listdir(HERE)):
        if not fn.endswith(('.json', '.py', '.md')):
            continue
        txt = open(os.path.join(HERE, fn), encoding='utf-8').read()
        ck(not udid_re.search(txt), f'no device UDID pattern in {fn}')
        for tok in forbiddens:
            ck(tok not in txt, f'no forbidden token in {fn}: {tok!r}')

    return passed


def engine_smoke_test():
    """End-to-end smoke test of pseudocode_db_clean_diff.py on tiny synthetic SQLite DBs."""
    engine_path = os.path.join(HERE, 'pseudocode_db_clean_diff.py')
    spec = importlib.util.spec_from_file_location('pc_clean_smoke', engine_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    def mkdb(path, rows):
        c = sqlite3.connect(path)
        c.execute('CREATE TABLE funcs (ea TEXT, name TEXT, size INT, insns INT, pseudo TEXT, mnem_hash TEXT, strings TEXT)')
        for i, (mh, pseudo, strs) in enumerate(rows):
            c.execute('INSERT INTO funcs VALUES (?,?,?,?,?,?,?)',
                      (hex(0x1000 + i * 0x100), 'sub_%x' % (0x1000 + i * 0x100), 64, 20, pseudo, mh, json.dumps(strs)))
        c.commit()
        c.close()

    with tempfile.TemporaryDirectory() as td:
        pa = os.path.join(td, 'a.db')
        pb = os.path.join(td, 'b.db')
        out = os.path.join(td, 'out.json')
        rows_a = [
            ('mh_identical_1', 'x = a + 1;\nreturn x;', []),
            ('mh_imm_1', 'x = a + 4;\nreturn x;', []),
            ('mh_flow_1', 'if ( a )\n{\nx = 1;\n}\nreturn x;', ['flow_string_alpha']),
            ('mh_only_a', 'return 9;', []),
        ]
        rows_b = [
            ('mh_identical_1', 'x = a + 1;\nreturn x;', []),
            ('mh_imm_1', 'x = a + 8;\nreturn x;', []),
            ('mh_flow_1', 'if ( a )\n{\nx = 2;\nx = x + a;\n}\nreturn x + 1;', ['flow_string_alpha']),
            ('mh_new_b_long', 'if ( b )\n{\nx = 7;\n}\nreturn b + x;', ['hello_new_unique_literal_12345']),
        ]
        mkdb(pa, rows_a)
        mkdb(pb, rows_b)
        s = mod.diff_module_db('smoke', pa, pb, out)
        assert s['matched'] == 3, s
        assert s['identical'] == 1 and s['imm_only'] == 1 and s['flow_diff'] == 1, s
        assert s['unmatched_a'] == 1 and s['unmatched_b'] == 1, s
        j = json.load(open(out))
        assert j['complete'] and j['cv'] == 2
        # cached run must return identical summary without recomputing
        s2 = mod.diff_module_db('smoke', pa, pb, out)
        assert s2 == s
    return True


def main():
    self_test = '--self-test' in sys.argv
    ev = json.load(open(EVIDENCE_PATH, encoding='utf-8'))
    n = check_invariants(ev)
    print(f'[VERIFY] evidence invariants & privacy checks: {n}/{n} PASS')

    if self_test:
        tampers = []
        # 1. corrupt kext bucket sum
        t1 = copy.deepcopy(ev)
        t1['kext_b2b3_full_clean_diff']['per_kext'][0]['identical'] += 1
        tampers.append(('kext identical+1 breaks bucket identity', t1))
        # 2. inject a fake new UAT string count
        t2 = copy.deepcopy(ev)
        t2['kext_b2b3_full_clean_diff']['per_kext'][5]['uat_new_string_count_b3'] = 1
        tampers.append(('nonzero new UAT string count rejected', t2))
        # 3. corrupt XNU flow_diff count
        t3 = copy.deepcopy(ev)
        t3['xnu_full_kernel_clean_diff']['b1_to_b2']['flow_diff'] += 1
        tampers.append(('XNU flow_diff+1 breaks bucket identity', t3))
        # 4. fake a nonzero mnemonic-hash delta on IOUAT
        t4 = copy.deepcopy(ev)
        t4['mnem_hash_continuity'][0]['new_mnem_hash_counts_hops_27_0_to_b1_b1_to_b2_b2_to_b3'] = [0, 1, 0]
        tampers.append(('IOUAT nonzero mnem_hash delta rejected', t4))

        ok = 0
        for label, tj in tampers:
            try:
                check_invariants(tj)
            except CheckFailure:
                ok += 1
                print(f'[SELF-TEST] rejected as expected: {label}')
            else:
                print(f'[SELF-TEST] FAILED to reject: {label}')
        print(f'[SELF-TEST] tamper rejection: {ok}/{len(tampers)} PASS')
        assert ok == len(tampers)

        engine_smoke_test()
        print('[SELF-TEST] synthetic SQLite pseudocode_db_clean_diff engine smoke test: PASS')


if __name__ == '__main__':
    main()
