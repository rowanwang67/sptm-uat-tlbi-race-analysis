#!/usr/bin/env python3
"""
Stdlib-only offline verifier for evidence_uid0_rootassist.json.

These JSONs record *ported reproductions* of Zichao-xu/ADAM's public borrowed-root
RemoteCall method on A15 (iPhone14,7) iOS 27.0 24A437. The method is credited to
Zichao-xu/ADAM and upstream authors; this script only checks evidence consistency
and privacy/credit hygiene of the published files.

Usage:
  python3 verify_uid0_rootassist.py
  python3 verify_uid0_rootassist.py --self-test   # also asserts tamper detection
"""
import copy
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EV_PATH = os.path.join(HERE, 'evidence_uid0_rootassist.json')
REPORT_PATH = os.path.join(HERE, 'A15_BORROWED_UID0_ROOTASSIST_24A437.zh-CN.md')
SUB_DIR = os.path.join(HERE, 'rootassist_uid0')

FORBIDDEN_PATTERNS = [
    '0000' + '8110',                   # personal device UDID fragment (concatenated to avoid self-literal)
    '3AD9' + 'B838',                   # CoreDevice pairing UUID fragment
    'qwq' + 'ana',                     # local account name
    '/Us' + 'ers/',                    # local home paths
    'SPTM_COMPLETE' + '_LEDGER',       # private full ledger file name
]


def verify_data(ev):
    checks = []

    def chk(name, cond):
        checks.append((name, bool(cond)))
        if not cond:
            raise AssertionError('check failed: %s' % name)

    chk('schema=1', ev.get('schema') == 1)
    chk('build=24A437 device block', (ev.get('device') or {}).get('build') == '24A437')
    chk('explicit ADAM attribution present', 'ADAM' in (ev.get('attribution') or ''))
    chk('explicit not-SPTM-bypass scope note', 'NOT an SPTM bypass' in (ev.get('scope_note') or ''))
    runs = ev.get('runs') or {}
    chk('two runs present', set(runs.keys()) == {'v4M_first_uid0', 'v4N_full_verified'})

    for key, marker, expect_pid in (('v4M_first_uid0', 'RA4_UID0_V4M', 1508),
                                   ('v4N_full_verified', 'RA4_UID0_V4N', 1590)):
        r = runs[key]
        p = key + '.'
        chk(p + 'marker', r.get('marker') == marker)
        chk(p + 'build 24A437', r.get('build') == '24A437')
        chk(p + 'fuse_ok & fuse_disarmed', r.get('fuse_ok') is True and r.get('fuse_disarmed') is True)
        chk(p + 'close_clean_verified', r.get('close_clean_verified') == 1)
        chk(p + 'active_after=0', r.get('active_after') == 0)
        chk(p + 'unsafe_krw_after=0', r.get('unsafe_krw_after') == 0)
        sa = r.get('stageA') or {}
        chk(p + 'stageA ok', r.get('stageA_ok') is True and sa.get('ok') is True)
        chk(p + 'stageA getpid exact self PID', sa.get('getpid_ret') == expect_pid and sa.get('getpid_expected') == expect_pid)
        chk(p + 'stageA restore_verified', sa.get('restore_verified') is True)
        sb = r.get('stageB') or {}
        chk(p + 'stageB target is dtappserviced pid 693', sb.get('tried_comm') == 'dtappserviced' and sb.get('tried_pid') == 693)
        chk(p + 'stageB target sandbox == -1 (unsandboxed)', sb.get('tried_sb_minus1') == 1)
        chk(p + 'stageB guard_received', sb.get('guard_received') is True)
        chk(p + 'stageB restore_verified', sb.get('restore_verified') is True)
        chk(p + 'stageB helper/wake joined', sb.get('helper_joined') is True and sb.get('wake_joined') is True and sb.get('dummy_mutex_safe') is True)
        chk(p + 'remote getuid=0 & geteuid=0', sb.get('getuid') == 0 and sb.get('geteuid') == 0)
        chk(p + 'root /private/var/root open fd >= 0', isinstance(sb.get('root_var_root_open_fd'), int) and sb.get('root_var_root_open_fd') >= 0)
        # Ensure no self uid spoof in proof text: target pid must be 693, not Terminus PID
        if key == 'v4M_first_uid0':
            chk(p + 'best_remote_getuid recorded 0 despite local stat miss', r.get('best_remote_getuid') == 0 and r.get('best_remote_geteuid') == 0)
            chk(p + 'run recorded elapsed_ms < 20000', 0 < int(r.get('elapsed_ms') or 0) < 20000)
        else:
            lv = r.get('local_root_file_verify') or {}
            vd = lv.get('verify_detail') or {}
            chk(p + 'top-level ok == 1', r.get('ok') == 1)
            chk(p + 'stageB_ok == 1', r.get('stageB_ok') is True and sb.get('ok') is True)
            chk(p + 'local_root_file_verify local_proof_ok', lv.get('local_proof_ok') == 1 and vd.get('local_proof_ok') == 1)
            chk(p + 'local stat st_uid == 0 and st_gid == 0', vd.get('st_uid') == 0 and vd.get('st_gid') == 0)
            chk(p + 'token_match flag true', vd.get('token_match') is True and vd.get('st_uid_is_0') is True)
            chk(p + 'sbx apply and restore readback ok', vd.get('sbx_apply_writes_ok') is True and vd.get('sbx_restore_ok') == 1)
            content = vd.get('content') or ''
            token = sb.get('token') or ''
            chk(p + 'file content contains exact run token', token and ('token=' + token) in content)
            chk(p + 'file content contains ruid=0 euid=0 pid=693', 'ruid=0 euid=0 pid=693' in content)
            m = re.search(r'^RA4UID0_([0-9a-f]{8})', token)
            chk(p + 'token PID hex prefix matches current Terminus PID 1590',
                bool(m) and int(m.group(1), 16) == expect_pid)
            chk(p + 'run elapsed_ms fast and positive', 0 < int(r.get('elapsed_ms') or 0) < 20000)
    return checks


def verify_static_files():
    paths = [EV_PATH, REPORT_PATH, __file__,
             os.path.join(SUB_DIR, 'ra_uid0_v4n_module.m'),
             os.path.join(SUB_DIR, 'ra4_drive.py')]
    for p in paths:
        if not os.path.exists(p):
            continue
        txt = open(p, encoding='utf-8').read()
        for pat in FORBIDDEN_PATTERNS:
            assert not re.search(pat, txt), 'forbidden private pattern %r found in %s' % (pat, os.path.basename(p))
    # Report must carry explicit non-original credit statement
    rep = open(REPORT_PATH, encoding='utf-8').read()
    assert '成果归属声明' in rep and '别人的' in rep and 'Zichao-xu/ADAM' in rep
    assert 'English Executive Summary' in rep
    # GPL subfolder must carry GPLv3 license and provenance header
    lic = open(os.path.join(SUB_DIR, 'LICENSE'), encoding='utf-8').read()
    assert 'GNU GENERAL PUBLIC LICENSE' in lic and 'Version 3' in lic
    mod = open(os.path.join(SUB_DIR, 'ra_uid0_v4n_module.m'), encoding='utf-8').read()
    assert 'SPDX-License-Identifier: GPL-3.0-or-later' in mod and 'Zichao-xu/ADAM' in mod
    assert 'u4_ra4_verify_root_token' in mod
    return len(paths)


def main():
    ev = json.load(open(EV_PATH, encoding='utf-8'))
    checks = verify_data(ev)
    nfiles = verify_static_files()
    print('[PASS] evidence checks: %d/%d PASS; privacy/credit static checks on %d files PASS'
          % (len(checks), len(checks), nfiles))
    if '--self-test' in sys.argv:
        passed_neg = 0
        # 1. Tamper uid to nonzero
        bad1 = copy.deepcopy(ev)
        bad1['runs']['v4N_full_verified']['local_root_file_verify']['verify_detail']['st_uid'] = 501
        # 2. Tamper token content
        bad2 = copy.deepcopy(ev)
        bad2['runs']['v4N_full_verified']['local_root_file_verify']['verify_detail']['content'] = 'stale'
        # 3. Tamper restore flag
        bad3 = copy.deepcopy(ev)
        bad3['runs']['v4M_first_uid0']['stageB']['restore_verified'] = False
        for i, b in enumerate((bad1, bad2, bad3), 1):
            try:
                verify_data(b)
            except AssertionError:
                passed_neg += 1
            else:
                raise SystemExit('self-test FAILED: tamper case %d was not caught' % i)
        print('[PASS] tamper self-test: %d/%d mutated payloads correctly rejected' % (passed_neg, 3))


if __name__ == '__main__':
    main()
