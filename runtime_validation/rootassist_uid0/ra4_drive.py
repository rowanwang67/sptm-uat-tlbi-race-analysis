#!/usr/bin/env python3
"""
RootAssist v4 (RA4_UID0_V4N) driver — strict D-37b / D-56 / D-58 discipline:
- Verifies BuildVersion == 24A437 before any RPC (and after when phone reachable).
- Single persistent HostClient(port=8975); sends ONLY ping + status Lua + ONE u4_ra4_run RPC.
- NEVER closes an unhealthy/timed-out socket: retains strong global references to both
  HostClient and its raw socket object so Python GC can NEVER close() it (no RST / sbflush risk).
- NEVER sends cleanup RPC on error/timeout.
- Uses only benign read-only devicectl process queries (independent CoreDevice channel) to wake
  dtappserviced (the daemon serving devicectl `processes` listprocesses) so its threads return to user space and deliver the injected AST_GUARD.
"""
import json, os, subprocess, sys, threading, time

UDID = os.environ.get('RA4_UDID', '<YOUR_DEVICE_UDID>')  # set RA4_UDID env var or edit
HERE = os.path.dirname(os.path.abspath(__file__))
# Point PYTHONPATH to a directory containing Terminus's host_client.py (not included in this repo)
sys.path.insert(0, os.environ.get('RA4_HOST_CLIENT_DIR', os.path.join(HERE, '..', '..', 'terminus_port')))
from host_client import HostClient

_KEEP_ALIVE_REFS = []  # GC-shield for dirty sockets (D-37b)


def build_version():
    return subprocess.check_output(
        ['ideviceinfo', '-u', UDID, '-k', 'BuildVersion'], text=True, timeout=15
    ).strip()


def devicectl_identifier():
    """Resolve CoreDevice identifier for our UDID via read-only list devices."""
    out_json = '/tmp/ra4_devices_list.json'
    try:
        if os.path.exists(out_json):
            os.remove(out_json)
        subprocess.run(['xcrun', 'devicectl', 'list', 'devices', '--json-output', out_json],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=25)
        if os.path.exists(out_json):
            j = json.load(open(out_json))
            devs = (j.get('result') or {}).get('devices') or []
            for d in devs:
                hp = d.get('hardwareProperties') or {}
                if hp.get('udid') == UDID and d.get('identifier'):
                    return d['identifier']
    except Exception as e:
        print('[devicectl] identifier lookup error:', e)
    return UDID


def query_processes_once(dev_id, want_dt=True):
    """Run one read-only devicectl process query. Returns (ok, dt_pid_or_0, summary)."""
    out_json = '/tmp/ra4_proc_list.json'
    try:
        if os.path.exists(out_json):
            os.remove(out_json)
        cmd = ['xcrun', 'devicectl', 'device', 'info', 'processes', '--device', dev_id]
        # --json-output is supported by devicectl process info on recent Xcode; fallback plain text if rc!=0
        cmd_j = cmd + ['--json-output', out_json]
        r = subprocess.run(cmd_j, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
        dt_pid = 0
        count = 0
        if os.path.exists(out_json):
            try:
                j = json.load(open(out_json))
                procs = ((j.get('result') or {}).get('runningProcesses')) or []
                count = len(procs)
                for p in procs:
                    nm = str(p.get('executable', ''))
                    if 'dtdeviceinfod' in nm or str(p.get('name', '')) == 'dtdeviceinfod':
                        dt_pid = int(p.get('processIdentifier') or p.get('pid') or 0)
                        break
            except Exception:
                pass
        if r.returncode != 0:
            # Fallback plain text query (still read-only process listing) for wake-up effect
            subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
            return (True, 0, 'plain-query rc=%d' % r.returncode)
        return (True, dt_pid, 'procs=%d' % count)
    except Exception as e:
        return (False, 0, 'err=%s' % e)


def query_lockstate_once(dev_id):
    """Hit dtdeviceinfod's REAL launchd MachService com.apple.coredevice.feature.getlockstate.

    Root cause from offline plist verification (dtdeviceinfod.plist):
    dtdeviceinfod only serves getauthlistingidentifiers / getdeviceinfo / getdisplayinfo /
    getlockstate / querymobilegestalt / monitormotion / displayinfoupdates / streamstandbystate.
    'devicectl device info processes' never messages dtdeviceinfod, so sleeping threads stayed asleep.
    'lockState' returns in ~0.17s and delivers a real Mach message to dtdeviceinfod (~5-6 Hz sustained).
    Plain output (no --json-output) avoids temp-file races and keeps it minimal/read-only.
    """
    t0 = time.time()
    try:
        r = subprocess.run(
            ['xcrun', 'devicectl', 'device', 'info', 'lockState', '--device', dev_id],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5)
        return (r.returncode == 0, time.time() - t0, 'rc=%d' % r.returncode)
    except Exception as e:
        return (False, time.time() - t0, 'err=%s' % e)


def cli_opt(name, default=None):
    if name in sys.argv:
        i = sys.argv.index(name)
        if i + 1 < len(sys.argv):
            return sys.argv[i + 1]
    return default

def main():
    thread_index = int(cli_opt('--thread-index', '2'))
    forced_pid = int(cli_opt('--pid', '0'))
    only_a = ('--only-stage-a' in sys.argv)
    bv = build_version()
    assert bv == '24A437', 'BuildVersion mismatch %s' % bv
    print('Pre-check BuildVersion =', bv)

    hint_pid = 0
    dev_id = UDID
    stop_evt = threading.Event()

    if forced_pid > 1:
        hint_pid = forced_pid
    if '--no-devicectl' not in sys.argv:
        dev_id = devicectl_identifier()
        print('devicectl target identifier =', dev_id)
        # Wake dtdeviceinfod via its REAL MachService (lockState) and get its PID via process list.
        for i in range(3):
            lok, ldt, lsumm = query_lockstate_once(dev_id)
            print('[lockState warm %d] ok=%s dt=%.3fs %s' % (i + 1, lok, ldt, lsumm))
        for i in range(3):
            ok, pid_v, summ = query_processes_once(dev_id)
            print('[devicectl pre %d] ok=%s dt_pid=%s %s' % (i + 1, ok, pid_v, summ))
            if pid_v:
                hint_pid = pid_v
                break
            time.sleep(1.5)

        def _wake_loop():
            while not stop_evt.is_set():
                try:
                    query_processes_once(dev_id)
                except Exception:
                    pass
                stop_evt.wait(2.0)

        wt = None  # Start devicectl wake-ups ONLY after TRO/INJECT window (ADAM rule)

    if forced_pid > 1:
        hint_pid = forced_pid

    c = HostClient(port=8975, timeout=300)
    healthy = False
    result = None
    try:
        p = c.ping()
        print('ping pid=%s unsafe_krw=%s carrier_active=%s' % (
            p.get('pid'), p.get('unsafe_krw'), p.get('carrier_active')))
        st_raw = c.lua('return u4_ra4_status()')
        st = json.loads(st_raw[st_raw.index('{'):])
        print('status:', json.dumps(st))
        if st.get('marker') != 'RA4_UID0_V4N':
            print('Installed Terminus is NOT RA4_UID0_V4N; aborting cleanly without opening carrier.')
            healthy = True
            return
        if '--status-only' in sys.argv:
            healthy = True
            return

        if '--verify-only' in sys.argv:
            tok = cli_opt('--token', '')
            print('Running standalone local verify-only for token substring %s ...' % tok)
            out = c.lua("return u4_ra4_verify_root_token('%s')" % tok, timeout=60)
            result = json.loads(out[out.index('{'):])
            with open(os.path.join(HERE, 'ra4_verify_only_result.json'), 'w') as f:
                json.dump(result, f, ensure_ascii=False, indent=2)
            healthy = True
            print('--- VERIFY ONLY ---')
            print(json.dumps(result, ensure_ascii=False, indent=2)[:3000])
            return
        print('Invoking single-shot u4_ra4_run(hint=%d, threadIndex=%d, onlyA=%d) ...' % (hint_pid, thread_index, only_a))
        t_start = time.time()
        stop_evt.clear()
        wake_stats = {'n': 0, 'ok': 0, 'max_s': 0.0}
        def _delayed_wake_loop():
            # Hammer dtdeviceinfod's REAL MachService (getlockstate) back-to-back (~5-6 Hz).
            # Messages arriving on its MachServices make sleeping threads runnable -> context switch
            # merges thread->ast into local CPU's cpu_pending_ast -> eret runs ast_taken -> AST_GUARD.
            stop_evt.wait(0.2)
            while not stop_evt.is_set():
                try:
                    # processes directly drives dtappserviced's listprocesses feature (verified from DDI plist+binary)
                    ok2, _, _ = query_processes_once(dev_id)
                    dt = 0.0
                    wake_stats['n'] += 1
                    if ok2:
                        wake_stats['ok'] += 1
                except Exception:
                    pass
                stop_evt.wait(0.03)
        if '--no-devicectl' not in sys.argv and not only_a:
            wthread = threading.Thread(target=_delayed_wake_loop, daemon=True)
            wthread.start()
        out = c.lua('return u4_ra4_run(%d, %d, %d)' % (hint_pid, thread_index, 1 if only_a else 0), timeout=300)
        elapsed = time.time() - t_start
        stop_evt.set()
        time.sleep(0.3)
        result = json.loads(out[out.index('{'):])
        result['mac_elapsed_s'] = round(elapsed, 2)
        result['wake_stats'] = wake_stats
        print('[wake_stats] processes count=%d ok=%d' % (wake_stats['n'], wake_stats['ok']))
        with open(os.path.join(HERE, 'ra4_run_result.json'), 'w') as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        healthy = True
        print('--- SUMMARY ---')
        keys = ['marker', 'ok', 'fuse_ok', 'fuse_disarmed', 'close_clean_verified', 'active_after',
                'unsafe_krw_after', 'elapsed_ms', 'stageA_ok', 'stageA_clean_for_stageB',
                'dt_pid', 'dt_uid', 'stageB_ok', 'stageB_skipped', 'stageB_error', 'error']
        for k in keys:
            if k in result:
                print('  %s: %s' % (k, result[k]))
        for att in result.get('stageB_attempts', []):
            print('  [attempt] comm=%s pid=%s ctid=%s sbM1=%s act=%s ok=%s guard_received=%s restore_verified=%s uid=%s euid=%s' % (att.get('tried_comm'), att.get('tried_pid'), att.get('tried_ctid'), att.get('tried_sb_minus1'), att.get('tried_act_hits'), att.get('ok'), att.get('guard_received'), att.get('restore_verified'), att.get('getuid'), att.get('geteuid')))
            for sl in att.get('steps', [])[-5:]:
                print('      step:', sl)
        if result.get('dt_candidates') is not None:
            print('  dt_candidates:', result.get('dt_candidates'))
        print('  all_proc_count:', result.get('all_proc_count'), 'root_cand_pool_size:', result.get('root_cand_pool_size'))
        if result.get('best_remote_getuid') is not None:
            print('  best_remote_getuid=%s best_remote_geteuid=%s' % (result.get('best_remote_getuid'), result.get('best_remote_geteuid')))
        for tc in (result.get('top_root_candidates') or [])[:12]:
            print('    topcand:', tc)
        for rc in (result.get('root_census') or [])[:30]:
            print('    uid0proc:', rc.get('comm'), 'pid=%s'%rc.get('pid'), 'sb=%s'%rc.get('sb_minus1'), 'thr=%s'%rc.get('n_threads'), 'cand=%s'%rc.get('cand_added'))
        for stg in ('stageA', 'stageB'):
            if stg in result:
                d = result[stg]
                print('  [%s] ok=%s restore_verified=%s helper_joined=%s wake_joined=%s' % (
                    stg, d.get('ok'), d.get('restore_verified'),
                    d.get('helper_joined'), d.get('wake_joined')))
                if stg == 'stageB' and result.get('local_root_file_verify'):
                    print('      local_root_file_verify:', json.dumps(result.get('local_root_file_verify'), ensure_ascii=False))
                for kk in ('getpid_ret', 'getpid_expected', 'getuid', 'geteuid',
                           'docs_proof_open_fd', 'docs_proof_write_ret', 'docs_proof_chown_rc',
                           'local_stat_uid', 'local_stat_mode', 'local_content_match'):
                    if kk in d:
                        print('      %s: %s' % (kk, d[kk]))
                for sline in d.get('steps', [])[-12:]:
                    print('      step:', sline)
    finally:
        stop_evt.set()
        if healthy:
            try:
                c.close()
            except Exception:
                pass
        else:
            # D-37b: keep socket open forever from our side; GC-proof reference retention.
            _KEEP_ALIVE_REFS.append((c, getattr(c, 'sock', None)))
            print('[!] RPC did not complete cleanly — socket RETAINED un-closed per D-37b (no close(), no cleanup RPC).')

    try:
        bv2 = build_version()
        print('Post-action BuildVersion =', bv2)
    except Exception as e:
        print('Post-action BuildVersion check error:', e)


if __name__ == '__main__':
    main()
