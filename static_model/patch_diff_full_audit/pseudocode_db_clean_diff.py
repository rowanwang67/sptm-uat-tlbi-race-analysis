#!/usr/bin/env python3
"""
Portable clean Hex-Rays pseudocode.db diff engine (stdlib only; cache_version = 2).

Expected input SQLite schema (exported from IDA Pro after full auto-analysis + decompilation):
    CREATE TABLE funcs (
        ea TEXT PRIMARY KEY,   -- hex address string, e.g. '0xfffffff00a...'
        name TEXT,             -- function name (sub_... for stripped kernelcaches)
        size INTEGER,          -- function size in bytes
        insns INTEGER,         -- instruction count
        pseudo TEXT,           -- Hex-Rays C pseudocode text
        mnem_hash TEXT,        -- hash of the machine-code mnemonic sequence
        strings TEXT           -- JSON array of string literals referenced by the function
    );

Usage:
    python3 pseudocode_db_clean_diff.py <module_label> <old_pseudocode.db> <new_pseudocode.db> <out.json>

This script is read-only against the input .db files and writes its result atomically to <out.json>.
Re-running with an existing complete cv=2 <out.json> skips recomputation by design (deterministic cache).
"""

import sqlite3, json, os, re, difflib, hashlib
from collections import defaultdict

CACHE_VER = 2

def load_pdb(path):
    c = sqlite3.connect('file:' + path + '?mode=ro', uri=True)
    rows = c.execute('select ea, name, size, insns, pseudo, mnem_hash, strings from funcs').fetchall()
    c.close()
    funcs = []
    for ea, name, size, ins, ps, mh, strs in rows:
        ea_i = int(ea, 16)
        funcs.append({'ea': ea_i, 'name': name, 'size': size or 0, 'ins': ins or 0, 'pseudo': ps or '',
                      'mh': mh or '', 'strs': json.loads(strs or '[]')})
    return funcs

SYM_HEX = re.compile(r'\b(?:sub|loc|off|qword|dword|xmmword|oword|word|byte|unk|stru|asc|algn)_[0-9A-Fa-f]+\b')
BIG_HEX = re.compile(r'0[xX][0-9A-Fa-f]{6,}(?:ULL|LL|U)?')
BUILD_TMP = re.compile(r'/Library/Caches/com\.apple\.xbs/[0-9A-Fa-f-]+/TemporaryDirectory\.[A-Za-z0-9]+')
CALL_SUB = re.compile(r'\bsub_[0-9A-Fa-f]+\b')
SUB_EA = re.compile(r'sub_([0-9A-Fa-f]{6,})')
DECL_KW = re.compile(r'^(?:unsigned|signed|const|__int|char\b|int\b|long\b|short\b|bool\b|float\b|double\b|size_t\b|u?int\d+_t\b|_QWORD|_DWORD|_BYTE|_OWORD|_OWORD|struct\b|enum\b|void\s*\*|float\d+x\d+_t|int\d+x\d+_t|uint\d+x\d+_t|\w+\s*\*?\s*\w+\[)')

def clean_body_lines(pseudo):
    raw = (pseudo or '').splitlines()
    out = []
    for i, ln in enumerate(raw):
        st = ln.strip()
        if not st: continue
        # strip trailing // register comments
        code = re.sub(r'//[^\n]*$', '', ln).rstrip()
        cs = code.strip()
        if not cs: continue
        # variable declarations: ends with ';', starts with type keyword, and no '=' or '(' call
        if cs.endswith(';') and DECL_KW.match(cs) and '=' not in cs and '(' not in cs:
            continue
        # pure line number argument lines inside panic macros
        if re.match(r'^\d{1,6}\)?,?$', cs):
            prev_txt = ' '.join(x.strip() for x in raw[max(0, i-6):i])
            if ':%d' in prev_txt:
                out.append('<LINE>'); continue
        out.append(cs)
    s = '\n'.join(out)
    s = BUILD_TMP.sub('SRCROOT', s)
    # collapse full build paths in strings down to basename for noise-free compare (keep last two path segments)
    s = re.sub(r'"(?:SRCROOT)?/[^"]*/([^/"]+\.(?:cpp|c|h))"', r'"FILE:\1"', s)
    s = re.sub(r'"Darwin Kernel Version[^"]*"', '"VERSTR"', s)
    # mask line numbers on same line after "file.c"
    s = re.sub(r'("\s*,\s*"[A-Za-z0-9_.-]+\.(?:c|cpp|m|h)"\s*,\s*)\d{1,6}', r'\1<LINE>', s)
    s = SYM_HEX.sub('SYM', s)
    s = BIG_HEX.sub('ADDR', s)
    s = s.replace('&SYM', 'SYM')
    # local var canonical order in body only
    vm = {}; am = {}; lm = {}
    s = re.sub(r'\bv\d+\b', lambda m: vm.setdefault(m.group(0), 'V%d' % (len(vm)+1)), s)
    s = re.sub(r'\ba\d+\b', lambda m: am.setdefault(m.group(0), 'A%d' % (len(am)+1)), s)
    s = re.sub(r'\bLABEL_\d+\b', lambda m: lm.setdefault(m.group(0), 'L%d' % (len(lm)+1)), s)
    return s.splitlines()

def diff_module_db(kname, b2_pdb, b3_pdb, out_path):
    if os.path.exists(out_path):
        try:
            j = json.load(open(out_path))
            if j.get('complete') and j.get('cv') == CACHE_VER:
                return j['summary']
        except Exception: pass
    F1 = load_pdb(b2_pdb); F2 = load_pdb(b3_pdb)
    by_idx1 = {i: F1[i] for i in range(len(F1))}
    # Match by mnem_hash groups first
    g1 = defaultdict(list); g2 = defaultdict(list)
    for i, f in enumerate(F1): g1[f['mh']].append(i)
    for i, f in enumerate(F2): g2[f['mh']].append(i)
    m12 = {}; used2 = set()
    # unique mh 1-to-1 first
    for mh, l1 in g1.items():
        l2 = g2.get(mh, [])
        if len(l1) == 1 and len(l2) == 1:
            m12[l1[0]] = l2[0]; used2.add(l2[0])
    # equal-size groups paired by order + string overlap preference
    for mh, l1 in g1.items():
        rem1 = [i for i in l1 if i not in m12]
        rem2 = [i for i in g2.get(mh, []) if i not in used2]
        if len(rem1) == len(rem2) and len(rem1) <= 50 and rem1:
            # greedy by string overlap within same mh (deterministic)
            for i1 in rem1:
                s1 = set(F1[i1]['strs'])
                best = None; bov = -1
                for i2 in rem2:
                    if i2 in used2: continue
                    ov = len(s1 & set(F2[i2]['strs']))
                    if ov > bov: bov = ov; best = i2
                if best is not None:
                    m12[i1] = best; used2.add(best)
    # fuzzy remaining by pseudo token similarity (bounded via string inverted index)
    rem1 = [i for i in range(len(F1)) if i not in m12]
    rem2 = [i for i in range(len(F2)) if i not in used2]
    inv_s = defaultdict(list)
    for i2 in rem2:
        for s in F2[i2]['strs']:
            if len(s) >= 6: inv_s[s].append(i2)
    m12_idx = {}
    # Sort rem2 for deterministic candidate cap; build size buckets for no-string helpers
    rem2_sorted = sorted(rem2, key=lambda i2: F2[i2]['ins'])
    for i1 in rem1:
        cand = set()
        for s in F1[i1]['strs']:
            if len(s) >= 6:
                for i2 in inv_s.get(s, []):
                    if i2 in rem2 and i2 not in used2: cand.add(i2)
        if len(cand) < 12:
            # add size-proximate unmatched functions (bounded 60) so no-string helpers are always matchable
            ins1 = F1[i1]['ins']
            pool = sorted(rem2_sorted, key=lambda i2: (abs(F2[i2]['ins'] - ins1), i2))
            added = 0
            for i2 in pool:
                if i2 in used2: continue
                if abs(F2[i2]['ins'] - ins1) > max(24, int(ins1 * 0.5)): break
                cand.add(i2); added += 1
                if added >= 60: break
        best = None; br = 0.0
        body1 = clean_body_lines(F1[i1]['pseudo'])
        for i2 in sorted(cand)[:90]:
            if i2 in used2: continue
            r = difflib.SequenceMatcher(None, body1, clean_body_lines(F2[i2]['pseudo']), autojunk=False).ratio()
            if r > br: br = r; best = i2
        if best is not None and br >= 0.62:
            m12[i1] = best; used2.add(best)
    m21 = {v: k for k, v in m12.items()}
    ea1_to_i = {f['ea']: i for i, f in enumerate(F1)}
    ea2_to_i = {f['ea']: i for i, f in enumerate(F2)}
    # canonical call id for pair = A-index of matched counterpart
    def resolve_calls(lines, is_a):
        out = []
        for ln in lines:
            def rep(m):
                ea = int(m.group(1), 16)
                if is_a:
                    idx = ea1_to_i.get(ea)
                    return ('CP%d' % idx) if idx is not None else 'CEXT'
                else:
                    idx2 = ea2_to_i.get(ea)
                    ai = m21.get(idx2) if idx2 is not None else None
                    return ('CP%d' % ai) if ai is not None else 'CEXT'
            out.append(CALL_SUB.sub(rep, ln))
        return out

    identical = 0; imm_only = []; callee_only = []; flow_diff = []
    for i1, i2 in m12.items():
        a = clean_body_lines(F1[i1]['pseudo']); b = clean_body_lines(F2[i2]['pseudo'])
        ra = resolve_calls(a, True); rb = resolve_calls(b, False)
        if ra == rb: identical += 1; continue
        # callee-only: strip CP\d+ only (and CEXT)
        def nc(ts): return [re.sub(r'CP\d+|CEXT', 'CP', t) for t in ts]
        if nc(ra) == nc(rb):
            callee_only.append({'a': hex(F1[i1]['ea']), 'b': hex(F2[i2]['ea']), 'strs': F1[i1]['strs'][:5], 'n': F1[i1]['ins']})
            continue
        # imm-only: strip numbers on lines that still have same skeleton ignoring digits
        def ns(ts): return [re.sub(r'\d+(?:LL|U)?', 'N', t) for t in nc(ts)]
        if ns(ra) == ns(rb):
            diff = [l for l in difflib.unified_diff(a, b, n=0, lineterm='') if l.startswith(('+','-')) and not l.startswith(('+++','---'))]
            # filter line-only diff if diff without <LINE> noise
            imm_only.append({'a': hex(F1[i1]['ea']), 'b': hex(F2[i2]['ea']), 'strs': F1[i1]['strs'][:6], 'n': F1[i1]['ins'], 'd': diff[:20]})
            continue
        diff = [l for l in difflib.unified_diff(a, b, n=0, lineterm='') if l.startswith(('+','-')) and not l.startswith(('+++','---'))]
        flow_diff.append({'a': hex(F1[i1]['ea']), 'b': hex(F2[i2]['ea']), 'strs': F1[i1]['strs'][:8], 'strs_new': [s for s in F2[i2]['strs'] if s not in F1[i1]['strs']][:8],
                         'n1': F1[i1]['ins'], 'n2': F2[i2]['ins'], 'nd': len(diff), 'd': diff[:40]})

    summ = {'funcs_a': len(F1), 'funcs_b': len(F2), 'matched': len(m12), 'identical': identical,
            'imm_only': len(imm_only), 'callee_only': len(callee_only), 'flow_diff': len(flow_diff),
            'unmatched_a': len(F1) - len(m12), 'unmatched_b': len(F2) - len(m12)}
    obj = {'complete': True, 'cv': CACHE_VER, 'summary': summ, 'flow': flow_diff, 'imm_sample': imm_only[:200],
           'callee_only_count': len(callee_only),
           'unmatched_b_strong': [{'ea': hex(F2[i]['ea']), 'ins': F2[i]['ins'], 'strs': F2[i]['strs'][:8], 'pseudo': F2[i]['pseudo'][:1500]}
                                  for i in range(len(F2)) if i not in m21 and F2[i]['ins'] >= 15][:120]}
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    tmp = out_path + '.tmp'
    json.dump(obj, open(tmp, 'w'), ensure_ascii=False)
    os.replace(tmp, out_path)
    return summ

if __name__ == '__main__':
    import sys
    k, p2, p3, op = sys.argv[1:5]
    print(k, json.dumps(diff_module_db(k, p2, p3, op)))
