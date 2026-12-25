"""Official synthetic run of SPEC_evidence.md section 9. Written before any official number. Resumes by chunk.
python official.py [studies] [workers]; pass or fail is decided by criteria() only."""
import sys, os, json, time, hashlib
for v in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS'): os.environ[v] = '1'
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor, as_completed
import numpy as np, pandas as pd
import gen as g, final as F
HERE = Path(__file__).resolve().parent; SC = g.OUT.parent / 'scored'
FILES = ('settings.json', 'settings_extra.json', 'settings_shift.json', 'settings_stress.json', 'settings_adverse.json')

def load(): return [dict(s, file=f) for f in FILES for s in json.loads((HERE / f).read_text())]
def code_tag():
    h = hashlib.sha256()
    for f in ('gen.py', 'analyse.py', 'final.py', 'calibration.json', 'layout.csv', *FILES): h.update((HERE / f).read_bytes())
    return h.hexdigest()

def unit(t):
    sc, c, tag = t; out = SC / f"{sc['id']:02d}_{c:03d}.csv"
    if out.exists():
        d = pd.read_csv(out)
        if len(d) == g.CH and (d.tag == tag).all(): return sc['name'], d
    f = g.OUT / g.chunk(({k: v for k, v in sc.items() if k != 'file'}, c, tag))
    d = F.job((sc, f))[1].assign(tag=tag); tmp = out.with_suffix('.tmp'); d.to_csv(tmp, index=False); os.replace(tmp, out)
    if c >= 1: f.unlink()                       # scored; chunk 0 stays as evidence, the seed makes the others again
    return sc['name'], d

def criteria(m, sets):
    null = [s['name'] for s in sets if s['name'].startswith('null')]; ret = [s['name'] for s in sets if 'retain' in s['name']]
    first = [s['name'] for s in sets if s['name'].startswith('null') and s['file'] != 'settings_adverse.json']
    adv = [n for n in null if n not in first]; loss = [s['name'] for s in sets if s['name'] not in null + ret]
    assert (len(null), len(ret), len(first), len(adv)) == (46, 6, 37, 9)
    top = lambda n, c: (m.loc[n, c].max(), m.loc[n, c].idxmax())
    r = [('false loss above 20%, 46 null', *top(null, 'lost20'), '<=', .06), ('false loss above 20%, 6 retain', *top(ret, 'lost20'), '<=', .06),
         ('false keeps above 80%, 6 retain', *top(ret, 'kept k30'), '<=', .06), ('any false trend, 37 null', *top(first, 'trend any'), '<=', .06),
         ('any false selector, 37 null', *top(first, 'sel any'), '<=', .06), ('any false cell, 37 null', *top(first, 'cell any'), '<=', .06),
         ('any false trend, 9 adverse (no bar)', *top(adv, 'trend any'), 'report', np.nan),
         ('loss above 20% found', m.loc['x2 at 120', 'lost20'], 'x2 at 120', '>=', .75), ('trend found', m.loc['x2 at 120', 'trend less'], 'x2 at 120', '>=', .80),
         ('wrong direction, settings with a loss', *(lambda w: (w.max(), w.idxmax()))((m['trend any'] - m['trend less']).loc[loss]), '<=', .01)]
    t = pd.DataFrame(r, columns='check value setting rule bar'.split())
    t['pass'] = [{'<=': v <= b, '>=': v >= b}.get(o, '') for v, o, b in zip(t.value, t.rule, t.bar)]; return t

if __name__ == '__main__':
    N = int(sys.argv[1]) if len(sys.argv) > 1 else 2000; W = int(sys.argv[2]) if len(sys.argv) > 2 else 20
    print(sys.executable, np.__version__, pd.__version__); g.OUT.mkdir(parents=True, exist_ok=True); SC.mkdir(exist_ok=True); tag = code_tag(); print('tag', tag)
    sets = load(); tasks = [(s, c, tag) for c in range(N // g.CH) for s in sets]; res = {}; t0 = time.time()
    with ProcessPoolExecutor(W) as ex:
        for i, fu in enumerate(as_completed([ex.submit(unit, t) for t in tasks]), 1):
            n, d = fu.result(); res.setdefault(n, []).append(d.drop(columns='tag'))
            if i % 100 == 0: print(i, '/', len(tasks), round(time.time() - t0), 's', flush=True)
    m = pd.DataFrame({s['name']: pd.concat(res[s['name']]).mean() for s in sets}).T; m['studies'] = [sum(map(len, res[s['name']])) for s in sets]
    assert (m.studies == N).all(); m.index.name = 'setting'; end = '' if N == 2000 else f'_pilot{N}'
    m.to_csv(SC.parent / f'official_settings{end}.csv'); t = criteria(m, sets); t.to_csv(SC.parent / f'official_criteria{end}.csv', index=False)
    pd.set_option('display.width', 200, 'display.max_columns', 20, 'display.max_colwidth', 60); print(t.to_string()); print('done', round(time.time() - t0), 's')
