"""A change of the recording that lowers only high scores, and only in the smaller sets (settings_tail.json).
python tail.py [studies] [workers]   -> tail_<seed>_n<studies>.csv for each of the two seeds
gen.py stays as it is, because its SHA-256 is published. This script changes the text of gen.study() when it starts."""
import sys, json, hashlib, inspect
from concurrent.futures import ProcessPoolExecutor
import numpy as np, pandas as pd
import gen as g, final as F

SEEDS = (77412025, 31415926); RAW = g.OUT.parent
# the one added line: in the k arms, the part of every score above thr is made smaller by the share tail
TAIL = "if sc.get('tail'): z=z-(sc['tail']*k)[None,:,None,None].astype(np.float32)*np.maximum(z-sc['thr'],0).astype(np.float32)"
src = inspect.getsource(g.study)
for old, new in (("[20261226,", "[sc['first_seed'],"), ("    if sc.get('grow'):", f"    {TAIL}\n    if sc.get('grow'):")):
    assert src.count(old) == 1, old
    src = src.replace(old, new)
exec(src, g.__dict__)                   # at import: each spawned worker imports this file and needs the change too

def job(task):
    sc, c, tag = task
    g.OUT = RAW / f"tail_{sc['first_seed']}"; g.OUT.mkdir(parents=True, exist_ok=True)
    f = g.OUT / g.chunk((sc, c, tag)); z = np.load(f); X = z['own_X'].astype(float); o = F.job((sc, f))[1]
    w = np.r_[0, g.X[g.SEL_K[:, 1]] / (5 * g.X.sum())]                  # weights of the loss over the 30 cells
    C = z['ctl_X'].astype(float)
    o['Xk'] = (X @ w).mean(1); o['X39'] = X[:, :, 0].mean(1); o['DCw'] = np.nanmean(C @ w - C[:, :, 0], 1)
    return sc['name'], o

if __name__ == '__main__':
    N = int(sys.argv[1]) if len(sys.argv) > 1 else 1000; W = int(sys.argv[2]) if len(sys.argv) > 2 else 12
    assert N and N % g.CH == 0, f"studies: a multiple of {g.CH}"
    code = hashlib.sha256(b''.join((g.HERE / f).read_bytes() for f in ('gen.py', 'tail.py', 'calibration.json', 'settings_tail.json'))).hexdigest()
    settings = json.loads((g.HERE / 'settings_tail.json').read_text())
    print(sys.executable, np.__version__, pd.__version__)
    with ProcessPoolExecutor(W) as ex:
        for seed in SEEDS:
            res = {}
            for name, o in ex.map(job, [(s | {'first_seed': seed}, c, f'{code} {seed}') for c in range(N // g.CH) for s in settings]):
                res.setdefault(name, []).append(o)
            m = pd.DataFrame({n: pd.concat(v).mean() for n, v in res.items()}).T; m['ratio'] = m.Xk / m.X39; m['n'] = N
            m.to_csv(RAW / f'tail_{seed}_n{N}.csv'); print('seed', seed); print(m[['lost20', 'trend any', 'ratio', 'n']].round(4).to_string())
