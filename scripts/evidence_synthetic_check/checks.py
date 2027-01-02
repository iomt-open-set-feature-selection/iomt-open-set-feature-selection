"""Self-checks of gen.py and analyse.py against the repository detector and brute force."""
import os, sys; sys.dont_write_bytecode=True; sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','..','src'))
import itertools, numpy as np, gen as g, analyse as A
from iomt.detectors.conformal_e import ConformalE
rng=np.random.default_rng(5); det=ConformalE()
# 1 the recursion with restarts gives the alarms of the repository detector
p=rng.random(3000)**1.15; F=det.thetas*p[:,None]**(det.thetas-1); want=det.alarms(F,g.H0)
S=np.zeros(5); t=0; got=[]
for i in range(3000):
    S=g.TH*p[i]**(g.TH-1)*(S+1); t+=1
    if .5*t+.5*S.mean()>=g.H0: got.append(i); S=np.zeros(5); t=0
assert len(want)>5 and np.array_equal(want,got)
# 2 W is a function of the number of blocks and sum(ln p) only; X = sum(-ln p - 1); peak is the detector statistic from an empty state
p=rng.random(12)**2; e=g.evid(np.log(p),12); F=det.thetas*p[:,None]**(det.thetas-1)
assert np.isclose(e['W'],np.log(F.prod(0).mean())) and np.isclose(e['X'],-np.log(p).sum()-12) and np.isclose(e['peak'],np.log(det.statistic_path(F).max()))
s=-np.log(p).sum(); assert np.isclose(e['W'],np.log(np.mean(det.thetas**12*np.exp((1-det.thetas)*s))))
# 3 step-down max-T equals a slow enumeration of all patterns, two-sided and one-sided
E=np.eye(6)[rng.integers(0,6,20)]; E=E[:,E.sum(0)>0]; D=rng.normal(size=(20,4))-.5; G=E.T@D
def slow(one):
    pats=np.array(list(itertools.product([1,-1],repeat=G.shape[0]))); sc=np.sqrt((G**2).sum(0)); f=(lambda x:-x) if one else np.abs
    u=f(pats@G/sc); o=f(G.sum(0)/sc); order=np.argsort(-o); out=np.empty(4); run=0
    for j in range(4): run=max(run,np.mean(u[:,order[j:]].max(1)>=o[order[j]]-1e-10)); out[order[j]]=run
    return out
assert np.allclose(A.maxt(D,E),slow(False)) and np.allclose(A.maxt(D,E,one=True),slow(True))
# 4 smallest p of each flip in the real layout
print('floors two-sided: device',A.maxt(np.ones((31,1)),A.groups(g.DEV))[0],'capture',A.maxt(np.ones((31,1)),A.groups(g.CAP))[0]); print('all checks pass')
