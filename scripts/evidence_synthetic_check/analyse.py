"""Every test on the SAME synthetic studies of gen.py.   python analyse.py [workers] -> cells.csv (one row per setting and method)"""
import os, sys, json, time
os.environ.update(dict.fromkeys(("OMP_NUM_THREADS","OPENBLAS_NUM_THREADS","MKL_NUM_THREADS"),"1")); sys.dont_write_bytecode=True
sys.path.insert(0,os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','..','src'))
import numpy as np, pandas as pd, warnings; warnings.filterwarnings('ignore')
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import gen as g
HERE=g.HERE; NC=30; XK=g.X[g.SEL_K[:,1]]; N_PRIMARY=200
W_TREND=XK/(XK**2).sum()                      # slope through the origin on ln(39/k), mean of the five selectors
HASC=np.array([len(c)>0 for c in g.CTRL])
def flips(m): return 1.-2*((np.arange(2**(m-1))[:,None]>>np.arange(m))&1)      # half of the patterns: |sum| has the same value for s and -s
def groups(code): u,c=np.unique(code,return_inverse=True); return np.eye(len(u))[c]
def maxt(D,E,one=False,mean=False):
    """Step-down max-T: D attacks x columns, E attacks x groups; whole groups flip in all columns together. one: H1 mean < 0."""
    G=E.T@D
    if mean: G=G/E.sum(0)[:,None]
    F=flips(E.shape[1]); u=F@G/np.sqrt((G**2).sum(0)+1e-300); obs=u[0].copy()                    # row 0 = no flip
    if one: u=np.r_[-u,u]; obs=-obs
    else: u=np.abs(u); obs=np.abs(obs)
    o=np.argsort(-obs); suf=np.maximum.accumulate(u[:,o[::-1]],1)[:,::-1]
    p=np.empty(len(o)); p[o]=np.maximum.accumulate((suf>=obs[o]-1e-10).mean(0)); return p
def both(D,keep,**k):
    Ed,Ec=groups(g.DEV[keep]),groups(g.CAP[keep]); return maxt(D,Ed,**k),maxt(D,Ec,**k)
XM=np.zeros((6,NC)); XM[g.SEL_K[:,1],np.arange(NC)]=1/5                 # mean over selectors at each k
import itertools
MATCH=np.array([m for m in itertools.product(*[np.flatnonzero(g.CAP==c) for c in np.unique(g.CAP)]) if len(set(g.DEV[list(m)]))==len(m)])
SUBSETS={'':np.ones(g.n,bool),' -Port_train':~g.a.capture_id.str.contains('Port_Scan_train').to_numpy(),' -OS_train':~g.a.capture_id.str.contains('OS_Scan_train').to_numpy()}
def sequence(ok): return np.cumprod(ok).astype(bool)                     # fixed sequence: stop at the first failure
def final(o,z,i,sc,aff):
    """Candidate procedures on X (and W beside it)."""
    for m in ('X','W'):
        E=z['own_'+m][i].astype(float); D=E[:,1:]-E[:,:1]; Q=z['ctl_'+m][i].astype(float); R=D-(Q[:,1:]-Q[:,:1])
        for sub,keep in SUBSETS.items():
            if m=='W' and sub: continue
            d=D[keep]; T=(d@W_TREND)[:,None]; a,c=both(T,keep); pt=max(a[0],c[0]); neg=T.mean()<0
            T5=np.stack([d[:,g.SEL_K[:,0]==q]@(g.X/(g.X**2).sum()) for q in range(5)],1); a,c=both(T5,keep); p5=np.maximum(a,c); a,c=both(d,keep); pc=np.maximum(a,c)
            for lab,lev in (('05',.05),('32',.032)):
                t=pt<=lev; s5=(p5<=lev)&t; cc=(pc<=lev)&s5[g.SEL_K[:,0]]; n5=f'{m}{sub} FINAL{lab}'
                o[n5+' trend|less']=t&neg; o[n5+' trend|rej']=t; o[n5+' selectors|rejshare']=s5.mean(); o[n5+' cells|rejshare']=cc.mean()
                o[n5+' selectors|anyrej']=s5.any()
                if aff.any(): o[n5+' cells|found']=(cc&(d.mean(0)<0))[aff].mean()
                if (~aff).any(): o[n5+' cells|any']=cc[~aff].any()
                sa=np.array([aff[g.SEL_K[:,0]==q].any() for q in range(5)])
                if sa.any(): o[n5+' selectors|found']=(s5&(T5.mean(0)<0))[sa].mean()
                if (~sa).any(): o[n5+' selectors|any']=s5[~sa].any()
            if m=='X' and not sub:
                F=flips(MATCH.shape[1]); o['X trend 2 x mean matching|rej']=2*np.mean([(np.abs(F@T[q,0])>=abs(T[q,0].sum())-1e-10).mean() for q in MATCH])<=.05
        TR=(R[HASC]@W_TREND)[:,None]; a,c=both(TR,HASC); own=(D@W_TREND)[:,None]; a2,c2=both(own,SUBSETS['']); po=max(a2[0],c2[0])
        for nm,pg in (('dev',a[0]),('both',max(a[0],c[0]))):
            g_=(po<=.032)&(pg<=.05)&(own.mean()*TR.mean()>0); o[f'{m} trend both32 + control guard {nm}|rej']=g_; o[f'{m} trend both32 + control guard {nm}|less']=g_&(own.mean()<0)
    E=z['own_X'][i].astype(float); al=SUBSETS['']
    for r in (.8,.5):
        M=E[:,1:]-r*E[:,:1]; K=M@XM.T; a,c=both(-K,al,one=True)             # retained: mean of M above 0
        raw=np.array([max(*(v[0] for v in both(-K[:,[q]],al,one=True))) for q in range(6)]); cell=np.array([max(*(v[0] for v in both(-M[:,[q]],al,one=True))) for q in range(NC)]).reshape(5,6)
        kaff=np.array([aff[g.SEL_K[:,1]==q].any() for q in range(6)])
        for lab,lev in (('05',.05),('32',.032)):
            q=sequence(raw<=lev); o[f'retain {r} by k {lab}|levels']=q.sum(); o[f'retain {r} by k {lab}|k6']=q[-1]; o[f'retain {r} by k {lab}|k30']=q[0]
            q=np.array([sequence(v) for v in cell<=lev]); o[f'retain {r} by selector {lab}|levels']=q.sum(1).mean(); o[f'retain {r} by selector {lab}|any k30']=q[:,0].any()
        lo=((M*XK).sum(1)/XK.sum())[:,None]; a,c=both(lo,al,one=True); o[f'lost more than {1-r:.1f}, trend 05|rej']=max(a[0],c[0])<=.05; o[f'lost more than {1-r:.1f}, trend 32|rej']=max(a[0],c[0])<=.032
    o['mean X39|v']=E[:,0].mean(); o['ratio of means|v']=E[:,1:].mean()/E[:,0].mean() if abs(E[:,0].mean())>1 else np.nan; o['ratio of means k6|v']=(E[:,1:]@XM[5]).mean()/E[:,0].mean() if abs(E[:,0].mean())>1 else np.nan
def analyse(path,sc):
    z=np.load(path); k39=np.ones(NC)
    aff=~np.isclose(np.array(sc['dk'],float)*np.ones(NC),sc['d39']); rows=[]
    n=len(z['d'])
    def rec(o,name,p,sign=None,lev=.05):
        r=p[:NC]<=lev; o[name+'|any']=r.any() if not aff.all() else np.nan
        if aff.any(): r2=r&(sign[:NC]<0) if sign is not None else r; o[name+'|found']=r2[aff].mean()
        if aff.any() and not aff.all(): o[name+'|any']=r[~aff].any()
        elif not aff.any(): o[name+'|any']=r.any()
        else: o[name+'|any']=np.nan
    al=np.ones(g.n,bool)
    for i in range(n):
        o={}
        def full(name,D,keep,trendmore=False):
            D=D[keep]; s=D.mean(0); d,c=both(D,keep); b=np.maximum(d,c)
            rec(o,name+' dev',d,s); rec(o,name+' cap',c,s); rec(o,name+' both',b,s); rec(o,name+' both32',b,s,.032)
            T=(D@W_TREND)[:,None]; td,tc=both(T,keep); tb=max(td[0],tc[0]); ts=T.mean()<0
            for v,q in (('dev',td[0]),('both',tb)): o[f'{name} trend {v}|rej']=q<=.05; o[f'{name} trend {v}|less']=(q<=.05)&ts
            o[f'{name} trend both32|rej']=tb<=.032; o[f'{name} trend both32|less']=(tb<=.032)&ts
            if trendmore:
                D31=np.c_[D,T]; d,c=both(D31,keep); b31=np.maximum(d,c); rec(o,name+' both+trend31',b31,np.r_[s,T.mean()]); o[f'{name} trend in31|rej']=b31[-1]<=.05
                rec(o,name+' both after trend',np.where(tb<=.05,b,1.),s); rec(o,name+' both 0.025 split',b,s,.025)
                T5=np.stack([D[:,g.SEL_K[:,0]==q]@(g.X/(g.X**2).sum()) for q in range(5)],1); d,c=both(T5,keep); q5=np.maximum(d,c)<=.05
                o[f'{name} five selector trends|any']=q5.any(); o[f'{name} five selector trends|found']=q5.mean() if aff.any() else np.nan
                d,c=both(D,keep,mean=True); rec(o,name+' both, group means',np.maximum(d,c),s)
        for m in g.MEAS:
            E=z['own_'+m][i].astype(float); D=E[:,1:]-E[:,:1]; full(m,D,al,m in('X','W'))
            if m!='detpeak':
                Q=z['ctl_'+m][i].astype(float); R=Q[:,1:]-Q[:,:1]
                if m in('X','W','peak'): full(m+' minus control',D-R,HASC,m=='X'); full(m+' control only',R,HASC)
            if m in('X','W','probit'):                                              # minimum effect: E(k) < 0.8 E(39)
                M=E[:,1:]-.8*E[:,:1]; d,c=both(M,al,one=True); b=np.maximum(d,c); rec(o,m+' margin .8',b)
                o[m+' margin .8 all cells|any30']=(b<=.05).any(); T=((M*XK)@k39/XK.sum())[:,None]; d,c=both(T,al,one=True); o[m+' margin .8 trend|rej']=max(d[0],c[0])<=.05
        for lab,name in (('d','log delay'),('dg','log delay, activity censored')):
            E=np.log(z[lab][i].astype(float)); full(name,-(E[:,1:]-E[:,:1]),al)     # sign: later = less
        final(o,z,i,sc,aff); rows.append(o)
    return pd.DataFrame(rows)
def primary(path,sc,lab):
    """The A9 section 7 primary (iomt.analysis.stats.primary, read only) on the same studies, all 31 attacks matched."""
    from iomt import protocol as P; from iomt.analysis import stats as S
    cfg=P.load(); _,sels,ks=S._grid(cfg); assert list(ks)==g.KS.tolist(); z=np.load(path)
    cells=pd.DataFrame([(s,k) for s in sels for k in ks],columns=['selector','k'])
    fr=cells.merge(g.a[['attack_id','device_id']],how='cross').assign(detector=S.PRIMARY_DETECTOR,family=S.PRIMARY_FAMILY,not_confirmed=False,low_ceiling=False,matched=True)
    aff=~np.isclose(np.array(sc['dk'],float)*np.ones(NC),sc['d39']); rows=[]
    for i in range(len(z['d'])):
        d,m=z['d'+lab][i].astype(float),z['m'+lab][i]>0
        out=S.primary(fr.assign(rho=(d[:,1:]/d[:,:1]).T.ravel(),censored_k=m[:,1:].T.ravel(),censored_39=np.tile(m[:,0],NC)),cfg,n_boot=0,extras=False)
        r=(out.diff_result=='H0 rejected').to_numpy(); up=(out.hl_ratio>1).to_numpy(); nm='A9 primary' if not lab else 'A9 8(g) activity censored'
        o={nm+'|any':r[~aff].any() if (~aff).any() else np.nan,nm+'|untestable':1-out.testable_diff.mean(),nm+'|cens both':out.n_censored_both.mean()}
        if aff.any(): o[nm+'|found']=(r&up)[aff].mean()
        rows.append(o)
    return pd.DataFrame(rows)
def job(a):
    kind,path,sc,lab=a; return sc['name'],(analyse(path,sc) if kind=='e' else primary(path,sc,lab))
if __name__=='__main__':
    ss=json.loads((HERE/'settings.json').read_text()); e=HERE/'settings_extra.json'; ss+=json.loads(e.read_text()) if e.exists() else []; W=int(sys.argv[1]) if len(sys.argv)>1 else 16; t0=time.time(); jobs=[]
    for sc in ss:
        fs=sorted(g.OUT.glob(f"{sc['id']:02d}_???.npz")); jobs+=[('e',f,sc,'') for f in fs]+[('p',f,sc,l) for f in fs[:N_PRIMARY//g.CH] for l in('','g')]
    res={}
    with ProcessPoolExecutor(W) as ex:
        for name,t in ex.map(job,jobs): res.setdefault(name,{}).setdefault(t.columns[0].split('|')[0],[]).append(t)
    long=[]
    for name,parts in res.items():
        for ts in parts.values():
            t=pd.concat(ts,ignore_index=True).astype(float)
            for c in t: 
                v=t[c].dropna(); 
                if len(v): m,w=c.rsplit('|',1); long.append((name,m,w,v.mean(),v.std()/np.sqrt(len(v)),len(v)))
    out=pd.DataFrame(long,columns='setting method what value se n'.split()); tmp=g.OUT.parent/'cells.tmp'; out.to_csv(tmp,index=False); os.replace(tmp,g.OUT.parent/'cells.csv'); print('done',round(time.time()-t0),'s',len(out))
