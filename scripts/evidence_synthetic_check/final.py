"""The complete proposed procedure on every saved study. Reference for SPEC_evidence.md.  python final.py -> final.csv"""
import json, itertools
import numpy as np, pandas as pd, analyse as A
from concurrent.futures import ProcessPoolExecutor
g=A.g; ALL=np.ones(31,bool); C=A.HASC; SEL=g.SEL_K[:,0]; KI=g.SEL_K[:,1]; LEV=1/32+1e-9; XK=A.XK
SLOPE=np.zeros((NC:=30,6)); SLOPE[:,0]=XK/(5*(g.X**2).sum())                               # column 0 all selectors, 1..5 each selector
for s in range(5): SLOPE[SEL==s,1+s]=g.X/(g.X**2).sum()
PORT=~g.a.capture_id.str.contains('Port_Scan_train').to_numpy(); OS=~g.a.capture_id.str.contains('OS_Scan_train').to_numpy()
def own(D,keep,**k): a,b=A.both(D[keep],keep,**k); return np.maximum(a,b)                  # both flips
def adj(D,keep,**k): keep=keep&C; return A.maxt(D[keep],A.groups(g.DEV[keep]),**k)          # device flips on the control-adjusted values
def procedure(E,Q,keep=ALL,guard=True):
    """E, Q: attacks x 31 arms, own and control evidence X. Returns the claims. (Version 1, final_v1.py, used scale Z and no silent rule.)"""
    D,R=(v[:,1:]-v[:,:1] for v in (E,E-Q)); T,TR=D@SLOPE,R@SLOPE; kc=keep&C
    silent=not guard or adj((D-R)@SLOPE[:,:1],keep)[0]>.05          # the controls themselves show no trend; if they do, nothing is claimed
    def ok(d,r):                                                                          # one family of columns, step-down max-T inside each test
        sg=np.sign(d[keep].mean(0)); o=own(d,keep)<=LEV
        if guard: o&=(adj(r,keep)<=.05)&(np.sign(r[kc].mean(0))==sg)&silent
        return o*sg
    t=ok(T[:,:1],TR[:,:1])[0]; s=ok(T[:,1:],TR[:,1:])*(t!=0); c=ok(D,R)*(s[SEL]!=0)
    out=dict(trend=t,sel=s,cell=c,silent=silent)
    M=lambda e:e[:,1:]-.8*e[:,:1]; wt=(XK/XK.sum())[:,None]
    L,LR=M(E)@wt,M(E-Q)@wt; out['lost20']=(t<0)&(own(L,keep,one=True)[0]<=LEV)&(not guard or adj(LR,keep,one=True)[0]<=.05)
    K,KR=M(E)@A.XM.T,M(E-Q)@A.XM.T
    lev=np.array([silent and own(-K[:,[i]],keep,one=True)[0]<=LEV and (not guard or adj(-KR[:,[i]],keep,one=True)[0]<=.05) for i in range(6)]); out['kept80']=np.cumprod(lev).astype(bool)
    return out
def job(a):
    sc,f=a; z=np.load(f); aff=~np.isclose(np.array(sc['dk'],float)*np.ones(30),sc['d39']); sa=np.array([aff[SEL==s].any() for s in range(5)]); rows=[]
    for i in range(len(z['d'])):
        v=[z[k][i].astype(float) for k in('own_X','ctl_X')]; o={}
        for nm,keep,gd in(('',ALL,True),('no guard ',ALL,False),('-Port ',PORT,True),('-OS ',OS,True)):
            r=procedure(*v,keep,gd); o[nm+'trend any']=r['trend']!=0; o[nm+'trend less']=r['trend']<0; o[nm+'lost20']=r['lost20']; o[nm+'kept levels']=r['kept80'].sum(); o[nm+'kept k30']=r['kept80'][0]; o[nm+'silent']=r['silent']
            if aff.any(): o[nm+'sel less']=(r['sel']<0)[sa].mean(); o[nm+'cell less']=(r['cell']<0)[aff].mean()
            if not aff.any(): o[nm+'sel any']=(r['sel']!=0).any(); o[nm+'cell any']=(r['cell']!=0).any()
            elif not aff.all(): o[nm+'cell any']=(r['cell']!=0)[~aff].any(); o[nm+'sel any']=(r['sel']!=0)[~sa].any() if (~sa).any() else np.nan
        rows.append({k:float(x) for k,x in o.items()})
    return sc['name'],pd.DataFrame(rows)
if __name__=='__main__':
    import sys; only=sys.argv[1:]; ss=[s for f in(only or('settings.json','settings_extra.json','settings_shift.json')) for s in json.load(open(f))]; res={}
    with ProcessPoolExecutor(16) as ex:
        for n,x in ex.map(job,[(s,f) for s in ss for f in sorted(g.OUT.glob(f"{s['id']:02d}_???.npz"))]): res.setdefault(n,[]).append(x)
    o=pd.DataFrame({n:pd.concat(v).mean() for n,v in res.items()}).T; o['studies']=[sum(map(len,v)) for v in res.values()]
    c=pd.read_csv('cells.csv',keep_default_na=False,na_values=['']); a9=c[c.method=='A9 primary'].pivot(index='setting',columns='what',values='value'); o['A9 cells']=a9.found; o['A9 any false']=a9['any']
    o.to_csv('final_'+only[0].split('_')[1].split('.')[0]+'.csv' if only else 'final.csv'); pd.set_option('display.width',250,'display.max_columns',50,'display.max_rows',99)
    n=[x for x in o.index if x.startswith('null')]; r=[x for x in o.index if x not in n]
    print(o.loc[n,['trend any','sel any','cell any','lost20','kept levels','kept k30','no guard trend any','no guard sel any','no guard cell any','no guard kept levels','-Port trend any','-OS trend any','silent','A9 any false','studies']].round(3).to_string())
    print('max over nulls',o.loc[n,['trend any','sel any','cell any']].max().round(4).to_dict())
    print(o.loc[r,['trend less','sel less','cell less','cell any','sel any','lost20','kept levels','kept k30','no guard trend less','no guard sel less','no guard cell less','no guard lost20','-Port trend less','-OS trend less','silent','A9 cells','studies']].round(3).to_string())
