"""One block-level synthetic generator. Delays (A9 rule) and every evidence measure come from the SAME p-values.

    python gen.py [--pilot]     -> data/<setting>_<chunk>.npz   (resumes; atomic writes)
Synthetic data only; attacks.csv gives structure. Exploratory seeds: SeedSequence([990001, setting, study]).
Each attack x arm (0 = 39 features, 1..30 = cells) x 5 seeds runs through the detector recursion of conformal_e:
359 lead-in blocks shared by the attacks of a device, the capture, restart after an alarm only.
"""
import os, sys, time, json, hashlib
os.environ.update(dict.fromkeys(("OMP_NUM_THREADS","OPENBLAS_NUM_THREADS","MKL_NUM_THREADS"),"1")); sys.dont_write_bytecode=True
import numpy as np, pandas as pd
from pathlib import Path
from scipy.special import ndtr
from scipy.signal import lfilter
from concurrent.futures import ProcessPoolExecutor, as_completed
HERE=Path(__file__).resolve().parent; OUT=HERE.parents[1]/'results'/'raw'/'evidence_synthetic_check'/'data'
TH=np.array([.15,.3,.5,.75,1.],np.float32); NC=30; S=5; NREF=4000; LEAD=359; KS=np.array([30,24,18,12,9,6]); X=np.log(39/KS)
a=pd.read_csv(HERE.parents[1]/'results'/'stage1'/'attacks.csv')
a=a[(a.family=='recon')&a.counts].sort_values('attack_id').reset_index(drop=True); n=len(a)
f0=a.first_attacker_packet_after_capture_start_s.to_numpy(); O=np.floor(f0).astype(int); NW=np.floor(a.capture_seconds.to_numpy()).astype(int)+1
CENS=np.minimum(1800,NW-O).astype(float); OFF=O%10; B0=O//10; LAST=f0+a.attacker_active_s.to_numpy()-O
B1=np.minimum(np.floor(f0+a.attacker_active_s.to_numpy()).astype(int)//10,NW//10-1); T=NW//10; TM=int(T.max()); B=B1-B0+1
assert n==31 and (CENS<=150).sum()==12
DEV=np.unique(a.device_id,return_inverse=True)[1]; CAP=np.unique(a.capture_id,return_inverse=True)[1]
CTRL=[[j for j in range(n) if j!=i and CAP[j]==CAP[i] and (B1[j]+1<B0[i] or B0[j]>B1[i])] for i in range(n)]
MEAS=['W','Wmax','peak','X','probit','detpeak']
SEL_K=np.array([(s,k) for s in range(5) for k in range(6)])      # cell -> selector, k index

def pval(z,u): return (np.floor(NREF*ndtr(-z))+u)/NREF
def evid(lp,b):
    """lp: (..., blocks) ln p in one window -> dict of measures, each (...)."""
    L=-lp; c=np.cumsum(L,-1)[...,None]; t=np.arange(1,b+1)[:,None]
    G=t*np.log(TH)+(1-TH)*c                                         # log of prod f_theta over blocks 1..t: only t and sum ln p enter
    m=G.max(-1,keepdims=True); w=np.log(np.exp(G-m).mean(-1))+m[...,0]
    A=np.zeros(lp.shape[:-1]+(5,)); pk=np.full(lp.shape[:-1],-np.inf)
    f=np.exp(np.log(TH)+(1-TH)*L[...,None])
    for i in range(b): A=f[...,i,:]*(A+1); pk=np.maximum(pk,.5*(i+1)+.5*A.mean(-1))
    p=np.exp(lp); from_p=ndtri_(p)
    return dict(W=w[...,-1],Wmax=w.max(-1),peak=np.log(pk),X=(L-1).sum(-1),probit=from_p.sum(-1))
from scipy.special import ndtri
def ndtri_(p): return -ndtri(np.clip(p,1e-9,1-1e-7))

def noise(rng,g,m,r,phi):
    """(g streams, 31 arms, 5 seeds, m blocks), unit variance; r = correlation between arms, 0.7 of the rest shared by seeds."""
    def e(*s,ph):
        x=rng.standard_normal(s+(m,),dtype=np.float32)
        if np.any(ph):
            ph=np.broadcast_to(ph,s); 
            for t in range(1,m): x[...,t]=ph*x[...,t-1]+np.sqrt(1-ph**2)*x[...,t]
        return x
    pa=np.r_[phi[0],np.full(NC,phi[1])][None,:]
    return (np.sqrt(r)*e(g,1,1,ph=min(phi))+np.sqrt(1-r)*(np.sqrt(.7)*e(g,NC+1,1,ph=pa[:,:,None])+np.sqrt(.3)*e(g,NC+1,S,ph=pa[:,:,None]))).astype(np.float32)

def study(sc,seed):
    rng=np.random.default_rng(np.random.SeedSequence([20261226,sc['id'],seed]))
    r=sc.get('r',.3); phi=sc.get('phi',(0.,0.)); nd,nc=DEV.max()+1,CAP.max()+1; k=np.arange(NC+1)>0
    h=H0*np.exp(rng.normal(0,.12,nd))[:,None]*np.exp(np.where(k,sc.get('hs',0.)+np.clip(rng.normal(0,.08,(nd,NC+1)),-.2,.2),0)); 
    # shifts of the k arms against 39 in the whole capture, attacker or not
    sh=(rng.normal(0,1,nc)[CAP]*sc.get('cap',0.)+rng.normal(0,1,nd)[DEV]*sc.get('dev',0.)+sc.get('glob',0.))[:,None]*k
    sh=sh+rng.normal(0,1,(nc,NC+1))[CAP]*sc.get('capcell',0.)*k+rng.normal(0,1,(n,NC+1))*sc.get('dxc',0.)*k
    # signal per attack and arm
    sev=np.exp(rng.normal(0,.25,nd)[DEV]+rng.normal(0,.35,n))[:,None]                  # log-delay SD about 0.5 and 0.7, as in the power script
    het=np.exp(k*(rng.normal(0,sc.get('het',.05),(nd,NC+1))[DEV]+rng.normal(0,.05,(n,NC+1))+rng.normal(0,1,nc)[CAP][:,None]*sc.get('capeff',0.)))
    size=np.r_[sc['d39'],np.array(sc['dk'],float)*np.ones(NC)]
    act=np.arange(TM)[None]>=B0[:,None]
    if not sc.get('throughout'): act=act&(np.arange(TM)[None]<=B1[:,None])
    if sc.get('late'):                                                                  # d39, dk = onset lag in blocks; strong signal afterwards
        lag=size[None]*sev**-2*het**-2; sig=np.where((np.arange(TM)-B0[:,None])[:,None]>=np.round(lag)[...,None],2.5,0.)*act[:,None]
    else: sig=(size[None]*sev*het)[...,None]*act[:,None]
    if sc.get('burst'): sig=sig*(rng.random((n,1,TM))<sc['burst'])*sc['mult']             # signal in a random share of the blocks
    # lead-in, one per device
    z=noise(rng,nd,LEAD,r,phi); A=np.zeros((nd,NC+1,S,5),np.float32); t=np.zeros((nd,NC+1,S),np.float32); hh=h[:,:,None]
    p=pval(z,rng.random(z.shape,dtype=np.float32))
    for i in range(LEAD):
        A=TH*p[...,i,None]**(TH-1)*(A+1); t+=1; al=.5*t+.5*A.mean(-1)>=hh; A[al]=0; t[al]=0
    A=A[DEV].copy(); t=t[DEV].copy(); hh=hh[DEV]
    z=noise(rng,n,TM,r,phi)+(sh[:,:,None]+sig)[:,:,None,:].astype(np.float32)
    if sc.get('grow'): z=z+(sc['glob']*sc['grow']*k)[None,:,None,None].astype(np.float32)*np.maximum(z-sh[:,:,None,None].astype(np.float32),0)   # common shift that grows with the score
    u=rng.random(z.shape,dtype=np.float32); q=np.floor(NREF*ndtr(-z))
    for i in range(n):                                                                  # earlier blocks of the attack are in the bag
        w=z[i,...,B0[i]:B1[i]+1]
        for j in range(1,B[i]): q[i,...,B0[i]+j]+=(w[...,:j]>w[...,j:j+1]).sum(-1)
    p=np.minimum((q+u)/NREF,1); lp=np.log(np.maximum(p,1e-12))
    first=np.full(t.shape,np.inf); dp=np.full(t.shape,-np.inf)
    b0=B0[:,None,None]; b1=B1[:,None,None]
    for i in range(TM):
        A=TH*p[...,i,None]**(TH-1)*(A+1); t+=1; s=.5*t+.5*A.mean(-1); al=s>=hh
        first=np.where(al&(i>=b0)&(i<T[:,None,None])&np.isinf(first),i,first); dp=np.where((i>=b0)&(i<=b1),np.maximum(dp,s),dp)
        A[al]=0; t[al]=0
    d=10*(first-b0)+10-OFF[:,None,None]
    out={}
    for lab,c in (('',CENS),('g',np.minimum(CENS,LAST+10))):                             # capture end, and 8(g): activity end plus one block
        c=c[:,None,None]; miss=~(d<=c); out['d'+lab]=np.where(miss,c,d).mean(-1); out['m'+lab]=miss.sum(-1)
    own={m:np.empty((n,NC+1)) for m in MEAS}; ctl={m:np.full((n,NC+1),np.nan) for m in MEAS[:-1]}
    for i in range(n):
        for m,v in evid(lp[i,...,B0[i]:B1[i]+1],B[i]).items(): own[m][i]=v.mean(-1)
        if CTRL[i]:
            for m,v in evid(lp[CTRL[i]][...,B0[i]:B1[i]+1],B[i]).items(): ctl[m][i]=v.mean((0,-1))
    own['detpeak']=np.log(dp).mean(-1)
    out|={'own_'+m:v for m,v in own.items()}|{'ctl_'+m:v for m,v in ctl.items()}
    return {k:v.astype(np.float32) for k,v in out.items()}

def renewal_arl(h,rng,N=400,M=2000):
    A=np.zeros((N,5)); t=np.zeros(N); c=0
    for i in range(M):
        p=pval(rng.standard_normal(N),rng.random(N)); A=TH*p[:,None]**(TH-1)*(A+1); t+=1; al=.5*t+.5*A.mean(-1)>=h; c+=al.sum(); A[al]=0; t[al]=0
    return N*M/c
def median_delay(delta,rng,N=3000,M=250,lag=0):
    """Median blocks to the first alarm at or after the origin, with the lead-in, when the signal never stops."""
    A=np.zeros((N,5)); t=np.zeros(N); out=np.full(N,np.inf)
    for i in range(-LEAD,M):
        z=rng.standard_normal(N)+(delta if i>=lag else 0); p=pval(z,rng.random(N)); A=TH*p[:,None]**(TH-1)*(A+1); t+=1
        al=.5*t+.5*A.mean(-1)>=H0; out=np.where(al&(i>=0)&np.isinf(out),i+1,out); A[al]=0; t[al]=0
        if i>=0 and not np.isinf(out).any(): break
    return np.median(out)
def calibrate():
    f=HERE/'calibration.json'
    if f.exists(): return json.loads(f.read_text())
    global H0; rng=np.random.default_rng(990000); g=np.arange(110,200,10.); v=np.array([renewal_arl(h,rng) for h in g]); H0=float(np.interp(180,v,g))
    ds=np.arange(0,3.01,.1); m=np.array([median_delay(x,rng) for x in ds]); ok=np.maximum.accumulate(m[::-1])[::-1]
    at=lambda b: float(np.interp(-b,-ok,ds))
    strong=float(median_delay(2.5,rng))
    c={'H0':H0,'arl':dict(zip(map(str,g),v.tolist())),'median_by_delta':dict(zip([f'{x:.1f}' for x in ds],m.tolist())),'delta':{str(b):at(b) for b in (3,6,7.5,9,12,15,18,24,36)},'strong_delay':strong}
    f.write_text(json.dumps(c,indent=1)); return c
C=calibrate() if (HERE/'calibration.json').exists() or __name__=='__main__' else None
if C: H0=C['H0']; D=C['delta']; d=lambda b:D[str(b)]

def settings():
    d12,d24,d6,d15,d18,d3,d75,d9=(d(b) for b in (12,24,6,15,18,3,7.5,9)); lg=C['strong_delay']
    by_k=lambda f:[f(k) for _,k in SEL_K]
    grad=by_k(lambda k:float(np.interp(12*2**(X[k]/X[-1]),[12,15,18,24],[d12,d15,d18,d24])))
    s=[('null',d12,d12,{}),('null r.7',d12,d12,dict(r=.7)),('null nosig',0,0,{}),('null nosig h+20%',0,0,dict(hs=.18)),
       ('null cap.2',d12,d12,dict(cap=.2)),('null cap.4',d12,d12,dict(cap=.4)),('null dev.4',d12,d12,dict(dev=.4)),('null cap.4 dev.4',d12,d12,dict(cap=.4,dev=.4)),
       ('null global.3',d12,d12,dict(glob=.3)),('null nosig global.3',0,0,dict(glob=.3)),('null AR nosig',0,0,dict(phi=(.3,.6))),('null AR',d12,d12,dict(phi=(.3,.6))),
       ('null capcell.4',d12,d12,dict(capcell=.4)),('null effect varies by capture.2',d12,d12,dict(capeff=.2)),('null late',12-lg,12-lg,dict(late=1)),
       ('x1.25 at 120',d12,d15,{}),('x1.25 at 60',d6,d75,{}),
       ('x2 at 120',d12,d24,{}),('x2 at 60',d6,d12,{}),('x1.5 at 120',d12,d18,{}),('x2 at 30',d3,d6,{}),
       ('x2 at 120 het.2',d12,d24,dict(het=.2)),('x2 at 120 r.7',d12,d24,dict(r=.7)),('x2 at 120 cap.2',d12,d24,dict(cap=.2)),('x2 at 120 cap.4',d12,d24,dict(cap=.4)),
       ('graded to x2 at 120',d12,grad,{}),('x2 at k<=12, 120',d12,by_k(lambda k:d24 if KS[k]<=12 else d12),{}),('one selector x2 at 120',d12,[d24 if s==0 else d12 for s,_ in SEL_K],{}),
       ('x2 at 120 throughout',d12,d24,dict(throughout=1)),('late x2 at 120',12-lg,24-lg,dict(late=1)),('late x2 at 60',6-lg,12-lg,dict(late=1)),('x2 at 120 het.2 cap.2',d12,d24,dict(het=.2,cap=.2))]
    return [dict(id=i,name=x[0],d39=x[1],dk=x[2],**x[3]) for i,x in enumerate(s)]
CH=50
def chunk(task):
    sc,c,tag=task; f=OUT/f"{sc['id']:02d}_{c:03d}.npz"
    try:
        with np.load(f) as z:
            if str(z['tag'])==tag: return f.name
    except (OSError,ValueError,KeyError): pass
    r=[study(sc,c*CH+i) for i in range(CH)]
    tmp=f.with_suffix('.tmp.npz'); np.savez(tmp,tag=tag,**{k:np.stack([x[k] for x in r]) for k in r[0]}); os.replace(tmp,f); return f.name
if __name__=='__main__':
    print(sys.executable); print(json.dumps({k:C[k] for k in('H0','delta','strong_delay')})); ss=settings()
    if '--pilot' in sys.argv:
        t0=time.time(); x=study(ss[17],0); study(ss[17],1); print('s per study',(time.time()-t0)/2); print({k:v.shape for k,v in x.items()})
        print('median delay 39/k',np.median(x['d'][:,0]),np.median(x['d'][:,1:]),'missed',(x['m']>0).mean(0)[:3]); sys.exit()
    tag=hashlib.sha256(Path(__file__).read_bytes()+(HERE/'calibration.json').read_bytes()).hexdigest()
    OUT.mkdir(parents=True,exist_ok=True); (OUT.parent/'settings.json').write_text(json.dumps(ss,indent=1))
    N=int(sys.argv[1]) if len(sys.argv)>1 else 400; W=int(sys.argv[2]) if len(sys.argv)>2 else 16
    tasks=[(s,c,tag) for c in range(-(-N//CH)) for s in ss]; t0=time.time()
    with ProcessPoolExecutor(W) as ex:
        for i,fu in enumerate(as_completed([ex.submit(chunk,x) for x in tasks])):
            fu.result()
            if i%20==0: print(i+1,'/',len(tasks),round(time.time()-t0),'s',flush=True)
