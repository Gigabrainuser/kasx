import os, sys, json, time
os.environ['BASE_URL']='https://api.kaspa.org'
open(os.path.expanduser('~/.nownodes_key'),'w').write(os.environ.get('NOW_KEY','x'))
import kas_lib as K
K.B2=1<<252
j=int(sys.argv[1]); STEP=int(os.environ.get('STEP','5'))
import glob
fs=sorted([q for q in glob.glob('shards/*') if os.path.isfile(q)], key=lambda q:int(os.path.basename(q).split('.')[0]))
addrs=[]
for i,f in enumerate(fs):
    if i%STEP!=j: continue
    addrs += [l.split('\t')[0].strip() for l in open(f) if l.strip()]
print('job',j,'addrs',len(addrs),flush=True)
for a in addrs:
    try:
        pr=K.pairs_for(a)
        if len(pr)<100: print('SKIP',a,len(pr),flush=True); time.sleep(1); continue
        need=120 if len(pr)>=120 else len(pr)
        tp=[((e*K.INV64)%K.N,(s*K.INV64)%K.N) for e,s in pr[:need]]
        pk=K.b32decode(a); hit=False
        for d in K.attack2(tp,40):
            if any(min((s-e*d)%K.N,K.N-(s-e*d)%K.N)>=(1<<252) for e,s in tp): continue
            if K.mul(d)[0]==int.from_bytes(pk,'big'):
                json.dump({'addr':a,'d':f'{d:064x}'},open(f'KKEY_{a[:12]}.json','w'))
                print('*** HIT',a,f'{d:064x}',flush=True); hit=True; break
        if not hit: print('NONE',a,len(pr),flush=True)
        time.sleep(1)
    except Exception as ex: print('ERR',a,str(ex)[:100],flush=True)
