import subprocess, json, sys, os, glob
import kas_lib as K
run=sys.argv[1] if len(sys.argv)>1 else open('run_id').read().strip()
def sh(c): return subprocess.run(c,shell=True,capture_output=True,text=True).stdout
r=json.loads(sh(f'gh api repos/Gigabrainuser/kasx/actions/runs/{run}'))
print('run',run,'status',r.get('status'),'conclusion',r.get('conclusion'))
d=json.loads(sh(f'gh api repos/Gigabrainuser/kasx/actions/runs/{run}/jobs'))
st={}
for j in d['jobs']: st[j['status']]=st.get(j['status'],0)+1
print('jobs',st)
os.makedirs('keys',exist_ok=True)
for j in d['jobs']:
    if j.get('conclusion') and '(' in j['name']:
        n=j['name'].split('(')[1].split(')')[0]
        sh(f'gh run download {run} -n keys-{n} -D keys 2>/dev/null')
ks=sorted(set(glob.glob('keys/**/KKEY_*.json',recursive=True)))
print('key files',len(ks))
for f in ks:
    j2=json.load(open(f)); dd=int(j2['d'],16)
    print(' ',os.path.basename(f),'VERIFY',K.mul(dd)[0]==int.from_bytes(K.b32decode(j2['addr']),'big'))
