import json, subprocess, sys
run=open('run_id').read().strip()
d=json.loads(subprocess.run(f'gh api repos/Gigabrainuser/kasx/actions/runs/{run}/jobs',
    shell=True,capture_output=True,text=True).stdout)
js=d.get('jobs',[])
done=[j for j in js if j.get('conclusion')]
run_=[j for j in js if j['status']=='in_progress']
q=[j for j in js if j['status']=='queued']
print('shards finished',len(done),'of',len(js))
print('approx addresses done',len(done)*125)
print('running',len(run_),'queued',len(q))
