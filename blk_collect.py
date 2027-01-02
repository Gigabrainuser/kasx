import os
import sys, sqlite3, time
if os.environ.get('NOW_KEY'): open(os.path.expanduser('~/.nownodes_key'),'w').write(os.environ['NOW_KEY'])
import kas_lib as K
HOST="31.40.198.105"; PORT=16110
db=sqlite3.connect('kaspa_sigs.db')
db.executescript("""
CREATE TABLE IF NOT EXISTS out(txid TEXT, idx INT, script TEXT, amt INT, PRIMARY KEY(txid,idx));
CREATE TABLE IF NOT EXISTS pair(pub TEXT, r TEXT, s TEXT, e TEXT);
CREATE INDEX IF NOT EXISTS ip ON pair(pub);
CREATE TABLE IF NOT EXISTS map(pub TEXT PRIMARY KEY, addr TEXT);
""")
import subprocess, json
NKEY=open(os.path.expanduser('~/.nownodes_key')).read().strip()
def fetch_tx(tid):
    r=subprocess.run(['curl','-4','-sS','-m','20','-H','api-key: '+NKEY,f'https://kas.nownodes.io/transactions/{tid}'],capture_output=True,text=True).stdout
    try: t=json.loads(r)
    except Exception: return False
    if not isinstance(t,dict): return False
    for i,o in enumerate(t.get('outputs') or []):
        spk=o.get('script_public_key') or (o.get('scriptPublicKey') or {}).get('scriptPublicKey') if isinstance(o.get('scriptPublicKey'),dict) else o.get('script_public_key')
        if spk:
            db.execute("INSERT OR REPLACE INTO out VALUES(?,?,?,?)",(tid,i,spk,int(o.get('amount') or 0)))
            ad=o.get('script_public_key_address')
            if ad and len(spk)==68 and spk.startswith('20') and spk.endswith('ac'):
                db.execute("INSERT OR REPLACE INTO map VALUES(?,?)",(spk[2:66],ad))
    return True

os.environ['BASE_URL']='https://kas.nownodes.io'
if len(sys.argv)>1 and sys.argv[1]: h=sys.argv[1]
else:
    h=K.kas('/info/blockdag')['tipHashes'][0]
LIM=int(sys.argv[2]) if len(sys.argv)>2 else 2000
pairs=0; outs=0; fails=0
for n in range(LIM):
    try: resp=K.kas(f"/blocks?lowHash={h}&includeBlocks=true&includeTransactions=true")
    except Exception as e: print('err',repr(e)[:80],flush=True); break
    bs=(resp or {}).get('blocks') or []
    if not bs:
        fails+=1
        if fails>=8: print('no block',repr(resp)[:120],flush=True); break
        time.sleep(3); continue
    fails=0
    blk=bs[0]
    for tx in blk.get('transactions') or []:
        tid=(tx.get('verboseData') or {}).get('transactionId')
        if not tid: continue
        for i,o in enumerate(tx.get('outputs') or []):
            spk=(o.get('scriptPublicKey') or {}).get('scriptPublicKey')
            if spk:
                db.execute("INSERT OR REPLACE INTO out VALUES(?,?,?,?)",(tid,i,spk,int(o.get('amount') or 0))); outs+=1
        t2={'version':tx.get('version'),'subnetwork_id':tx.get('subnetworkId'),'payload':tx.get('payload'),'inputs':[],'outputs':[]}
        for ii in tx.get('inputs') or []:
            p=ii.get('previousOutpoint') or {}
            t2['inputs'].append({'previous_outpoint_hash':p.get('transactionId'),'previous_outpoint_index':int(p.get('index') or 0),'sequence':ii.get('sequence'),'sig_op_count':ii.get('sigOpCount')})
        for o in tx.get('outputs') or []:
            t2['outputs'].append({'amount':int(o.get('amount') or 0),'script_public_key':(o.get('scriptPublicKey') or {}).get('scriptPublicKey')})
        for i,inp in enumerate(tx.get('inputs') or []):
            ss=inp.get('signatureScript') or ''
            if len(ss)!=132: continue
            po=inp.get('previousOutpoint') or {}
            ptid=po.get('transactionId'); pidx=int(po.get('index') or 0)
            row=db.execute("SELECT script,amt FROM out WHERE txid=? AND idx=?",(ptid,pidx)).fetchone()
            if not row:
                if fetch_tx(ptid): row=db.execute("SELECT script,amt FROM out WHERE txid=? AND idx=?",(ptid,pidx)).fetchone()
                if not row: continue
            pb=bytes.fromhex(row[0])
            if len(pb)<33 or pb[0]!=0x20: continue
            pub=pb[1:33]; sig=bytes.fromhex(ss); r_=sig[1:33]; s_=int.from_bytes(sig[33:65],'big')
            m=K.sighash(t2,i,bytes([0x20])+pub+bytes([0xac]),int(row[1]))
            e=int.from_bytes(K.tag(r_+pub+m),'big')%K.N
            db.execute("INSERT INTO pair VALUES(?,?,?,?)",(pub.hex(),r_.hex(),str(s_),str(e))); pairs+=1
    db.commit()
    try: h=blk['header']['parents'][0]['parentHashes'][0]
    except Exception: print('no parents',flush=True); break
    if n%10==0: print(f'blk {n} pairs={pairs} outs={outs}',flush=True)
print('COLLECT DONE pairs',pairs,flush=True)
