import csv, hashlib
from pathlib import Path
BASE=Path(__file__).resolve().parent
COLLECTION=BASE.parent
SUB=BASE/'submissions'

def sha(p):
    h=hashlib.sha256(); h.update(Path(p).read_bytes()); return h.hexdigest()

rows={}
for name in ('provenance.csv','provenance_retry.csv','provenance_extra.csv'):
    p=BASE/name
    if p.exists():
        for r in csv.DictReader(p.open(encoding='utf-8-sig')):
            rows[r['group']]=r
pilot=COLLECTION/'real_pilot'/'provenance.csv'
if pilot.exists():
    for r in csv.DictReader(pilot.open(encoding='utf-8-sig')):
        g=r['组 ID']; rows.setdefault(g,{
            'group':g,'repo':r['仓库'],'ecosystem':r['生态'],'package':r['真实制品'],'target':'',
            'version':'','policy':'pilot','kind':r['真实制品'].rsplit('.',1)[-1],'artifact':r['真实制品'],
            'artifact_url':r['来源 URL'],'artifact_sha256':r['制品 SHA256'],
            'sbom':r['SBOM 文件'],'sbom_sha256':r['SBOM SHA256'],'generator':r['生成工具'],
            'generated_at':r['生成时间'],'note':'real pilot artifact'})
out=[]
for g,r in sorted(rows.items()):
    f=SUB/r['sbom'] if (SUB/r['sbom']).exists() else None
    if not f: continue
    r['sbom_sha256']=sha(f)
    if r.get('kind')=='pom': r['quality']='pom-manifest'
    elif r.get('policy')=='pilot': r['quality']='artifact-or-source-scan'
    else: r['quality']='artifact-scan'
    r['note']='reference artifact; not a deployed asset'
    out.append(r)
fields=['group','repo','ecosystem','package','target','version','policy','kind','quality','artifact','artifact_url','artifact_sha256','sbom','sbom_sha256','generator','generated_at','note']
with (BASE/'provenance_all.csv').open('w',encoding='utf-8-sig',newline='') as fh:
    w=csv.DictWriter(fh,fieldnames=fields); w.writeheader()
    for r in out: w.writerow({k:r.get(k,'') for k in fields})
print('provenance rows',len(out))
