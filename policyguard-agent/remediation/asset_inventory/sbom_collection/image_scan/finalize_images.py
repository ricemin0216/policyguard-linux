import csv, hashlib, json
from pathlib import Path
BASE=Path(__file__).resolve().parent
COLLECTION=BASE.parent
SUB=BASE/'submissions'
REF=COLLECTION/'artifact_reference'
MAP=[
 ('PG-030','dataease/dataease','io.dataease','dataease','2.3.0','registry.cn-qingdao.aliyuncs.com/dataease/dataease:v2.3.0','sha256:b6b23d21979a34cbc6656e474c268fe3956031411590889258f8834c13bacc5e','submissions/PG-030_dataease__dataease.cdx.json'),
 ('PG-033','dogtagpki/pki','org.dogtagpki','pki','11.4.3','quay.io/dogtagpki/pki-ca:11.4','sha256:fe1f6823b1d776305765faadd66c7d4cb99ec5ad96b1eee24537dd3a8fd043ce','submissions/PG-033_dogtagpki__pki.cdx.json'),
]
def sha(p):
 h=hashlib.sha256(); h.update(Path(p).read_bytes()); return h.hexdigest()
prov=[]
for gid,repo,group,name,version,image,digest,rel in MAP:
 p=BASE/rel
 d=json.loads(p.read_text(encoding='utf-8'))
 purl=f'pkg:maven/{group}/{name}@{version}'
 if not any((c.get('purl') or '').startswith(f'pkg:maven/{group}/{name}@') for c in d.get('components',[])):
  d.setdefault('components',[]).append({
   'type':'application','group':group,'name':name,'version':version,'purl':purl,'bom-ref':purl,
   'properties':[{'name':'policyguard.image_mapping','value':'true'},{'name':'policyguard.image','value':image}],
  })
  p.write_text(json.dumps(d,ensure_ascii=False,indent=2),encoding='utf-8')
 out=REF/'submissions'/p.name
 out.write_bytes(p.read_bytes())
 prov.append({'group':gid,'repo':repo,'ecosystem':'Maven','package':f'{group}:{name}','target':version,'version':version,'policy':'image','kind':'image','quality':'image-scan','artifact':image,'artifact_url':image,'artifact_sha256':digest.replace('sha256:',''),'sbom':p.name,'sbom_sha256':sha(out),'generator':'syft 1.57.2','generated_at':d.get('metadata',{}).get('timestamp',''),'note':'deployment image scan; mapped root component'})
fields=['group','repo','ecosystem','package','target','version','policy','kind','quality','artifact','artifact_url','artifact_sha256','sbom','sbom_sha256','generator','generated_at','note']
with (BASE/'provenance_image.csv').open('w',encoding='utf-8-sig',newline='') as f:
 w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(prov)
# merge into reference provenance
rows={r['group']:r for r in csv.DictReader((REF/'provenance_all.csv').open(encoding='utf-8-sig'))}
for r in prov: rows[r['group']]=r
with (REF/'provenance_all.csv').open('w',encoding='utf-8-sig',newline='') as f:
 w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows.values())
# update missing
missing=list(csv.DictReader((REF/'missing_groups.csv').open(encoding='utf-8-sig')))
missing=[r for r in missing if r['组 ID'] not in {'PG-030','PG-033'}]
with (REF/'missing_groups.csv').open('w',encoding='utf-8-sig',newline='') as f:
 w=csv.DictWriter(f,fieldnames=missing[0].keys()); w.writeheader(); w.writerows(missing)
print('image rows',len(prov),'missing now',len(missing))
