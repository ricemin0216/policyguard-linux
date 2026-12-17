"""Add the artifact root component to POM-only SBOMs and mark reference quality."""
import csv, json
from pathlib import Path

BASE=Path(__file__).resolve().parent
SUB=BASE/'submissions'
plans={}
for name in ('artifact_plan.csv','artifact_plan_extra.csv'):
    p=BASE/name
    if p.exists():
        for r in csv.DictReader(p.open(encoding='utf-8-sig')):
            plans[r['group']]=r

def purl(eco, pkg, ver):
    if eco=='Maven' and ':' in pkg:
        g,a=pkg.split(':',1); return f'pkg:maven/{g}/{a}@{ver}'
    if eco=='npm': return f'pkg:npm/{pkg}@{ver}'
    if eco=='PyPI': return f'pkg:pypi/{pkg}@{ver}'
    if eco=='Packagist': return f'pkg:composer/{pkg}@{ver}'
    return ''

changed=0
for f in sorted(SUB.glob('PG-*.cdx.json')):
    gid=f.name.split('_')[0]
    plan=plans.get(gid)
    if not plan or not plan.get('package'):
        continue
    d=json.loads(f.read_text(encoding='utf-8'))
    md=d.setdefault('metadata',{})
    if not md.get('component'):
        pkg=plan['package']; ver=plan['version']; eco=plan['ecosystem']
        if eco=='Maven' and ':' in pkg:
            group,name=pkg.split(':',1)
        else:
            group,name='',pkg
        purl_value=purl(eco,pkg,ver)
        md['component']={
            'type':'library','group':group,'name':name,'version':ver,
            'bom-ref':purl_value or name,'purl':purl_value or None,
            'properties':[{'name':'policyguard.reference','value':'true'},{'name':'policyguard.quality','value':'manifest-reference'}],
        }
        if not md['component']['purl']:
            md['component'].pop('purl')
        f.write_text(json.dumps(d,ensure_ascii=False,indent=2),encoding='utf-8')
        changed+=1
print('normalized',changed)
