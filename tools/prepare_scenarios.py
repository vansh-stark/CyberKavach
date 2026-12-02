"""Create bounded demonstration samples without loading the full dataset."""
import argparse
import json
from pathlib import Path
import numpy as np
import pandas as pd
from train import normalize_label, CLASSES

def prepare(data, output, manifest, size=1000):
    output=Path(output)
    if output.exists() and any(output.iterdir()):
        raise ValueError('Use a new or empty scenario directory')
    features=json.loads(Path(manifest).read_text())['features']
    rng=np.random.default_rng(42)
    pools={label:pd.DataFrame() for label in CLASSES}
    invalid=0
    for path in sorted(Path(data).rglob('*.csv')):
        print('Sampling '+path.name,flush=True)
        offset=0
        for chunk in pd.read_csv(path,chunksize=10000,encoding_errors='replace'):
            chunk.columns=chunk.columns.str.strip()
            if not set(features+['Label']).issubset(chunk.columns):
                raise ValueError('Missing training columns in '+path.name)
            numeric=chunk[features].apply(pd.to_numeric,errors='coerce')
            valid=np.isfinite(numeric.to_numpy()).all(axis=1)
            invalid+=int((~valid).sum())
            numeric['Label']=chunk['Label'].map(normalize_label)
            numeric['SourceFile']=path.name
            numeric['SourceRow']=np.arange(offset+2,offset+len(chunk)+2)
            numeric['_priority']=rng.random(len(chunk))
            offset+=len(chunk)
            numeric=numeric.loc[valid & numeric.Label.notna()]
            for label,part in numeric.groupby('Label'):
                candidates=pd.concat([pools[label],part],ignore_index=True)
                pools[label]=candidates.nsmallest(size*2,'_priority')
    chosen={}
    for label,pool in pools.items():
        unique=pool.drop_duplicates(subset=features).nsmallest(size,'_priority').drop(columns='_priority')
        if len(unique)<size:
            raise ValueError(f'Only {len(unique)} unique valid sampled rows for {label}; reduce size')
        chosen[label]=unique
    output.mkdir(parents=True,exist_ok=True)
    catalog=[]
    for label,frame in chosen.items():
        name='benign' if label=='BENIGN' else label.lower()
        frame.to_csv(output/(name+'.csv'),index=False)
        catalog.append({'id':name,'title':'Benign traffic' if label=='BENIGN' else label+' traffic',
                        'file':name+'.csv','rows':len(frame),'labels':{label:len(frame)}})
    benign_count=int(size*.7)
    attack_count=size-benign_count
    parts=[chosen['BENIGN'].head(benign_count)]
    for i,label in enumerate(CLASSES[1:]):
        parts.append(chosen[label].head(attack_count//6+(i<attack_count%6)))
    mixed=pd.concat(parts).sample(frac=1,random_state=42)
    mixed.to_csv(output/'mixed.csv',index=False)
    catalog.append({'id':'mixed','title':'Mixed traffic (70% benign)','file':'mixed.csv','rows':len(mixed),
                    'labels':{key:int(value) for key,value in mixed.Label.value_counts().items()}})
    result={'purpose':'Demonstration only; sampled from the training corpus, not independent evaluation',
            'seed':42,'features':features,'invalidRowsSkipped':invalid,'scenarios':catalog}
    (output/'catalog.json').write_text(json.dumps(result,indent=2))
    print(json.dumps({'scenarios':len(catalog),'rowsPerScenario':size,
                      'totalBytes':sum(p.stat().st_size for p in output.iterdir())},indent=2))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data',required=True)
    parser.add_argument('--output',default='scenarios')
    parser.add_argument('--manifest',default='models/rf-v1/manifest.json')
    args=parser.parse_args()
    prepare(args.data,args.output,args.manifest)
