"""Train reproducible baseline pipelines from CIC-IDS2017 flow CSVs."""
import argparse
import gc
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

CLASSES = ['BENIGN', 'DoS', 'DDoS', 'PortScan', 'BruteForce', 'WebAttack', 'Bot']
IDENTIFIERS = {'flow id', 'source ip', 'destination ip', 'src ip', 'dst ip',
               'source port', 'src port', 'timestamp', 'label'}

def normalize_label(value):
    value = str(value).strip().lower()
    if value == 'benign': return 'BENIGN'
    if value == 'ddos': return 'DDoS'
    if value.startswith('dos'): return 'DoS'
    if value in {'portscan', 'port scan'}: return 'PortScan'
    if value in {'ftp-patator', 'ssh-patator', 'bruteforce'}: return 'BruteForce'
    if value.startswith('web attack') or value == 'webattack': return 'WebAttack'
    if value == 'bot': return 'Bot'
    return None

def read_data(paths):
    frames = []
    columns = None
    for path in paths:
        print(f'Reading {path.name}', flush=True)
        frame = pd.read_csv(path, encoding='utf-8-sig', encoding_errors='replace', low_memory=False)
        frame.columns = [str(column).strip() for column in frame.columns]
        if frame.columns.duplicated().any():
            raise ValueError(f'Duplicate column names after whitespace normalization: {path}')
        if 'Label' not in frame:
            raise ValueError(f'Missing Label column: {path}')
        current = set(frame.columns)
        if columns is not None and current != columns:
            raise ValueError(f'CSV schemas differ: {path}')
        columns = current
        for column in frame.columns:
            if column.lower() not in IDENTIFIERS and not column.lower().startswith('unnamed:'):
                frame[column] = pd.to_numeric(frame[column], errors='coerce').astype('float32')
        frames.append(frame)
    if not frames:
        raise ValueError('No CSV files found')
    return pd.concat(frames, ignore_index=True)

def metrics(truth, prediction, labels):
    return {'classification_report': classification_report(truth, prediction, labels=labels,
                output_dict=True, zero_division=0), 'labels': labels,
            'confusion_matrix': confusion_matrix(truth, prediction, labels=labels).tolist()}

def train(data_dir, output, feature_file=None, trees=200, seed=1234, jobs=4):
    output = Path(output)
    if output.exists() and any(output.iterdir()):
        raise ValueError('Output directory must be new or empty; existing models will not be overwritten')
    paths = sorted(Path(data_dir).rglob('*.csv'))
    raw = read_data(paths)
    total = len(raw)
    labels = raw['Label'].map(normalize_label)
    excluded = raw.loc[labels.isna(), 'Label'].value_counts().to_dict()
    raw = raw.loc[labels.notna()].copy()
    y = labels.loc[labels.notna()].reset_index(drop=True)
    if feature_file:
        features = json.loads(Path(feature_file).read_text())
        if (not isinstance(features, list) or not features or
                not all(isinstance(f, str) for f in features) or len(set(features)) != len(features)):
            raise ValueError('Feature file must be a JSON list of unique column names')
        if set(features) - set(raw.columns) or any(f.lower() in IDENTIFIERS for f in features):
            raise ValueError('Feature list contains missing columns or identifying/label fields')
    else:
        features = [column for column in raw.columns if column.lower() not in IDENTIFIERS
                    and not column.lower().startswith('unnamed:')]
    if not features:
        raise ValueError('No numeric features available')
    X = raw[features].apply(pd.to_numeric, errors='coerce').replace([np.inf, -np.inf], np.nan).reset_index(drop=True)
    del raw, labels
    gc.collect()
    if any(X[column].notna().sum() == 0 for column in features):
        raise ValueError('A feature is entirely missing/non-numeric; supply an audited numeric feature list')
    # Drop conflicting labels and duplicates BEFORE splitting to avoid identical flow leakage.
    hashes = pd.util.hash_pandas_object(X, index=False)
    conflicts = pd.DataFrame({'hash': hashes, 'label': y}).groupby('hash')['label'].nunique()
    conflicting_hashes = set(conflicts[conflicts > 1].index)
    keep = ~hashes.isin(conflicting_hashes) & ~hashes.duplicated()
    removed = int((~keep).sum())
    X, y = X.loc[keep], y.loc[keep]
    counts = y.value_counts()
    print(f'Cleaned {total:,} input rows to {len(X):,} unique supported flows; {len(features)} features', flush=True)
    if set(CLASSES) - set(counts.index):
        raise ValueError('Dataset must contain BENIGN and all six attack categories: ' + ', '.join(CLASSES))
    if counts.min() < 5:
        raise ValueError('Each category needs at least five unique flows after cleaning')
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=seed, stratify=y)
    if any(X_train[column].notna().sum() == 0 for column in features):
        raise ValueError('A training feature is entirely missing; revise the feature schema')

    def pipeline():
        return make_pipeline(SimpleImputer(strategy='median', keep_empty_features=True),
            RandomForestClassifier(n_estimators=trees, class_weight='balanced_subsample',
                                   n_jobs=jobs, max_depth=24, min_samples_leaf=2, random_state=seed))

    binary, multiclass = pipeline(), pipeline()
    print(f'Training binary forest ({trees} trees, {jobs} workers)...', flush=True)
    binary.fit(X_train, np.where(y_train == 'BENIGN', 'BENIGN', 'ATTACK'))
    attack_rows = y_train != 'BENIGN'
    print('Training multiclass forest...', flush=True)
    multiclass.fit(X_train.loc[attack_rows], y_train.loc[attack_rows])
    print('Evaluating untouched holdout...', flush=True)
    binary_pred = binary.predict(X_test)
    combined = np.full(len(X_test), 'BENIGN', dtype=object)
    detected = binary_pred == 'ATTACK'
    if detected.any():
        combined[detected] = multiclass.predict(X_test.loc[detected])
    report = {
        'evaluation': 'Deduplicated stratified random holdout; NOT external captured-traffic validation',
        'seed': seed, 'input_rows': total, 'excluded_labels': excluded,
        'forest_parameters': {'n_estimators': trees, 'max_depth': 24, 'min_samples_leaf': 2,
                              'class_weight': 'balanced_subsample', 'workers': jobs},
        'duplicate_or_conflicting_rows_removed': removed,
        'train_rows': len(X_train), 'test_rows': len(X_test),
        'class_counts': {key: int(value) for key, value in counts.items()},
        'binary': metrics(np.where(y_test == 'BENIGN', 'BENIGN', 'ATTACK'), binary_pred, ['BENIGN', 'ATTACK']),
        'end_to_end': metrics(y_test, combined, CLASSES),
        'limitations': ['Random splitting can retain correlations across hosts and capture days.',
                        'Use a separate capture-day/environment dataset before claiming real-world performance.',
                        'Test data is not used for fitting or threshold tuning.'],
    }
    output.mkdir(parents=True, exist_ok=True)
    joblib.dump(binary, output / 'binary.joblib')
    joblib.dump(multiclass, output / 'multiclass.joblib')
    manifest = {'version': datetime.now(timezone.utc).strftime('rf-%Y%m%dT%H%M%SZ'),
                'features': features, 'sklearn_version': sklearn.__version__,
                'feature_count': len(features), 'seed': seed,
                'input_files': [str(path.resolve()) for path in paths]}
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2))
    (output / 'evaluation.json').write_text(json.dumps(report, indent=2))
    valid = X_test.dropna()
    if not valid.empty:
        sample = valid.iloc[0]
        (output / 'sample_flow.json').write_text(json.dumps({
            'srcIp': '192.0.2.1', 'dstIp': '198.51.100.10', 'srcPort': 51000,
            'dstPort': int(sample.get('Destination Port', 80)), 'proto': 'TCP', 'len': 0,
            'features': {name: float(sample[name]) for name in features}}, indent=2))
    print(f'Saved models and evaluation to {output}', flush=True)
    return report

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data', required=True, help='Directory containing CIC-IDS2017 labelled CSV files')
    parser.add_argument('--output', required=True, help='New/empty model output directory')
    parser.add_argument('--features', help='JSON list of audited feature names, in order')
    parser.add_argument('--trees', type=int, default=200)
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    if not 1 <= args.trees <= 2000:
        parser.error('--trees must be between 1 and 2000')
    if not 1 <= args.jobs <= 8:
        parser.error('--jobs must be between 1 and 8')
    result = train(args.data, args.output, args.features, args.trees, args.seed, args.jobs)
    print(json.dumps(result, indent=2))
