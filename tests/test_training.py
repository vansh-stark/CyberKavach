import json
import pandas as pd
import pytest
from tools.train import CLASSES, train
from backend.detection import Detector

def test_train_export_reload_two_stages(tmp_path):
    data = tmp_path / 'data'
    data.mkdir()
    rows = []
    for c, label in enumerate(CLASSES):
        for i in range(20):
            rows.append({' Feature A': c * 100 + i, 'Feature B': i + 1, ' Label': label})
    pd.DataFrame(rows).to_csv(data / 'fixture.csv', index=False)
    output = tmp_path / 'models'
    report = train(data, output, trees=5)
    assert report['train_rows'] + report['test_rows'] == 140
    assert len(report['end_to_end']['confusion_matrix']) == 7
    model = Detector(output)
    assert model.ready
    from backend.explanations import Explanations
    explanation=Explanations(model).explain(1,{'Feature A':310,'Feature B':11})
    for stage in explanation['stages']:
        assert stage['baseline']+sum(f['contribution'] for f in stage['features'])+stage['otherContribution']==pytest.approx(stage['probability'],abs=1e-5)
    assert model.features == ['Feature A', 'Feature B']
    prediction, confidence, attack_probability = model.predict({'Feature A': 310, 'Feature B': 11})
    assert prediction in CLASSES[1:] + ['Benign']
    assert 0 <= confidence <= 1
    assert 0 <= attack_probability <= 1
    with pytest.raises(ValueError, match='exactly match'):
        model.predict({'Feature A': 1})
    with pytest.raises(ValueError, match='finite'):
        model.predict({'Feature A': float('nan'), 'Feature B': 1})
    with pytest.raises(ValueError, match='not be overwritten'):
        train(data, output, trees=5)
    assert json.loads((output / 'manifest.json').read_text())['feature_count'] == 2
