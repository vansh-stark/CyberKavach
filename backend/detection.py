"""Trusted, local two-stage model bundles. No fabricated production inference."""
import json
import math
from pathlib import Path

ATTACKS = ("DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Bot", "Infiltration", "Heartbleed")

class Detector:
    def __init__(self, directory=None):
        self.ready = False
        self.features = []
        self.version = None
        self.evaluation = None
        if not directory:
            return
        import joblib
        import pandas as pd
        self.pd = pd
        directory = Path(directory)
        manifest = json.loads((directory / "manifest.json").read_text())
        self.features = manifest["features"]
        if (not self.features or len(set(self.features)) != len(self.features)
                or not all(isinstance(name, str) for name in self.features)):
            raise ValueError("Manifest requires unique ordered feature names")
        self.version = manifest["version"]
        evaluation_path = directory / "evaluation.json"
        if evaluation_path.exists():
            self.evaluation = json.loads(evaluation_path.read_text())
        # These are server-admin supplied artifacts, never uploaded by API clients.
        self.binary = joblib.load(directory / "binary.joblib")
        self.multiclass = joblib.load(directory / "multiclass.joblib")
        # One-row replay inference gains little from spawning a worker pool per flow.
        for pipeline in (self.binary, self.multiclass):
            jobs={name:1 for name in pipeline.get_params() if name=='n_jobs' or name.endswith('__n_jobs')}
            if jobs:pipeline.set_params(**jobs)
        if set(map(str, self.binary.classes_)) != {"BENIGN", "ATTACK"}:
            raise ValueError("Binary pipeline classes must be BENIGN and ATTACK")
        if not set(map(str, self.multiclass.classes_)) <= set(ATTACKS):
            raise ValueError("Unsupported multiclass labels")
        self.ready = True

    def predict(self, features):
        if set(features) != set(self.features):
            raise ValueError("Features must exactly match GET /api/model features")
        if any(type(v) not in (int, float) or not math.isfinite(v) for v in features.values()):
            raise ValueError("Feature values must be finite numbers")
        frame = self.pd.DataFrame([[features[f] for f in self.features]], columns=self.features)
        probabilities = self.binary.predict_proba(frame)[0]
        attack_index = list(self.binary.classes_).index("ATTACK")
        attack_probability = float(probabilities[attack_index])
        if attack_probability < 0.5:
            return "Benign", 1 - attack_probability, attack_probability
        values = self.multiclass.predict_proba(frame)[0]
        index = int(values.argmax())
        return str(self.multiclass.classes_[index]), float(values[index]), attack_probability
