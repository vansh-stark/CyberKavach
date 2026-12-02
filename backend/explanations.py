"""Local Tree SHAP explanations in Random Forest probability space."""
import math
import threading
from collections import OrderedDict

class Explanations:
    def __init__(self, detector):
        self.detector=detector
        self.lock=threading.Lock()
        self.explainers={}
        self.cache=OrderedDict()

    def explain(self, flow_id, features):
        if not self.lock.acquire(blocking=False):
            raise RuntimeError('Another explanation is being calculated. Try again shortly.')
        try:
            if flow_id in self.cache:
                self.cache.move_to_end(flow_id)
                return self.cache[flow_id]
            import numpy as np
            import shap
            detector=self.detector
            prediction,confidence,attack_probability=detector.predict(features)
            frame=detector.pd.DataFrame([[features[f] for f in detector.features]],columns=detector.features)
            stages=[]
            for name,pipeline,target in [('binary',detector.binary,'ATTACK')]+(
                    [('attack_type',detector.multiclass,prediction)] if prediction!='Benign' else []):
                transformed=pipeline[:-1].transform(frame)
                forest=pipeline.steps[-1][1]
                if transformed.shape[1]!=len(detector.features):
                    raise ValueError('This model changes the feature dimension; explanation mapping is unavailable')
                if name not in self.explainers:
                    self.explainers[name]=shap.TreeExplainer(forest,feature_perturbation='tree_path_dependent',model_output='raw')
                explainer=self.explainers[name]
                output=explainer.shap_values(transformed,check_additivity=True)
                index=list(forest.classes_).index(target)
                values=np.asarray(output)[0,:,index]
                base=float(np.asarray(explainer.expected_value)[index])
                probability=float(forest.predict_proba(transformed)[0,index])
                reconstructed=base+float(values.sum())
                if not math.isfinite(reconstructed) or abs(reconstructed-probability)>1e-5:
                    raise ValueError('Explanation failed probability reconstruction check')
                ranked=sorted([dict(feature=f,value=features[f],contribution=float(v))
                               for f,v in zip(detector.features,values)],key=lambda item:abs(item['contribution']),reverse=True)
                stages.append(dict(stage=name,target=target,baseline=base,probability=probability,
                    reconstructedProbability=reconstructed,features=ranked[:8],
                    otherContribution=sum(item['contribution'] for item in ranked[8:]),
                    featureCount=len(ranked)))
            result=dict(flowId=flow_id,modelVersion=detector.version,prediction=prediction,confidence=confidence,
                attackProbability=attack_probability,method='Tree SHAP (tree-path-dependent)',stages=stages,
                note='Contributions explain this model output, not causal effects or proof of an attack. Correlated features can share attribution. The attack-type stage is conditional on the binary attack decision.')
            self.cache[flow_id]=result
            if len(self.cache)>64:self.cache.popitem(last=False)
            return result
        finally:self.lock.release()
