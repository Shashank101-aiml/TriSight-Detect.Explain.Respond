import numpy as np
from typing import Dict, List, Tuple, Optional, Any
from sklearn.ensemble import IsolationForest
import joblib
import logging

logger = logging.getLogger(__name__)


class IsolationForestModel:
    """Isolation Forest for unsupervised anomaly and zero-day detection."""

    def __init__(
        self,
        n_estimators: int = 100,
        contamination: float = 0.1,
        max_samples: str = 'auto',
        max_features: float = 1.0,
        n_jobs: int = -1,
        random_state: int = 42
    ):
        self.model = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            max_samples=max_samples,
            max_features=max_features,
            n_jobs=n_jobs,
            random_state=random_state,
            warm_start=False
        )
        self.is_trained = False
        self.feature_names: Optional[List[str]] = None
        self.threshold: float = 0.0

    def train(
        self,
        X_train: np.ndarray,
        feature_names: Optional[List[str]] = None,
        y_train: Optional[np.ndarray] = None
    ) -> Dict[str, Any]:
        logger.info(f'Training Isolation Forest with {len(X_train)} samples')
        self.model.fit(X_train)
        self.is_trained = True
        self.feature_names = feature_names

        scores = self.model.score_samples(X_train)
        self.threshold = float(np.percentile(scores, 10))

        metrics = {
            'n_samples': len(X_train),
            'n_features': X_train.shape[1],
            'threshold': self.threshold,
            'mean_score': float(np.mean(scores)),
            'std_score': float(np.std(scores))
        }
        logger.info(f'Training completed. Threshold: {self.threshold:.6f}')
        return metrics

    def predict(self, X: np.ndarray) -> np.ndarray:
        if not self.is_trained:
            raise ValueError('Model must be trained before prediction')
        return (self.model.predict(X) == -1).astype(int)

    def predict_with_scores(self, X: np.ndarray) -> List[Tuple[bool, float, str]]:
        if not self.is_trained:
            return [(False, 0.0, 'Low') for _ in range(len(X))]

        scores = self.model.score_samples(X)
        predictions = scores < self.threshold
        results = []
        for is_anomaly, score in zip(predictions, scores):
            if score < self.threshold * 1.5:
                severity = 'Critical'
            elif score < self.threshold * 1.2:
                severity = 'High'
            elif score < self.threshold:
                severity = 'Medium'
            else:
                severity = 'Low'
            results.append((bool(is_anomaly), float(score), severity))
        return results

    def save(self, path: str) -> None:
        joblib.dump({
            'model': self.model,
            'is_trained': self.is_trained,
            'feature_names': self.feature_names,
            'threshold': self.threshold
        }, path)
        logger.info(f'Isolation Forest model saved to {path}')

    @classmethod
    def load(cls, path: str) -> 'IsolationForestModel':
        save_dict = joblib.load(path)
        instance = cls()
        instance.model = save_dict['model']
        instance.is_trained = save_dict['is_trained']
        instance.feature_names = save_dict['feature_names']
        instance.threshold = save_dict['threshold']
        logger.info(f'Isolation Forest model loaded from {path}')
        return instance
