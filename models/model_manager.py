import numpy as np
from typing import Dict, List, Tuple, Optional, Any
from pathlib import Path
import logging

from .random_forest import RandomForestClassifierModel
from .isolation_forest import IsolationForestModel
from .autoencoder import AutoencoderModel
from data.preprocessor import DataPreprocessor

logger = logging.getLogger(__name__)


class ModelManager:
    """
    Manages training, loading, and ensemble predictions across all three models.

    Ensemble logic (reduces false-positive rate vs. naive OR):
      - RF says malicious with confidence >= RF_CONFIDENCE_THRESHOLD → flag (classifier is high precision).
      - RF uncertain (< threshold) but BOTH anomaly detectors agree → flag as unknown anomaly.
      - Only one anomaly detector flags → low-confidence warning, not a full alert (avoids alert fatigue).
    """

    RF_CONFIDENCE_THRESHOLD = 0.65   # RF must beat this to fire solo
    ANOMALY_CONSENSUS_REQUIRED = True # both IF+AE must agree to fire when RF says benign

    def __init__(self, model_dir: str = 'trained_models'):
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(parents=True, exist_ok=True)

        self.random_forest: Optional[RandomForestClassifierModel] = None
        self.isolation_forest: Optional[IsolationForestModel] = None
        self.autoencoder: Optional[AutoencoderModel] = None
        self.preprocessor: Optional[DataPreprocessor] = None

        self.is_loaded = False

    def train_all(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        X_val: Optional[np.ndarray] = None,
        feature_names: Optional[List[str]] = None,
        class_labels: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        metrics = {}

        logger.info('Training Random Forest classifier...')
        self.random_forest = RandomForestClassifierModel()
        metrics['random_forest'] = self.random_forest.train(
            X_train, y_train, feature_names=feature_names, class_labels=class_labels
        )

        # Anomaly models train on normal traffic only
        normal_mask = y_train == 0
        X_normal = X_train[normal_mask] if normal_mask.sum() > 100 else X_train

        logger.info('Training Isolation Forest for anomaly detection...')
        self.isolation_forest = IsolationForestModel()
        metrics['isolation_forest'] = self.isolation_forest.train(X_normal, feature_names=feature_names)

        logger.info('Training Autoencoder for deep anomaly detection...')
        self.autoencoder = AutoencoderModel(epochs=30)
        metrics['autoencoder'] = self.autoencoder.train(X_normal, feature_names=feature_names, X_val=X_val)

        self.is_loaded = True
        logger.info('All models trained successfully')
        return metrics

    def save_all(self) -> None:
        if self.random_forest and self.random_forest.is_trained:
            self.random_forest.save(str(self.model_dir / 'random_forest.joblib'))
        if self.isolation_forest and self.isolation_forest.is_trained:
            self.isolation_forest.save(str(self.model_dir / 'isolation_forest.joblib'))
        if self.autoencoder and self.autoencoder.is_trained:
            self.autoencoder.save(str(self.model_dir / 'autoencoder.pt'))
        logger.info(f'All models saved to {self.model_dir}')

    def load_all(self) -> bool:
        loaded_any = False

        rf_path = self.model_dir / 'random_forest.joblib'
        if rf_path.exists():
            self.random_forest = RandomForestClassifierModel.load(str(rf_path))
            loaded_any = True

        if_path = self.model_dir / 'isolation_forest.joblib'
        if if_path.exists():
            self.isolation_forest = IsolationForestModel.load(str(if_path))
            loaded_any = True

        ae_path = self.model_dir / 'autoencoder.pt'
        if ae_path.exists():
            try:
                self.autoencoder = AutoencoderModel.load(str(ae_path))
                loaded_any = True
            except Exception as e:
                logger.warning(f'Failed to load Autoencoder: {e}')
                self.autoencoder = None

        preproc_path = self.model_dir / 'preprocessor.joblib'
        if preproc_path.exists():
            self.preprocessor = DataPreprocessor.load(str(preproc_path))
            loaded_any = True
        else:
            self.preprocessor = None
            logger.warning('Preprocessor not found; predictions will use raw features')

        self.is_loaded = loaded_any
        return loaded_any

    def predict(self, X: np.ndarray) -> Dict[str, Any]:
        if self.preprocessor is not None:
            try:
                X = self.preprocessor.scaler.transform(X)
            except Exception as e:
                logger.warning(f'Scaling failed: {e}. Using raw features.')

        results = {
            'random_forest': None,
            'isolation_forest': None,
            'autoencoder': None,
            'ensemble': None
        }

        if self.random_forest and self.random_forest.is_trained:
            rf_preds = self.random_forest.predict_with_confidence(X)
            results['random_forest'] = [
                {'prediction': p[0], 'confidence': p[1], 'probabilities': p[2]}
                for p in rf_preds
            ]

        if self.isolation_forest and self.isolation_forest.is_trained:
            if_preds = self.isolation_forest.predict_with_scores(X)
            results['isolation_forest'] = [
                {'is_anomaly': p[0], 'score': p[1], 'severity': p[2]}
                for p in if_preds
            ]

        if self.autoencoder and self.autoencoder.is_trained:
            ae_preds = self.autoencoder.predict_with_scores(X)
            results['autoencoder'] = [
                {'is_anomaly': p[0], 'reconstruction_error': p[1], 'severity': p[2]}
                for p in ae_preds
            ]

        results['ensemble'] = self._ensemble_predict(results, X)
        return results

    def _ensemble_predict(self, individual_results: Dict[str, Any], X: np.ndarray) -> List[Dict[str, Any]]:
        """
        Tiered voting to control false-positive rate:

        Tier 1 (RF confident): RF predicts an attack class with confidence >= RF_CONFIDENCE_THRESHOLD → alert.
        Tier 2 (anomaly consensus): RF says benign/uncertain, but both IF AND AE agree it's anomalous → alert
                                     as 'Unknown (Anomaly)' — requires consensus to suppress lone detector noise.
        Tier 3 (single anomaly): only one anomaly detector fires → low-severity warning, not a full alert.
        """
        ensemble = []
        for i in range(len(X)):
            result = {
                'is_malicious': False,
                'attack_type': 'BENIGN',
                'confidence': 1.0,
                'severity': 'Low',
                'anomaly_detected': False,
                'detection_sources': [],
                'alert_tier': None,
            }

            # --- Tier 1: supervised classifier ---
            rf_flagged = False
            if individual_results['random_forest']:
                rf = individual_results['random_forest'][i]
                attack_type = (
                    self.random_forest.class_labels[rf['prediction']]
                    if self.random_forest.class_labels else str(rf['prediction'])
                )
                if attack_type != 'BENIGN' and rf['confidence'] >= self.RF_CONFIDENCE_THRESHOLD:
                    rf_flagged = True
                    result['is_malicious'] = True
                    result['attack_type'] = attack_type
                    result['confidence'] = rf['confidence']
                    result['detection_sources'].append('random_forest')
                    result['alert_tier'] = 1

            # --- Tier 2 / 3: anomaly detectors ---
            if_flagged = False
            ae_flagged = False
            if_severity = 'Low'
            ae_severity = 'Low'

            if individual_results['isolation_forest']:
                ifo = individual_results['isolation_forest'][i]
                if ifo['is_anomaly']:
                    if_flagged = True
                    if_severity = ifo['severity']

            if individual_results['autoencoder']:
                ae = individual_results['autoencoder'][i]
                if ae['is_anomaly']:
                    ae_flagged = True
                    ae_severity = ae['severity']

            anomaly_consensus = if_flagged and ae_flagged  # both must agree

            if anomaly_consensus and not rf_flagged:
                # Tier 2: neither detector alone is enough; consensus required
                result['is_malicious'] = True
                result['attack_type'] = 'Unknown (Anomaly)'
                result['anomaly_detected'] = True
                result['detection_sources'].extend(
                    ([d for d in ['isolation_forest', 'autoencoder'] if d not in result['detection_sources']])
                )
                result['severity'] = self._max_severity(if_severity, ae_severity)
                result['alert_tier'] = 2
            elif (if_flagged or ae_flagged) and not rf_flagged:
                # Tier 3: single anomaly detector — warn but don't fire a full alert
                result['anomaly_detected'] = True
                result['alert_tier'] = 3
                if if_flagged:
                    result['detection_sources'].append('isolation_forest')
                if ae_flagged:
                    result['detection_sources'].append('autoencoder')
                # is_malicious stays False → no alert created, just an anomaly hint

            # Severity escalation based on known attack type
            if result['is_malicious'] and result['attack_type'] != 'BENIGN':
                if 'DDoS' in result['attack_type'] or 'DoS' in result['attack_type']:
                    result['severity'] = 'High'
                elif 'SQL Injection' in result['attack_type'] or 'XSS' in result['attack_type']:
                    result['severity'] = 'Critical'
                elif 'Brute Force' in result['attack_type']:
                    result['severity'] = 'High'
                elif result['confidence'] > 0.9 and result['alert_tier'] == 1:
                    result['severity'] = self._max_severity(result['severity'], 'High')

            ensemble.append(result)
        return ensemble

    def _max_severity(self, sev1: str, sev2: str) -> str:
        order = {'Low': 0, 'Medium': 1, 'High': 2, 'Critical': 3}
        return sev1 if order.get(sev1, 0) >= order.get(sev2, 0) else sev2

    def get_model_info(self) -> Dict[str, Any]:
        info = {'random_forest': None, 'isolation_forest': None, 'autoencoder': None}

        if self.random_forest and self.random_forest.is_trained:
            info['random_forest'] = {
                'type': 'Random Forest Classifier',
                'n_classes': len(self.random_forest.class_labels or []),
                'class_labels': self.random_forest.class_labels,
                'n_features': len(self.random_forest.feature_names or [])
            }

        if self.isolation_forest and self.isolation_forest.is_trained:
            info['isolation_forest'] = {
                'type': 'Isolation Forest',
                'threshold': self.isolation_forest.threshold,
                'n_features': len(self.isolation_forest.feature_names or [])
            }

        if self.autoencoder and self.autoencoder.is_trained:
            info['autoencoder'] = {
                'type': 'Deep Autoencoder',
                'threshold': self.autoencoder.threshold,
                'input_dim': self.autoencoder.input_dim,
                'encoding_dim': self.autoencoder.encoding_dim
            }

        return info
