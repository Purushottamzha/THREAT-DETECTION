"""
ML Engine - Machine Learning based anomaly detection
"""
import json
import pickle
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from collections import defaultdict
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from src.core.logging_config import get_logger
from src.core.database import Event, db
import os
import sys

# Add project root to path for imports
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)


logger = get_logger("ml_engine")


@dataclass
class FeatureVector:
    """Feature vector for ML model"""
    login_attempts: float = 0.0
    failed_logins: float = 0.0
    unique_ips: float = 0.0
    time_variance: float = 0.0
    event_rate: float = 0.0
    unusual_hour_activity: float = 0.0
    session_duration: float = 0.0
    ip_change_rate: float = 0.0

    def to_array(self) -> np.ndarray:
        """Convert to numpy array"""
        return np.array([
            self.login_attempts,
            self.failed_logins,
            self.unique_ips,
            self.time_variance,
            self.event_rate,
            self.unusual_hour_activity,
            self.session_duration,
            self.ip_change_rate
        ])

    @classmethod
    def from_events(cls, events: List[Event]) -> 'FeatureVector':
        """Create feature vector from events"""
        if not events:
            return cls()

        # Calculate features
        login_attempts = sum(
            1 for e in events if 'login' in e.message.lower() or 'ssh' in e.message.lower())
        failed_logins = sum(1 for e in events if 'failed' in e.message.lower(
        ) or 'incorrect' in e.message.lower())

        # Unique IPs
        ips = set()
        for e in events:
            if e.metadata:
                try:
                    meta = json.loads(e.metadata_json) if isinstance(
                        e.metadata_json, str) else e.metadata
                    if 'ip' in meta:
                        ips.add(meta.get('ip', ''))
                except:
                    pass
        unique_ips = len(ips)

        # Time variance
        timestamps = [e.timestamp for e in events]
        if len(timestamps) > 1:
            time_diffs = [(t - timestamps[i-1]).total_seconds()
                          for i, t in enumerate(timestamps[1:])]
            time_variance = np.var(time_diffs) if time_diffs else 0.0
        else:
            time_variance = 0.0

        # Event rate (events per minute)
        if len(timestamps) > 1:
            time_span = (max(timestamps) - min(timestamps)
                         ).total_seconds() / 60
            event_rate = len(events) / max(time_span, 1)
        else:
            event_rate = 0.0

        # Unusual hour activity (activity between 0-6 AM)
        unusual_hour = sum(1 for t in timestamps if t.hour >= 0 and t.hour < 6)
        unusual_hour_activity = unusual_hour / max(len(events), 1)

        # Session duration
        if len(timestamps) > 1:
            session_duration = (
                max(timestamps) - min(timestamps)).total_seconds()
        else:
            session_duration = 0.0

        # IP change rate
        if len(events) > 1:
            ip_changes = 0
            prev_ip = None
            for e in events:
                try:
                    meta = json.loads(e.metadata_json) if isinstance(
                        e.metadata_json, str) else e.metadata
                    current_ip = meta.get('ip', '')
                    if prev_ip and current_ip and current_ip != prev_ip:
                        ip_changes += 1
                    prev_ip = current_ip
                except:
                    pass
            ip_change_rate = ip_changes / max(len(events) - 1, 1)
        else:
            ip_change_rate = 0.0

        return cls(
            login_attempts=login_attempts,
            failed_logins=failed_logins,
            unique_ips=unique_ips,
            time_variance=time_variance,
            event_rate=event_rate,
            unusual_hour_activity=unusual_hour_activity,
            session_duration=session_duration,
            ip_change_rate=ip_change_rate
        )


class AnomalyDetector:
    """Base class for anomaly detection"""

    def __init__(self, name: str, config: Optional[Dict] = None):
        self.name = name
        self.config = config or {}
        self.model = None
        self.scaler = StandardScaler()
        self.is_trained = False

    def train(self, X: np.ndarray, y: Optional[np.ndarray] = None) -> Dict[str, float]:
        """Train the model"""
        raise NotImplementedError

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict anomalies"""
        raise NotImplementedError

    def predict_score(self, X: np.ndarray) -> np.ndarray:
        """Get anomaly scores"""
        raise NotImplementedError

    def save(self, path: str) -> None:
        """Save model to disk"""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as f:
            pickle.dump({
                'model': self.model,
                'scaler': self.scaler,
                'config': self.config,
                'is_trained': self.is_trained
            }, f)
        logger.info(f"Model saved to {path}")

    def load(self, path: str) -> bool:
        """Load model from disk"""
        if not os.path.exists(path):
            return False

        try:
            with open(path, 'rb') as f:
                data = pickle.load(f)
                self.model = data['model']
                self.scaler = data['scaler']
                self.config = data.get('config', {})
                self.is_trained = data.get('is_trained', False)
            logger.info(f"Model loaded from {path}")
            return True
        except Exception as e:
            logger.error(f"Failed to load model: {e}")
            return False


class IsolationForestDetector(AnomalyDetector):
    """Isolation Forest based anomaly detector"""

    def __init__(self, config: Optional[Dict] = None):
        default_config = {
            'contamination': 0.1,
            'n_estimators': 100,
            'max_samples': 256,
            'random_state': 42
        }
        if config:
            default_config.update(config)
        super().__init__("IsolationForest", default_config)

    def train(self, X: np.ndarray, y: Optional[np.ndarray] = None) -> Dict[str, float]:
        """Train Isolation Forest model"""
        try:
            # Scale features
            X_scaled = self.scaler.fit_transform(X)

            # Create and train model
            self.model = IsolationForest(
                contamination=self.config.get('contamination', 0.1),
                n_estimators=self.config.get('n_estimators', 100),
                max_samples=self.config.get('max_samples', 256),
                random_state=self.config.get('random_state', 42),
                n_jobs=-1
            )

            self.model.fit(X_scaled)
            self.is_trained = True

            logger.info(f"IsolationForest trained on {len(X)} samples")
            return {'status': 'success', 'samples': len(X)}

        except Exception as e:
            logger.error(f"Training failed: {e}")
            return {'status': 'error', 'error': str(e)}

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict -1 for anomalies, 1 for normal"""
        if not self.is_trained:
            raise ValueError("Model not trained")

        X_scaled = self.scaler.transform(X)
        return self.model.predict(X_scaled)

    def predict_score(self, X: np.ndarray) -> np.ndarray:
        """Get anomaly scores (lower = more anomalous)"""
        if not self.is_trained:
            raise ValueError("Model not trained")

        X_scaled = self.scaler.transform(X)
        # score_samples returns negative scores (more negative = more anomalous)
        scores = self.model.score_samples(X_scaled)
        # Convert to 0-1 range (higher = more anomalous)
        return -scores


class OneClassSVMDetector(AnomalyDetector):
    """One-Class SVM based anomaly detector"""

    def __init__(self, config: Optional[Dict] = None):
        default_config = {
            'kernel': 'rbf',
            'nu': 0.1,
            'gamma': 'scale'
        }
        if config:
            default_config.update(config)
        super().__init__("OneClassSVM", default_config)

    def train(self, X: np.ndarray, y: Optional[np.ndarray] = None) -> Dict[str, float]:
        """Train One-Class SVM model"""
        try:
            # Scale features
            X_scaled = self.scaler.fit_transform(X)

            # Create and train model
            self.model = OneClassSVM(
                kernel=self.config.get('kernel', 'rbf'),
                nu=self.config.get('nu', 0.1),
                gamma=self.config.get('gamma', 'scale')
            )

            self.model.fit(X_scaled)
            self.is_trained = True

            logger.info(f"OneClassSVM trained on {len(X)} samples")
            return {'status': 'success', 'samples': len(X)}

        except Exception as e:
            logger.error(f"Training failed: {e}")
            return {'status': 'error', 'error': str(e)}

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict -1 for anomalies, 1 for normal"""
        if not self.is_trained:
            raise ValueError("Model not trained")

        X_scaled = self.scaler.transform(X)
        return self.model.predict(X_scaled)

    def predict_score(self, X: np.ndarray) -> np.ndarray:
        """Get anomaly scores"""
        if not self.is_trained:
            raise ValueError("Model not trained")

        X_scaled = self.scaler.transform(X)
        # decision_function returns signed distance to separating hyperplane
        scores = self.model.decision_function(X_scaled)
        # Convert to 0-1 range (higher = more anomalous)
        return -scores


class RandomForestDetector(AnomalyDetector):
    """Random Forest based classifier for known attack patterns"""

    def __init__(self, config: Optional[Dict] = None):
        default_config = {
            'n_estimators': 100,
            'max_depth': 10,
            'classification_threshold': 0.7
        }
        if config:
            default_config.update(config)
        super().__init__("RandomForest", default_config)
        self.label_encoder = LabelEncoder()

    def train(self, X: np.ndarray, y: np.ndarray) -> Dict[str, float]:
        """Train Random Forest classifier"""
        try:
            # Scale features
            X_scaled = self.scaler.fit_transform(X)

            # Encode labels
            y_encoded = self.label_encoder.fit_transform(y)

            # Create and train model
            self.model = RandomForestClassifier(
                n_estimators=self.config.get('n_estimators', 100),
                max_depth=self.config.get('max_depth', 10),
                random_state=42,
                n_jobs=-1
            )

            self.model.fit(X_scaled, y_encoded)
            self.is_trained = True

            logger.info(f"RandomForest trained on {len(X)} samples")
            return {'status': 'success', 'samples': len(X)}

        except Exception as e:
            logger.error(f"Training failed: {e}")
            return {'status': 'error', 'error': str(e)}

    def predict(self, X: np.ndarray) -> np.ndarray:
        """Predict class labels"""
        if not self.is_trained:
            raise ValueError("Model not trained")

        X_scaled = self.scaler.transform(X)
        return self.model.predict(X_scaled)

    def predict_score(self, X: np.ndarray) -> np.ndarray:
        """Get probability of attack"""
        if not self.is_trained:
            raise ValueError("Model not trained")

        X_scaled = self.scaler.transform(X)
        proba = self.model.predict_proba(X_scaled)

        # Get probability of attack class (assuming last class is attack)
        attack_idx = len(self.label_encoder.classes_) - 1
        if attack_idx < len(proba[0]):
            return proba[:, attack_idx]

        # Return max probability if no clear attack class
        return np.max(proba, axis=1)


class MLEngine:
    """Main ML engine that coordinates multiple detectors"""

    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.detectors: Dict[str, AnomalyDetector] = {}
        self.models_dir = "models"
        self._init_detectors()

    def _init_detectors(self):
        """Initialize all detectors"""
        # Get detector configs
        ml_config = self.config.get('ml_engine', {})
        models_config = ml_config.get('models', {})

        # Initialize Isolation Forest
        if models_config.get('isolation_forest', {}).get('enabled', True):
            self.detectors['isolation_forest'] = IsolationForestDetector(
                models_config.get('isolation_forest')
            )

        # Initialize One-Class SVM
        if models_config.get('one_class_svm', {}).get('enabled', True):
            self.detectors['one_class_svm'] = OneClassSVMDetector(
                models_config.get('one_class_svm')
            )

        # Initialize Random Forest
        if models_config.get('random_forest', {}).get('enabled', True):
            self.detectors['random_forest'] = RandomForestDetector(
                models_config.get('random_forest')
            )

        logger.info(f"Initialized {len(self.detectors)} detectors")

    def train(self, events: List[Event], labels: Optional[List[str]] = None) -> Dict[str, Any]:
        """Train all enabled detectors"""
        if not events:
            return {'status': 'error', 'error': 'No events provided'}

        # Extract features
        features = self._extract_features(events)

        if len(features) < 10:
            logger.warning(f"Not enough events for training: {len(features)}")
            return {'status': 'error', 'error': 'Insufficient data for training'}

        results = {}

        # Train Isolation Forest
        if 'isolation_forest' in self.detectors:
            result = self.detectors['isolation_forest'].train(features)
            results['isolation_forest'] = result

        # Train One-Class SVM
        if 'one_class_svm' in self.detectors:
            result = self.detectors['one_class_svm'].train(features)
            results['one_class_svm'] = result

        # Train Random Forest (if labels provided)
        if 'random_forest' in self.detectors and labels:
            # Create synthetic labels for demonstration
            # In production, these would come from labeled data
            y = self._create_synthetic_labels(features)
            result = self.detectors['random_forest'].train(features, y)
            results['random_forest'] = result

        return results

    def _extract_features(self, events: List[Event]) -> np.ndarray:
        """Extract feature vectors from events"""
        # Group events by time windows
        window_minutes = 15
        windows: Dict[str, List[Event]] = defaultdict(list)

        for event in events:
            # Round to window
            window_start = event.timestamp.replace(
                minute=(event.timestamp.minute //
                        window_minutes) * window_minutes,
                second=0,
                microsecond=0
            )
            key = window_start.isoformat()
            windows[key].append(event)

        # Create feature vectors for each window
        feature_vectors = []
        for key, window_events in sorted(windows.items()):
            fv = FeatureVector.from_events(window_events)
            feature_vectors.append(fv.to_array())

        return np.array(feature_vectors)

    def _create_synthetic_labels(self, features: np.ndarray) -> np.ndarray:
        """Create synthetic labels for training"""
        # Simple heuristic: high failed logins + unusual hours = attack
        labels = []
        for f in features:
            if f[1] > 3 or f[5] > 0.5:  # failed_logins > 3 or unusual_hour_activity > 0.5
                labels.append('attack')
            else:
                labels.append('normal')
        return np.array(labels)

    def predict(self, events: List[Event]) -> List[Dict[str, Any]]:
        """Predict anomalies for events"""
        if not events:
            return []

        # Extract features
        features = self._extract_features(events)

        if len(features) == 0:
            return []

        results = []

        # Get predictions from each detector
        for detector_name, detector in self.detectors.items():
            if not detector.is_trained:
                continue

            try:
                scores = detector.predict_score(features)

                for i, score in enumerate(scores):
                    if len(results) <= i:
                        results.append({
                            'window': i,
                            'scores': {},
                            'is_anomaly': False,
                            'anomaly_score': 0.0
                        })

                    results[i]['scores'][detector_name] = float(score)

                    # Aggregate scores
                    results[i]['anomaly_score'] = max(
                        results[i]['anomaly_score'],
                        float(score)
                    )

                    # Determine if anomalous
                    threshold = self.config.get('alerts', {}).get(
                        'severity', {}).get('high', {}).get('threshold', 0.7)
                    if results[i]['anomaly_score'] > threshold:
                        results[i]['is_anomaly'] = True

            except Exception as e:
                logger.error(f"Prediction error from {detector_name}: {e}")

        return results

    def analyze_event(self, event: Event) -> Dict[str, Any]:
        """Analyze a single event for anomalies"""
        # Create feature vector for single event
        fv = FeatureVector.from_events([event])
        features = fv.to_array().reshape(1, -1)

        result = {
            'event_id': event.id,
            'timestamp': event.timestamp.isoformat(),
            'source': event.source,
            'scores': {},
            'is_anomaly': False,
            'anomaly_score': 0.0
        }

        for detector_name, detector in self.detectors.items():
            if not detector.is_trained:
                continue

            try:
                score = detector.predict_score(features)[0]
                result['scores'][detector_name] = float(score)
                result['anomaly_score'] = max(
                    result['anomaly_score'], float(score))
            except Exception as e:
                logger.debug(f"Error in {detector_name}: {e}")

        # Determine anomaly status
        threshold = self.config.get('alerts', {}).get(
            'severity', {}).get('high', {}).get('threshold', 0.7)
        result['is_anomaly'] = result['anomaly_score'] > threshold

        return result

    def save_models(self) -> None:
        """Save all trained models"""
        os.makedirs(self.models_dir, exist_ok=True)

        for name, detector in self.detectors.items():
            if detector.is_trained:
                path = os.path.join(self.models_dir, f"{name}.pkl")
                detector.save(path)

        logger.info("All models saved")

    def load_models(self) -> bool:
        """Load all saved models"""
        if not os.path.exists(self.models_dir):
            return False

        loaded = False
        for name in os.listdir(self.models_dir):
            if name.endswith('.pkl'):
                detector_name = name.replace('.pkl', '')
                if detector_name in self.detectors:
                    path = os.path.join(self.models_dir, name)
                    if self.detectors[detector_name].load(path):
                        loaded = True

        if loaded:
            logger.info("Models loaded successfully")

        return loaded

    def get_model_info(self) -> Dict[str, Any]:
        """Get information about all models"""
        info = {}
        for name, detector in self.detectors.items():
            info[name] = {
                'trained': detector.is_trained,
                'config': detector.config
            }
        return info


# Global ML engine instance
ml_engine = MLEngine()
