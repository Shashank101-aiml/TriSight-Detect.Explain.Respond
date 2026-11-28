"""
Autoencoder for deep learning‑based anomaly detection.
Provides a fallback implementation when PyTorch is not available (e.g., low‑memory environments).
"""
import numpy as np
from typing import Dict, List, Tuple, Optional, Any

# Attempt to import PyTorch. If unavailable, define a stub API.
try:
    import torch
    import torch.nn as nn
    from torch.utils.data import DataLoader, TensorDataset
    TORCH_AVAILABLE = True
except ImportError:  # pragma: no cover
    TORCH_AVAILABLE = False
    # Minimal stub objects to keep type hints valid.
    class torch:  # type: ignore
        @staticmethod
        def device(arg):
            return 'cpu'
        @staticmethod
        def FloatTensor(data):
            raise RuntimeError('Torch not available')
        @staticmethod
        def no_grad():
            class DummyCtx:
                def __enter__(self): pass
                def __exit__(self, *exc): pass
            return DummyCtx()
        class cuda:
            @staticmethod
            def is_available():
                return False
    class nn:  # type: ignore
        class Module:
            pass
        class Sequential:
            def __init__(self, *args, **kwargs):
                pass
        class Linear:
            def __init__(self, *a, **k):
                pass
        class ReLU:
            def __init__(self, *a, **k):
                pass
        class BatchNorm1d:
            def __init__(self, *a, **k):
                pass
        class Dropout:
            def __init__(self, *a, **k):
                pass
    class DataLoader:
        def __init__(self, *a, **k):
            raise RuntimeError('Torch not available')
    class TensorDataset:
        def __init__(self, *a, **k):
            raise RuntimeError('Torch not available')

import logging
logger = logging.getLogger(__name__)

if TORCH_AVAILABLE:
    class AutoencoderNetwork(nn.Module):
        """PyTorch Autoencoder architecture."""
        def __init__(self, input_dim: int, encoding_dim: int = 32):
            super().__init__()
            self.encoder = nn.Sequential(
                nn.Linear(input_dim, 128), nn.ReLU(), nn.BatchNorm1d(128), nn.Dropout(0.2),
                nn.Linear(128, 64), nn.ReLU(), nn.BatchNorm1d(64), nn.Dropout(0.2),
                nn.Linear(64, encoding_dim), nn.ReLU()
            )
            self.decoder = nn.Sequential(
                nn.Linear(encoding_dim, 64), nn.ReLU(), nn.BatchNorm1d(64), nn.Dropout(0.2),
                nn.Linear(64, 128), nn.ReLU(), nn.BatchNorm1d(128), nn.Dropout(0.2),
                nn.Linear(128, input_dim)
            )
        def forward(self, x):
            return self.decoder(self.encoder(x))
        def encode(self, x):
            return self.encoder(x)
else:
    # Stub network keeping the same name for type compatibility.
    class AutoencoderNetwork:
        def __init__(self, *a, **k):
            pass
        def __call__(self, x):
            raise RuntimeError('Torch not available')
        def eval(self):
            pass
        def to(self, device):
            return self

class AutoencoderModel:
    """Wrapper exposing a consistent API regardless of torch availability.
    When torch is missing, the model acts as a no‑op that never flags anomalies.
    """
    def __init__(self, encoding_dim: int = 32, learning_rate: float = 0.001,
                 epochs: int = 50, batch_size: int = 256, device: Optional[str] = None):
        self.encoding_dim = encoding_dim
        self.learning_rate = learning_rate
        self.epochs = epochs
        self.batch_size = batch_size
        self.device = torch.device('cpu') if not TORCH_AVAILABLE else (
            torch.device('cuda' if torch.cuda.is_available() else 'cpu')
            if device is None else torch.device(device)
        )
        self.model: Optional[AutoencoderNetwork] = None
        self.threshold: float = 0.0
        self.is_trained = False
        self.feature_names: Optional[List[str]] = None
        self.input_dim: Optional[int] = None

    def train(self, X_train: np.ndarray, feature_names: Optional[List[str]] = None,
              X_val: Optional[np.ndarray] = None) -> Dict[str, Any]:
        if not TORCH_AVAILABLE:
            raise RuntimeError('Torch is not available; cannot train Autoencoder.')
        logger.info(f"Training Autoencoder with {len(X_train)} samples on {self.device}")
        self.input_dim = X_train.shape[1]
        self.feature_names = feature_names
        self.model = AutoencoderNetwork(self.input_dim, self.encoding_dim).to(self.device)
        X_tensor = torch.FloatTensor(X_train).to(self.device)
        dataset = TensorDataset(X_tensor, X_tensor)
        # Use drop_last to avoid batch‑norm errors on size‑1 batches.
        dataloader = DataLoader(dataset, batch_size=self.batch_size, shuffle=True, drop_last=True)
        criterion = nn.MSELoss()
        optimizer = torch.optim.Adam(self.model.parameters(), lr=self.learning_rate)
        scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(optimizer, mode='min', factor=0.5, patience=5)
        history = {'train_loss': [], 'val_loss': []}
        for epoch in range(self.epochs):
            self.model.train()
            train_loss = 0.0
            for batch_x, _ in dataloader:
                optimizer.zero_grad()
                outputs = self.model(batch_x)
                loss = criterion(outputs, batch_x)
                loss.backward()
                optimizer.step()
                train_loss += loss.item()
            train_loss /= len(dataloader)
            history['train_loss'].append(train_loss)
            if X_val is not None:
                self.model.eval()
                with torch.no_grad():
                    X_val_tensor = torch.FloatTensor(X_val).to(self.device)
                    val_outputs = self.model(X_val_tensor)
                    val_loss = criterion(val_outputs, X_val_tensor).item()
                    history['val_loss'].append(val_loss)
                    scheduler.step(val_loss)
            else:
                scheduler.step(train_loss)
            if (epoch + 1) % 10 == 0:
                logger.info(f"Epoch {epoch + 1}/{self.epochs}, Loss: {train_loss:.6f}")
        # Compute threshold
        self.model.eval()
        with torch.no_grad():
            reconstructed = self.model(X_tensor)
            errors = torch.mean((X_tensor - reconstructed) ** 2, dim=1).cpu().numpy()
            self.threshold = float(np.percentile(errors, 95))
        self.is_trained = True
        metrics = {
            'final_loss': history['train_loss'][-1],
            'threshold': self.threshold,
            'n_samples': len(X_train),
            'n_features': self.input_dim,
            'epochs': self.epochs,
        }
        logger.info(f"Training completed. Threshold: {self.threshold:.6f}")
        return metrics

    def predict(self, X: np.ndarray) -> np.ndarray:
        if not self.is_trained:
            raise ValueError('Model must be trained before prediction')
        errors = self.get_reconstruction_error(X)
        return (errors > self.threshold).astype(int)

    def get_reconstruction_error(self, X: np.ndarray) -> np.ndarray:
        if not self.is_trained:
            raise ValueError('Model must be trained before prediction')
        self.model.eval()
        with torch.no_grad():
            X_tensor = torch.FloatTensor(X).to(self.device)
            reconstructed = self.model(X_tensor)
            errors = torch.mean((X_tensor - reconstructed) ** 2, dim=1).cpu().numpy()
            return errors

    # The original code provided a convenience ``predict_with_scores`` method.
    def predict_with_scores(self, X: np.ndarray) -> List[Tuple[bool, float, str]]:
        if not self.is_trained:
            # Return neutral scores when not trained.
            return [(False, 0.0, 'Low') for _ in range(len(X))]
        errors = self.get_reconstruction_error(X)
        preds = errors > self.threshold
        results = []
        for is_anom, err in zip(preds, errors):
            ratio = err / self.threshold if self.threshold > 0 else err
            if ratio > 5:
                sev = 'Critical'
            elif ratio > 3:
                sev = 'High'
            elif ratio > 1.5:
                sev = 'Medium'
            else:
                sev = 'Low'
            results.append((bool(is_anom), float(err), sev))
        return results

    def save(self, path: str) -> None:
        if not self.is_trained:
            raise ValueError('Cannot save untrained model')
        if not TORCH_AVAILABLE:
            raise RuntimeError('Cannot save without torch')
        torch.save({
            'model_state': self.model.state_dict(),
            'input_dim': self.input_dim,
            'encoding_dim': self.encoding_dim,
            'threshold': self.threshold,
            'feature_names': self.feature_names,
        }, path)
        logger.info(f"Autoencoder model saved to {path}")

    @classmethod
    def load(cls, path: str, device: Optional[str] = None) -> 'AutoencoderModel':
        if not TORCH_AVAILABLE:
            # Return a dummy, untrained instance.
            logger.warning('Torch unavailable – loading dummy AutoencoderModel')
            return cls()
        save_dict = torch.load(path, map_location='cpu')
        instance = cls(encoding_dim=save_dict['encoding_dim'], device=device)
        instance.input_dim = save_dict['input_dim']
        instance.threshold = save_dict['threshold']
        instance.feature_names = save_dict['feature_names']
        instance.model = AutoencoderNetwork(instance.input_dim, instance.encoding_dim).to(instance.device)
        instance.model.load_state_dict(save_dict['model_state'])
        instance.model.eval()
        instance.is_trained = True
        logger.info(f"Autoencoder model loaded from {path}")
        return instance
