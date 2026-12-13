from pathlib import Path

import numpy as np

from ml.inference.url_features import (
    FEATURE_COLUMNS,
    extract_url_features,
)


BASE_DIR = Path(__file__).resolve().parents[2]

MODEL_PATH = (
    BASE_DIR
    / "ml"
    / "url_model"
    / "url_phishing_model.npz"
)


class URLPhishingModel:

    def __init__(self, model_path=MODEL_PATH):

        if not model_path.exists():
            raise FileNotFoundError(
                f"Model not found: {model_path}"
            )

        model = np.load(model_path)

        self.weights = model["weights"]
        self.bias = float(model["bias"][0])
        self.mean = model["mean"]
        self.std = model["std"]

    @staticmethod
    def sigmoid(value):

        value = np.clip(
            value,
            -50,
            50,
        )

        return 1.0 / (
            1.0 + np.exp(-value)
        )

    def predict(self, url: str) -> dict:

        features = extract_url_features(url)

        values = np.array(
            [
                features[column]
                for column in FEATURE_COLUMNS
            ],
            dtype=np.float64,
        )

        # Safety check: training and inference
        # must use exactly the same number of features.
        if len(values) != len(self.mean):
            raise ValueError(
                f"Feature mismatch: "
                f"extracted={len(values)}, "
                f"model={len(self.mean)}"
            )

        # Prevent division by zero.
        safe_std = np.where(
            self.std == 0,
            1.0,
            self.std,
        )

        # Standardize using statistics learned
        # during training.
        values = (
            values - self.mean
        ) / safe_std

        logit = (
            values @ self.weights
            + self.bias
        )

        phishing_probability = self.sigmoid(
            logit
        )

        return {
            "phishing_probability": round(
                float(phishing_probability),
                6,
            ),
            "legitimate_probability": round(
                float(
                    1.0
                    - phishing_probability
                ),
                6,
            ),
            "features": features,
        }

    def predict_with_attribution(self, url: str, top_k: int = 8) -> dict:
        """Run inference and compute exact standardized logit feature attributions."""
        features = extract_url_features(url)
        values = np.array(
            [features[column] for column in FEATURE_COLUMNS],
            dtype=np.float64,
        )
        if len(values) != len(self.mean):
            raise ValueError(
                f"Feature mismatch: extracted={len(values)}, model={len(self.mean)}"
            )
        safe_std = np.where(self.std == 0, 1.0, self.std)
        scaled = (values - self.mean) / safe_std
        contributions = scaled * self.weights
        logit = float(np.sum(contributions) + self.bias)
        phishing_probability = float(self.sigmoid(logit))

        ranked = sorted(
            zip(FEATURE_COLUMNS, contributions.tolist()),
            key=lambda item: abs(item[1]),
            reverse=True,
        )[:top_k]
        attributions = [
            {
                "feature": name,
                "value": features[name],
                "contribution": round(float(contrib), 4),
                "direction": "increases_risk" if contrib > 0 else "reduces_risk",
            }
            for name, contrib in ranked
            if abs(contrib) > 1e-4
        ]

        return {
            "phishing_probability": round(phishing_probability, 6),
            "legitimate_probability": round(1.0 - phishing_probability, 6),
            "features": features,
            "logit": round(logit, 4),
            "attributions": attributions,
        }


url_phishing_model = URLPhishingModel()