import joblib
import pandas as pd

MODEL_PATH = "models/ids_model.pkl"


class IDSPredictor:
    def __init__(self, model_path=MODEL_PATH):
        bundle = joblib.load(model_path)
        self.model = bundle["model"]
        self.features = bundle["features"]

    def predict_from_dict(self, feature_dict):
        row = {}

        for feature in self.features:
            row[feature] = feature_dict.get(feature, 0)

        df = pd.DataFrame([row])

        prediction = self.model.predict(df)[0]

        confidence = None
        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(df)[0]
            confidence = max(probs)

        return prediction, confidence