import pandas as pd
import joblib
import os
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report

DATA_PATH = "data/Merged01.csv"
MODEL_PATH = "models/ids_model.pkl"

print("Loading dataset...")

df = pd.read_csv(DATA_PATH)

print("Dataset shape:", df.shape)

# Clean column names
df.columns = df.columns.str.strip()

# Find label column
label_col = None
for col in df.columns:
    if "label" in col.lower():
        label_col = col
        break

if label_col is None:
    raise Exception("Label column not found")

print("Label column:", label_col)

# Convert label to binary
df[label_col] = df[label_col].apply(
    lambda x: "BENIGN" if str(x).strip().upper() == "BENIGN" else "ATTACK"
)

# Select numeric features only
X = df.select_dtypes(include=["int64", "float64"]).copy()
y = df[label_col]

print("Features used:", X.columns)

# Replace inf / -inf with NaN
X = X.replace([np.inf, -np.inf], np.nan)

# Drop rows with missing values
valid_index = X.dropna().index
X = X.loc[valid_index]
y = y.loc[valid_index]

# Remove very huge values if any remain
X = X.astype("float64")
X = X.clip(lower=-1e12, upper=1e12)

print("Cleaned dataset shape:", X.shape)

# Train test split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

print("Training model...")

model = RandomForestClassifier(
    n_estimators=100,
    n_jobs=-1,
    random_state=42
)

model.fit(X_train, y_train)

print("Testing model...")

pred = model.predict(X_test)

print(classification_report(y_test, pred))

os.makedirs("models", exist_ok=True)
joblib.dump({
    "model": model,
    "features": list(X.columns)
}, MODEL_PATH)

print("Model saved to:", MODEL_PATH)