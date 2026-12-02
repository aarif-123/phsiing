import json
import numpy as np
import pandas as pd
import lightgbm as lgb
from pathlib import Path
from sklearn.metrics import (accuracy_score, precision_score, recall_score, 
                             f1_score, roc_auc_score, average_precision_score, 
                             confusion_matrix)

model_path = Path("backend/app/models/lgbm_fastgate.txt")
data_path = Path("evaluationdataset/lightgbm/Dataset.csv")

print("Loading model...")
model = lgb.Booster(model_file=str(model_path))
print(f"Model: {model.num_feature()} features, {model.num_trees()} trees")
print(f"Features: {model.feature_name()}")

print("Loading dataset...")
df = pd.read_csv(data_path)
print(f"Dataset: {df.shape}")
print(f"Target dist: {df['Type'].value_counts().to_dict()}")

# Extract 18 features
X = pd.DataFrame(index=df.index)
X['URLLength'] = df['url_length'].astype(float)
X['DomainLength'] = df['domain_length'].astype(float)
X['IsDomainIP'] = 0.0
X['TLDLength'] = 3.0
X['NoOfSubDomain'] = df['number_of_subdomains'].astype(float)
X['HasObfuscation'] = 0.0
X['NoOfObfuscatedChar'] = 0.0
X['ObfuscationRatio'] = 0.0
X['NoOfLettersInURL'] = (df['url_length'] - df['number_of_digits_in_url'] - df['number_of_special_char_in_url']).clip(lower=0).astype(float)
X['LetterRatioInURL'] = np.where(df['url_length']>0, X['NoOfLettersInURL']/df['url_length'], 0.0)
X['NoOfDegitsInURL'] = df['number_of_digits_in_url'].astype(float)
X['DegitRatioInURL'] = np.where(df['url_length']>0, df['number_of_digits_in_url']/df['url_length'], 0.0)
X['NoOfEqualsInURL'] = df['number_of_equal_in_url'].astype(float)
X['NoOfQMarkInURL'] = df['number_of_questionmark_in_url'].astype(float)
X['NoOfAmpersandInURL'] = 0.0
X['NoOfOtherSpecialCharsInURL'] = df['number_of_special_char_in_url'].astype(float)
X['SpacialCharRatioInURL'] = np.where(df['url_length']>0, df['number_of_special_char_in_url']/df['url_length'], 0.0)
X['IsHTTPS'] = 1.0

X = X.fillna(0).replace([np.inf, -np.inf], 0)
y = df['Type'].astype(int).values

print(f"Feature matrix: {X.shape}")
probs = model.predict(X.values, predict_disable_shape_check=True)

print()
print("RESULTS:")
for thresh in [0.5, 0.3, 0.2, 0.1, 0.085, 0.05]:
    preds = (probs >= thresh).astype(int)
    acc = accuracy_score(y, preds)
    prec = precision_score(y, preds, zero_division=0)
    rec = recall_score(y, preds, zero_division=0)
    f1 = f1_score(y, preds, zero_division=0)
    roc = roc_auc_score(y, probs)
    pr = average_precision_score(y, probs)
    cm = confusion_matrix(y, preds, labels=[0,1])
    print(f"Thresh={thresh}: Acc={acc:.4f} Prec={prec:.4f} Rec={rec:.4f} F1={f1:.4f} ROC={roc:.4f} PR={pr:.4f}")
    print(f"  CM: {cm}")

# Best F1
best_f1 = 0
best_t = 0.5
for t in np.arange(0.01, 0.99, 0.01):
    p = (probs >= t).astype(int)
    f = f1_score(y, p, zero_division=0)
    if f > best_f1:
        best_f1 = f
        best_t = t
print(f"\nBest F1={best_f1:.4f} at thresh={best_t:.3f}")

# Feature importance
imp = pd.DataFrame({'feature': model.feature_name(), 
                    'gain': model.feature_importance('gain'), 
                    'split': model.feature_importance('split')}).sort_values('gain', ascending=False)
print("\nFeature Importance:")
print(imp.to_string(index=False))