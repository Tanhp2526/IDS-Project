import pandas as pd
import joblib
import os
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report, accuracy_score,
    confusion_matrix, ConfusionMatrixDisplay
)
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OrdinalEncoder
import matplotlib
matplotlib.use('Agg')  # Non-interactive backend
import matplotlib.pyplot as plt
import seaborn as sns


def train_ids():
    os.makedirs("results", exist_ok=True)
    os.makedirs("model", exist_ok=True)

    # __ 1. Load processed data __________________________________________
    print("[1/11] Loading data...")
    train_df = pd.read_csv("data/processed/cleaned_train.csv")
    test_df  = pd.read_csv("data/processed/cleaned_test.csv")

    X_full = train_df.drop(["label"], axis=1)
    y_full = train_df["label"]

    # __ 2. Train / Validation split _____________________________________
    X_train, X_val, y_train, y_val = train_test_split(
        X_full, y_full, test_size=0.2, random_state=42, stratify=y_full
    )
    print(f"       Train: {len(X_train)} | Validation: {len(X_val)}")

    # __ 3. Pipeline: Encoding + RandomForest ____________________________
    cat_cols = ['protocol_type', 'service', 'flag']
    num_cols = [c for c in X_train.columns if c not in cat_cols]

    preprocessor = ColumnTransformer(
        transformers=[
            ("cat", OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1), cat_cols),
            ("num", "passthrough", num_cols),
        ],
        remainder="drop",
    )

    clf = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        min_samples_split=2,
        criterion="entropy",
        random_state=42,
        n_jobs=-1,
    )

    model = Pipeline(steps=[("preprocess", preprocessor), ("clf", clf)])

    # __ 4. Train ________________________________________________________
    print("\n[2/11] Training model (RandomForest 300 trees)... please wait.")
    model.fit(X_train, y_train)
    print("[OK] Training complete!")

    # __ 5. Evaluate on INTERNAL validation split ________________________
    y_val_pred = model.predict(X_val)
    val_acc = accuracy_score(y_val, y_val_pred) * 100
    val_report = classification_report(y_val, y_val_pred, target_names=["Normal", "Attack"])

    print("\n" + "=" * 60)
    print("   [3/11] EVALUATION - Internal Validation Split (20%)")
    print("=" * 60)
    print(f"   Accuracy: {val_acc:.2f}%")
    print(val_report)

    # __ 6. Evaluate on OFFICIAL KDDTest+ ________________________________
    X_official = test_df.drop(["label"], axis=1)
    y_official = test_df["label"]
    y_official_pred = model.predict(X_official)
    off_acc = accuracy_score(y_official, y_official_pred) * 100
    off_report = classification_report(y_official, y_official_pred, target_names=["Normal", "Attack"])

    print("=" * 60)
    print("   [4/11] EVALUATION - Official KDDTest+")
    print("=" * 60)
    print(f"   Accuracy: {off_acc:.2f}%")
    print(off_report)

    # __ 7. Cross-validation (5-fold) ____________________________________
    print("[5/11] Running 5-fold cross-validation on training set...")
    # Cross-validate on the preprocessed data
    cv_scores = cross_val_score(model, X_full, y_full, cv=5, scoring='accuracy', n_jobs=-1)
    print(f"   CV Scores: {[f'{s*100:.2f}%' for s in cv_scores]}")
    print(f"   CV Mean:   {cv_scores.mean()*100:.2f}% ± {cv_scores.std()*100:.2f}%")

    # __ 8. Confusion Matrix — Validation ________________________________
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))

    cm_val = confusion_matrix(y_val, y_val_pred)
    sns.heatmap(cm_val, annot=True, fmt='d', cmap='Blues',
                xticklabels=["Normal", "Attack"],
                yticklabels=["Normal", "Attack"], ax=axes[0])
    axes[0].set_title(f'Validation Split — Acc: {val_acc:.2f}%')
    axes[0].set_ylabel('Actual')
    axes[0].set_xlabel('Predicted')

    cm_off = confusion_matrix(y_official, y_official_pred)
    sns.heatmap(cm_off, annot=True, fmt='d', cmap='Oranges',
                xticklabels=["Normal", "Attack"],
                yticklabels=["Normal", "Attack"], ax=axes[1])
    axes[1].set_title(f'KDDTest+ — Acc: {off_acc:.2f}%')
    axes[1].set_ylabel('Actual')
    axes[1].set_xlabel('Predicted')

    plt.tight_layout()
    plt.savefig("results/confusion_matrix.png", dpi=150)
    print("\n[6/11] Saved confusion matrix -> results/confusion_matrix.png")

    # __ 9. Feature Importance (Top 15) __________________________________
    feature_names = cat_cols + num_cols
    importances = model.named_steps['clf'].feature_importances_
    indices = np.argsort(importances)[::-1][:15]

    fig2, ax2 = plt.subplots(figsize=(10, 6))
    colors = sns.color_palette("viridis", 15)
    ax2.barh(range(15), importances[indices][::-1], color=colors)
    ax2.set_yticks(range(15))
    ax2.set_yticklabels([feature_names[i] for i in indices][::-1])
    ax2.set_xlabel('Importance')
    ax2.set_title('Top 15 Feature Importance (Random Forest)')
    plt.tight_layout()
    plt.savefig("results/feature_importance.png", dpi=150)
    print("[7/11] Saved feature importance -> results/feature_importance.png")

    # __ 10. Save evaluation report ______________________________________
    with open("results/evaluation.txt", "w", encoding="utf-8") as f:
        f.write("=" * 60 + "\n")
        f.write("   IDS MODEL EVALUATION REPORT\n")
        f.write("   Model: RandomForest (300 trees, entropy)\n")
        f.write("   Dataset: NSL-KDD\n")
        f.write("=" * 60 + "\n\n")

        f.write("--- INTERNAL VALIDATION SPLIT (20%) ---\n")
        f.write(f"Accuracy: {val_acc:.2f}%\n\n")
        f.write(val_report + "\n")
        f.write(f"Confusion Matrix:\n{cm_val}\n\n")

        f.write("--- OFFICIAL KDDTest+ ---\n")
        f.write(f"Accuracy: {off_acc:.2f}%\n\n")
        f.write(off_report + "\n")
        f.write(f"Confusion Matrix:\n{cm_off}\n\n")

        f.write("--- 5-FOLD CROSS-VALIDATION ---\n")
        f.write(f"Scores: {[f'{s*100:.2f}%' for s in cv_scores]}\n")
        f.write(f"Mean:   {cv_scores.mean()*100:.2f}% ± {cv_scores.std()*100:.2f}%\n\n")

        f.write("--- TOP 15 FEATURE IMPORTANCE ---\n")
        for rank, idx in enumerate(indices, 1):
            f.write(f"  {rank:>2}. {feature_names[idx]:<35} {importances[idx]:.4f}\n")

    print("[8/11] Saved evaluation report -> results/evaluation.txt")

    # __ 11. Save model pipeline _________________________________________
    joblib.dump(model, "model/trained_model.pkl")
    print("\n[9/11] Saved model pipeline -> model/trained_model.pkl")
    print("\n[DONE] All done!")

if __name__ == "__main__":
    train_ids()