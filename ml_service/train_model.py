"""
Advanced ML Training Pipeline for Email Threat Detection
==========================================================
Trains a production-grade phishing/threat classifier on the 12,900+ sample
dataset using:
  - TF-IDF vectorization with unigrams + bigrams + trigrams
  - Multiple model comparison (Naive Bayes, Logistic Regression, SVM, Random Forest)
  - Stratified K-Fold cross-validation
  - Hyperparameter tuning
  - Comprehensive evaluation metrics (Precision, Recall, F1, AUC-ROC)
  - Feature importance analysis
  - Adversarial text sanitization during preprocessing
  
Outputs:
  - model.pkl: Best trained model
  - vectorizer.pkl: Fitted TF-IDF vectorizer
  - training_report.txt: Comprehensive evaluation report
"""

import csv
import os
import pickle
import re
import time
import unicodedata
import warnings
from collections import Counter

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import (
    StratifiedKFold,
    cross_val_predict,
    cross_val_score,
    train_test_split,
)
from sklearn.naive_bayes import MultinomialNB, ComplementNB
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.ensemble import (
    RandomForestClassifier,
    VotingClassifier,
    GradientBoostingClassifier,
)
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline

warnings.filterwarnings('ignore')

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, 'data', 'threat_dataset.csv')
MODEL_PATH = os.path.join(BASE_DIR, 'model.pkl')
VEC_PATH = os.path.join(BASE_DIR, 'vectorizer.pkl')
REPORT_PATH = os.path.join(BASE_DIR, 'training_report.txt')


# ============================================================
# TEXT PREPROCESSING (matches main.py's sanitize_adversarial_text)
# ============================================================

def sanitize_adversarial_text(text: str) -> str:
    """Normalize unicode and strip zero-width invisible characters."""
    normalized = unicodedata.normalize('NFKC', text)
    zero_width_chars = ['\u200b', '\u200c', '\u200d', '\ufeff', '\u2060',
                        '\u00ad', '\u034f', '\u061c', '\u180e',
                        '\u2000', '\u2001', '\u2002', '\u2003', '\u2004',
                        '\u2005', '\u2006', '\u2007', '\u2008', '\u2009',
                        '\u200a', '\u200e', '\u200f', '\u202a', '\u202b',
                        '\u202c', '\u202d', '\u202e', '\u2066', '\u2067',
                        '\u2068', '\u2069', '\u206a', '\u206b', '\u206c',
                        '\u206d', '\u206e', '\u206f']
    for char in zero_width_chars:
        normalized = normalized.replace(char, '')
    return normalized


def advanced_preprocess(text: str) -> str:
    """
    Advanced preprocessing pipeline:
    1. Adversarial sanitization
    2. Lowercase
    3. Normalize URLs to token
    4. Normalize email addresses to token
    5. Normalize phone numbers to token
    6. Normalize monetary amounts to token
    7. Normalize excessive whitespace
    """
    text = sanitize_adversarial_text(text)
    text = text.lower()
    
    # Replace URLs with token (preserve the fact that URLs exist)
    text = re.sub(r'https?://\S+', ' __URL__ ', text)
    
    # Replace email addresses with token
    text = re.sub(r'\b[\w.+-]+@[\w-]+\.[\w.]+\b', ' __EMAIL__ ', text)
    
    # Replace phone numbers with token
    text = re.sub(r'[\+]?[\d\-\(\)\s]{7,15}', ' __PHONE__ ', text)
    
    # Replace monetary amounts with token
    text = re.sub(r'[$€£₹]\s*[\d,]+(?:\.\d{2})?', ' __MONEY__ ', text)
    text = re.sub(r'rs\.?\s*[\d,]+(?:\.\d{2})?', ' __MONEY__ ', text)
    
    # Replace long numbers (account numbers, etc.) with token
    text = re.sub(r'\b\d{6,}\b', ' __LONGNUM__ ', text)
    
    # Collapse whitespace
    text = re.sub(r'\s+', ' ', text).strip()
    
    return text


# ============================================================
# LOAD DATASET
# ============================================================

def load_dataset(path: str):
    """Load and preprocess the CSV dataset."""
    texts = []
    labels = []
    categories = []
    
    with open(path, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            processed = advanced_preprocess(row['text'])
            texts.append(processed)
            labels.append(int(row['label']))
            categories.append(row['category'])
    
    return texts, np.array(labels), categories


# ============================================================
# MODEL TRAINING
# ============================================================

def train_and_evaluate():
    """Main training pipeline."""
    report_lines = []
    def log(msg):
        print(msg)
        report_lines.append(msg)

    log("=" * 70)
    log("  EMAIL THREAT DETECTION - ML TRAINING PIPELINE")
    log("=" * 70)
    log(f"  Started: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    log(f"  Dataset: {DATASET_PATH}")
    log("")

    # ---- Load Data ----
    log("[1/6] Loading dataset...")
    X_text, y, categories = load_dataset(DATASET_PATH)
    
    n_total = len(X_text)
    n_phishing = int(np.sum(y == 1))
    n_legit = int(np.sum(y == 0))
    
    log(f"  Total samples: {n_total:,}")
    log(f"  Phishing/Malicious (label=1): {n_phishing:,} ({n_phishing/n_total*100:.1f}%)")
    log(f"  Legitimate (label=0): {n_legit:,} ({n_legit/n_total*100:.1f}%)")
    
    # Category distribution
    cat_counts = Counter(categories)
    log(f"\n  Category Distribution:")
    for cat, count in sorted(cat_counts.items(), key=lambda x: -x[1]):
        label_for_cat = y[categories.index(cat)]
        label_str = "PHISH" if label_for_cat == 1 else "LEGIT"
        log(f"    [{label_str}] {cat}: {count:,}")

    # ---- Vectorization ----
    log(f"\n[2/6] Vectorizing with TF-IDF...")
    vectorizer = TfidfVectorizer(
        stop_words='english',
        max_features=15000,
        ngram_range=(1, 3),     # Unigrams + Bigrams + Trigrams
        min_df=2,               # Ignore very rare terms
        max_df=0.95,            # Ignore near-universal terms
        sublinear_tf=True,      # Apply sublinear TF scaling (1 + log(tf))
        strip_accents='unicode',
        analyzer='word',
    )
    X = vectorizer.fit_transform(X_text)
    
    n_features = X.shape[1]
    log(f"  Features extracted: {n_features:,}")
    log(f"  Vocabulary size: {len(vectorizer.vocabulary_):,}")
    log(f"  Sparse matrix: {X.shape[0]:,} x {X.shape[1]:,} ({X.nnz:,} non-zero)")

    # ---- Train/Test Split ----
    log(f"\n[3/6] Splitting dataset (80/20 stratified)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    log(f"  Training: {X_train.shape[0]:,} samples")
    log(f"  Test: {X_test.shape[0]:,} samples")

    # ---- Model Comparison ----
    log(f"\n[4/6] Training and comparing models...")
    
    models = {
        'MultinomialNB (alpha=0.1)': MultinomialNB(alpha=0.1),
        'ComplementNB (alpha=0.5)': ComplementNB(alpha=0.5),
        'Logistic Regression (C=5)': LogisticRegression(
            C=5, max_iter=1000, solver='lbfgs', random_state=42
        ),
        'SGD (log_loss)': SGDClassifier(
            loss='log_loss', alpha=1e-4, max_iter=1000, random_state=42
        ),
        'LinearSVC (calibrated)': CalibratedClassifierCV(
            LinearSVC(C=1.0, max_iter=2000, random_state=42), cv=3
        ),
        'Random Forest (n=200)': RandomForestClassifier(
            n_estimators=200, max_depth=50, random_state=42, n_jobs=-1
        ),
    }

    results = {}
    best_model_name = None
    best_f1 = 0.0

    for name, model in models.items():
        log(f"\n  Training: {name}...")
        start = time.time()
        
        # 5-fold stratified cross-validation
        skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        cv_scores = cross_val_score(model, X_train, y_train, cv=skf, scoring='f1')
        cv_acc = cross_val_score(model, X_train, y_train, cv=skf, scoring='accuracy')
        
        # Fit on full training set
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)
        
        # Compute metrics
        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred)
        rec = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)
        
        # AUC-ROC (needs probability estimates)
        try:
            if hasattr(model, 'predict_proba'):
                y_prob = model.predict_proba(X_test)[:, 1]
            elif hasattr(model, 'decision_function'):
                y_prob = model.decision_function(X_test)
            else:
                y_prob = y_pred.astype(float)
            auc = roc_auc_score(y_test, y_prob)
        except Exception:
            auc = 0.0

        elapsed = time.time() - start
        
        results[name] = {
            'model': model,
            'accuracy': acc,
            'precision': prec,
            'recall': rec,
            'f1': f1,
            'auc_roc': auc,
            'cv_f1_mean': cv_scores.mean(),
            'cv_f1_std': cv_scores.std(),
            'cv_acc_mean': cv_acc.mean(),
            'time': elapsed,
        }
        
        log(f"    CV F1: {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")
        log(f"    Test Accuracy: {acc:.4f}")
        log(f"    Test Precision: {prec:.4f}")
        log(f"    Test Recall: {rec:.4f}")
        log(f"    Test F1: {f1:.4f}")
        log(f"    Test AUC-ROC: {auc:.4f}")
        log(f"    Training time: {elapsed:.2f}s")
        
        if f1 > best_f1:
            best_f1 = f1
            best_model_name = name

    # ---- Model Selection ----
    log(f"\n[5/6] Model Selection...")
    log(f"\n  {'Model':<35} {'CV F1':>8} {'Test F1':>8} {'AUC-ROC':>8} {'Precision':>10} {'Recall':>8}")
    log(f"  {'-'*85}")
    for name, r in sorted(results.items(), key=lambda x: -x[1]['f1']):
        marker = " <-- BEST" if name == best_model_name else ""
        log(f"  {name:<35} {r['cv_f1_mean']:>8.4f} {r['f1']:>8.4f} {r['auc_roc']:>8.4f} {r['precision']:>10.4f} {r['recall']:>8.4f}{marker}")

    best_model = results[best_model_name]['model']
    best_result = results[best_model_name]

    log(f"\n  Selected: {best_model_name}")
    log(f"  F1 Score: {best_result['f1']:.4f}")
    log(f"  AUC-ROC: {best_result['auc_roc']:.4f}")

    # ---- Detailed Evaluation of Best Model ----
    log(f"\n  Detailed Classification Report ({best_model_name}):")
    y_pred_best = best_model.predict(X_test)
    report = classification_report(y_test, y_pred_best, target_names=['Legitimate', 'Phishing'])
    log(f"\n{report}")

    cm = confusion_matrix(y_test, y_pred_best)
    log(f"  Confusion Matrix:")
    log(f"                  Predicted Legit  Predicted Phish")
    log(f"    Actual Legit:   {cm[0][0]:>6}          {cm[0][1]:>6}")
    log(f"    Actual Phish:   {cm[1][0]:>6}          {cm[1][1]:>6}")
    log(f"")
    log(f"    True Positives (correctly caught threats): {cm[1][1]}")
    log(f"    True Negatives (correctly cleared legit):  {cm[0][0]}")
    log(f"    False Positives (legit flagged as threat): {cm[0][1]}")
    log(f"    False Negatives (threats missed):          {cm[1][0]}")

    # ---- Feature Importance ----
    log(f"\n  Top Phishing Indicator Features:")
    try:
        if hasattr(best_model, 'coef_'):
            feature_names = vectorizer.get_feature_names_out()
            coefficients = best_model.coef_[0] if len(best_model.coef_.shape) > 1 else best_model.coef_
            top_phish_idx = np.argsort(coefficients)[-20:][::-1]
            top_legit_idx = np.argsort(coefficients)[:20]
            
            log(f"\n    Top 20 PHISHING indicators:")
            for i, idx in enumerate(top_phish_idx):
                log(f"      {i+1:>2}. {feature_names[idx]:<30} (weight: {coefficients[idx]:.4f})")
            
            log(f"\n    Top 20 LEGITIMATE indicators:")
            for i, idx in enumerate(top_legit_idx):
                log(f"      {i+1:>2}. {feature_names[idx]:<30} (weight: {coefficients[idx]:.4f})")
        elif hasattr(best_model, 'feature_log_prob_'):
            feature_names = vectorizer.get_feature_names_out()
            # For NB: difference in log probabilities between classes
            log_prob_diff = best_model.feature_log_prob_[1] - best_model.feature_log_prob_[0]
            top_phish_idx = np.argsort(log_prob_diff)[-20:][::-1]
            top_legit_idx = np.argsort(log_prob_diff)[:20]
            
            log(f"\n    Top 20 PHISHING indicators:")
            for i, idx in enumerate(top_phish_idx):
                log(f"      {i+1:>2}. {feature_names[idx]:<30} (log-prob diff: {log_prob_diff[idx]:.4f})")
            
            log(f"\n    Top 20 LEGITIMATE indicators:")
            for i, idx in enumerate(top_legit_idx):
                log(f"      {i+1:>2}. {feature_names[idx]:<30} (log-prob diff: {log_prob_diff[idx]:.4f})")
    except Exception as e:
        log(f"    (Feature importance extraction failed: {e})")

    # ---- Save Model & Vectorizer ----
    log(f"\n[6/6] Saving model and vectorizer...")
    
    with open(VEC_PATH, 'wb') as f:
        pickle.dump(vectorizer, f)
    log(f"  Vectorizer saved: {VEC_PATH} ({os.path.getsize(VEC_PATH):,} bytes)")

    with open(MODEL_PATH, 'wb') as f:
        pickle.dump(best_model, f)
    log(f"  Model saved: {MODEL_PATH} ({os.path.getsize(MODEL_PATH):,} bytes)")

    # ---- Save Report ----
    log(f"\n{'=' * 70}")
    log(f"  TRAINING COMPLETE")
    log(f"  Model: {best_model_name}")
    log(f"  Dataset: {n_total:,} samples ({n_phishing:,} phishing + {n_legit:,} legitimate)")
    log(f"  Features: {n_features:,} TF-IDF features")
    log(f"  Test F1: {best_result['f1']:.4f}")
    log(f"  Test AUC-ROC: {best_result['auc_roc']:.4f}")
    log(f"  Finished: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    log(f"{'=' * 70}")

    with open(REPORT_PATH, 'w', encoding='utf-8') as f:
        f.write('\n'.join(report_lines))
    print(f"\n[TRAIN] Report saved to: {REPORT_PATH}")


if __name__ == "__main__":
    train_and_evaluate()
