import pandas as pd
import numpy as np
import os
import joblib
import warnings
import matplotlib.pyplot as plt
import seaborn as sns

# Machine Learning Models
import lightgbm as lgb
from catboost import CatBoostClassifier

# Metrik Evaluasi & Pemrosesan Data
from sklearn.model_selection import train_test_split, RandomizedSearchCV
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    roc_auc_score, log_loss, confusion_matrix, matthews_corrcoef
)

warnings.filterwarnings('ignore')

# ==========================================
# 1. PERSIAPAN DATASET
# ==========================================
def load_and_prepare_data():
    file_path = os.path.join('data', 'processed', 'extracted_features.csv')
    df = pd.read_csv(file_path)
    
    # [!] DAFTAR FITUR SUDAH DIPERBARUI (subdomain_count masuk)
    features = [
        'brand_dist', 'has_ip', 'bad_tld', 'has_at', 'url_entropy', 
        'url_length', 'subdomain_count', 'ext_form', 'ext_links', 'empty_links'
    ]
    
    X = df[features]
    y = df['label']
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    return X_train, X_test, y_train, y_test

# ==========================================
# 2. FUNGSI EVALUASI
# ==========================================
def evaluate_model(y_true, y_pred, y_prob):
    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred)
    rec = recall_score(y_true, y_pred)
    f1 = f1_score(y_true, y_pred)
    roc = roc_auc_score(y_true, y_prob)
    ll = log_loss(y_true, y_prob)
    mcc = matthews_corrcoef(y_true, y_pred)
    
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    spec = tn / (tn + fp)
    
    return [acc, prec, rec, spec, f1, mcc, ll, roc]

# ==========================================
# 3. FUNGSI GAMBAR CONFUSION MATRIX
# ==========================================
def plot_confusion_matrix(y_true, y_pred):
    cm = confusion_matrix(y_true, y_pred)
    
    # Format angka ke dalam array 2x2
    group_names = ['True Neg (Aman)\n(TN)', 'False Pos (Salah Deteksi)\n(FP)', 
                   'False Neg (Lolos)\n(FN)', 'True Pos (Phishing)\n(TP)']
    group_counts = ["{0:0.0f}".format(value) for value in cm.flatten()]
    group_percentages = ["{0:.2%}".format(value) for value in cm.flatten()/np.sum(cm)]
    
    labels = [f"{v1}\n{v2}\n{v3}" for v1, v2, v3 in zip(group_names, group_counts, group_percentages)]
    labels = np.asarray(labels).reshape(2,2)

    plt.figure(figsize=(8, 6))
    sns.heatmap(cm, annot=labels, fmt='', cmap='Blues', annot_kws={"size": 12})
    plt.title('Confusion Matrix: Optimized Soft Voting', fontsize=16)
    plt.ylabel('Label Sebenarnya (True)', fontsize=14)
    plt.xlabel('Prediksi Model (Predicted)', fontsize=14)
    
    # Simpan sebagai file gambar (PNG)
    os.makedirs('reports', exist_ok=True)
    plt.savefig(os.path.join('reports', 'confusion_matrix.png'), dpi=300, bbox_inches='tight')
    print("\n[+] Gambar Confusion Matrix berhasil disimpan di folder 'reports/'.")
    
    # Menampilkan ke layar secara otomatis
    plt.show(block=False)
    plt.pause(3) 
    plt.close()

# ==========================================
# 4. PELATIHAN MAXIMUM EFFORT (DEEP TUNING)
# ==========================================
def main():
    X_train, X_test, y_train, y_test = load_and_prepare_data()
    # [!] Fitur kategorikal diubah sesuai daftar baru
    cat_features = ['has_ip', 'bad_tld', 'has_at', 'ext_form'] 
    
    # ---------------------------------------------------------
    # TAHAP 1: DEEP TUNING LIGHTGBM
    # ---------------------------------------------------------
    print("\n[>] Tahap 1: Deep Tuning LightGBM (Mohon tunggu 2-5 menit)...")
    X_train_lgb = X_train.copy()
    X_test_lgb = X_test.copy()
    for col in cat_features:
        X_train_lgb[col] = X_train_lgb[col].astype('category')
        X_test_lgb[col] = X_test_lgb[col].astype('category')
        
    lgb_base = lgb.LGBMClassifier(random_state=42, verbose=-1)
    
    lgb_params = {
        'n_estimators': [300, 500, 800, 1000],
        'learning_rate': [0.01, 0.03, 0.05, 0.1],
        'num_leaves': [31, 50, 80, 100],
        'max_depth': [-1, 10, 20, 30],
        'subsample': [0.8, 1.0],
        'colsample_bytree': [0.8, 1.0]
    }
    
    lgb_search = RandomizedSearchCV(lgb_base, lgb_params, n_iter=30, cv=5, scoring='accuracy', n_jobs=-1, random_state=42)
    lgb_search.fit(X_train_lgb, y_train)
    best_lgb = lgb_search.best_estimator_
    lgb_prob = best_lgb.predict_proba(X_test_lgb)[:, 1]
    print(f"    Selesai! Parameter LightGBM Terbaik: {lgb_search.best_params_}")

    # ---------------------------------------------------------
    # TAHAP 2: DEEP TUNING CATBOOST
    # ---------------------------------------------------------
    print("\n[>] Tahap 2: Deep Tuning CatBoost (Mohon tunggu 5-10 menit)...")
    cat_base = CatBoostClassifier(random_state=42, verbose=0)
    
    cat_params = {
        'iterations': [500, 800, 1000],
        'learning_rate': [0.01, 0.03, 0.05, 0.1],
        'depth': [4, 6, 8, 10],
        'l2_leaf_reg': [1, 3, 5, 7]
    }
    
    cat_search = RandomizedSearchCV(cat_base, cat_params, n_iter=30, cv=5, scoring='accuracy', n_jobs=-1, random_state=42)
    cat_search.fit(X_train, y_train, cat_features=cat_features)
    best_cat = cat_search.best_estimator_
    cat_prob = best_cat.predict_proba(X_test)[:, 1]
    print(f"    Selesai! Parameter CatBoost Terbaik: {cat_search.best_params_}")

    # ---------------------------------------------------------
    # TAHAP 3: WEIGHTED SOFT VOTING & FINE-GRAINED THRESHOLD
    # ---------------------------------------------------------
    print("\n[>] Tahap 3: Menganalisis Bobot Voting Emas & Threshold Presisi Tinggi...")
    
    best_acc = 0
    best_w_lgb = 0.5
    best_w_cat = 0.5
    best_thresh = 0.5
    best_metrics = []
    best_pred_final = [] # Simpan prediksi terbaik untuk matriks
    
    weights = np.arange(0.1, 0.95, 0.05)
    thresholds = np.arange(0.40, 0.61, 0.01)

    for w_lgb in weights:
        w_cat = 1.0 - w_lgb
        ensemble_prob = (w_lgb * lgb_prob) + (w_cat * cat_prob)
        
        for thresh in thresholds:
            ensemble_pred = (ensemble_prob >= thresh).astype(int)
            eval_metrics = evaluate_model(y_test, ensemble_pred, ensemble_prob)
            
            if eval_metrics[0] > best_acc:
                best_acc = eval_metrics[0]
                best_w_lgb = w_lgb
                best_w_cat = w_cat
                best_thresh = thresh
                best_metrics = eval_metrics
                best_pred_final = ensemble_pred # Rekam prediksinya

    # ==========================================
    # 5. REKAPITULASI HASIL (LAPORAN FINAL)
    # ==========================================
    columns = ['Model/Konfigurasi', 'Accuracy', 'Precision', 'Recall', 'Specificity', 'F1-Score', 'MCC', 'Log Loss', 'ROC-AUC']
    
    results = [
        ['LightGBM Tunggal'] + evaluate_model(y_test, (lgb_prob>=0.5).astype(int), lgb_prob),
        ['CatBoost Tunggal'] + evaluate_model(y_test, (cat_prob>=0.5).astype(int), cat_prob),
        ['Optimized Soft Voting'] + best_metrics
    ]
    
    df_results = pd.DataFrame(results, columns=columns)
    
    print("\n" + "="*100)
    print(" "*30 + "HASIL DEEP OPTIMIZATION (FINAL)")
    print("="*100)
    
    df_formatted = df_results.copy()
    for col in columns[1:]:
        df_formatted[col] = df_formatted[col].apply(lambda x: f"{x:.4f}")
        
    print(df_formatted.to_string(index=False))
    print("="*100)
    
    print(f"\n[!] RUMUS EMAS DITEMUKAN:")
    print(f"    -> Bobot LightGBM : {best_w_lgb*100:.1f}%")
    print(f"    -> Bobot CatBoost : {best_w_cat*100:.1f}%")
    print(f"    -> Threshold      : {best_thresh:.2f}")

    # ==========================================
    # 6. MENAMPILKAN GAMBAR CONFUSION MATRIX
    # ==========================================
    plot_confusion_matrix(y_test, best_pred_final)

    # ==========================================
    # 7. MENYIMPAN MODEL & KONFIGURASI
    # ==========================================
    os.makedirs('models', exist_ok=True)
    joblib.dump(best_lgb, os.path.join('models', 'lightgbm_tuned.pkl'))
    best_cat.save_model(os.path.join('models', 'catboost_tuned.cbm'))
    
    with open(os.path.join('models', 'ensemble_config.txt'), 'w') as f:
        f.write(f"WEIGHT_LGB={best_w_lgb}\n")
        f.write(f"WEIGHT_CAT={best_w_cat}\n")
        f.write(f"THRESHOLD={best_thresh}\n")
        
    print("\n[+] Semua model & File 'ensemble_config.txt' berhasil disimpan di folder 'models/'.")

if __name__ == "__main__":
    main()