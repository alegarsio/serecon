# File: app_folder/ml_nbad_utils.py

import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import numpy as np
import joblib
import os
# import random # Tidak lagi diperlukan untuk simulasi fitur utama
from flask import current_app
from sqlalchemy import func # Untuk fungsi agregasi SQL

# Impor model database Anda
try:
    from . import db
    from .models.host import Host
    from .models.host_latency_log import HostLatencyLog # Model untuk riwayat latency
    # from .models.open_port import OpenPort # Jika ingin menambahkan fitur port
except ImportError:
    print("PERINGATAN (ml_nbad_utils.py): Gagal impor modul aplikasi Flask atau model. Operasi DB mungkin gagal.")
    db = None; Host = None; HostLatencyLog = None

# Path untuk menyimpan model NBAD
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NBAD_MODEL_DIR = os.path.join(PROJECT_ROOT, 'ml_nbad_models')
NBAD_MODEL_PATH = os.path.join(NBAD_MODEL_DIR, 'nbad_isolation_forest.joblib')
NBAD_SCALER_PATH = os.path.join(NBAD_MODEL_DIR, 'nbad_scaler.joblib')

os.makedirs(NBAD_MODEL_DIR, exist_ok=True)

def get_logger_nbad():
    if current_app: return current_app.logger
    else:
        import logging
        logger_instance = logging.getLogger("ml_nbad_utils")
        if not logger_instance.handlers:
            handler = logging.StreamHandler(); handler.setFormatter(logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s'))
            logger_instance.addHandler(handler); logger_instance.setLevel(logging.INFO)
        return logger_instance
logger = get_logger_nbad()

def get_latency_features_for_host(host_id, num_recent_logs=24):
    """
    Mengambil dan mengagregasi fitur latency dari N log terakhir untuk satu host.
    """
    if not HostLatencyLog: return None

    try:
        latency_logs = HostLatencyLog.query.filter_by(host_id=host_id)\
                        .order_by(HostLatencyLog.timestamp.desc())\
                        .limit(num_recent_logs).all()

        if not latency_logs or len(latency_logs) < 5 : # Butuh minimal beberapa data untuk statistik yang berarti
            logger.debug(f"NBAD_FEATURES: Tidak cukup log latency ({len(latency_logs)}) untuk host_id {host_id}.")
            # Kembalikan nilai default atau NaN jika tidak cukup data
            return {
                'avg_latency_mean': np.nan, 'avg_latency_std': np.nan, 
                'max_latency': np.nan, 'error_ping_rate': np.nan,
                'recent_log_count': len(latency_logs)
            }

        latencies = [float(log.avg_latency_ms) for log in latency_logs if log.avg_latency_ms is not None and log.status == 'up']
        statuses = [log.status for log in latency_logs]

        features = {
            'avg_latency_mean': np.mean(latencies) if latencies else np.nan,
            'avg_latency_std': np.std(latencies) if latencies and len(latencies) > 1 else 0.0, # std butuh min 2 sampel
            'max_latency': np.max(latencies) if latencies else np.nan,
            'error_ping_rate': statuses.count('error') / len(statuses) if statuses else 0.0,
            'down_ping_rate': statuses.count('down') / len(statuses) if statuses else 0.0,
            'recent_log_count': len(latency_logs) # Jumlah log yang dipertimbangkan
        }
        # Isi NaN dengan 0 atau nilai median/mean dari training set jika perlu,
        # atau biarkan NaN dan tangani di scaler/model. Untuk Isolation Forest, NaN perlu diisi.
        for key, value in features.items():
            if pd.isna(value):
                features[key] = 0 # Ganti NaN dengan 0 untuk kesederhanaan
        
        return features

    except Exception as e:
        logger.error(f"NBAD_FEATURES: Error saat mengambil fitur latency untuk host_id {host_id}: {e}", exc_info=True)
        return None


def fetch_nbad_training_data():
    """ 
    Mengambil data fitur perilaku (berdasarkan latency) dari semua host untuk training.
    """
    logger.info("NBAD: Memulai pengambilan data training fitur perilaku dari database...")
    if not all([db, Host, HostLatencyLog]):
        logger.error("NBAD: Model database (Host/HostLatencyLog) tidak tersedia. Tidak dapat mengambil data training riil.")
        return None

    try:
        all_hosts = Host.query.all()
        if not all_hosts:
            logger.warning("NBAD: Tidak ada host ditemukan di database untuk training.")
            return None
        
        training_features_list = []
        for host in all_hosts:
            features = get_latency_features_for_host(host.host_id, num_recent_logs=48) # Ambil 48 log terakhir untuk training
            if features:
                # Tambahkan host_id hanya untuk referensi, akan dihapus sebelum training
                training_features_list.append({
                    'host_id': host.host_id, 
                    **features 
                })
        
        if not training_features_list:
            logger.warning("NBAD: Tidak ada fitur yang bisa diekstrak dari host untuk training.")
            return None

        df = pd.DataFrame(training_features_list)
        logger.info(f"NBAD: {len(df)} baris data fitur perilaku (latency) diambil untuk training.")
        
        # Isi NaN yang mungkin masih ada (meskipun get_latency_features_for_host sudah coba mengisi)
        df.fillna(0, inplace=True) 
        
        return df
    except Exception as e:
        logger.error(f"NBAD: Error saat mengambil data training fitur perilaku: {e}", exc_info=True)
        return None

def train_and_save_nbad_model():
    """ Melatih model Isolation Forest dan menyimpannya beserta scaler. """
    df_train_full = fetch_nbad_training_data() 
    
    if df_train_full is None or df_train_full.empty:
        logger.error("NBAD_TRAIN: Pelatihan dibatalkan, tidak ada data training yang valid.")
        return False

    # Pilih fitur yang akan digunakan untuk training (tanpa host_id)
    feature_names_for_model = ['avg_latency_mean', 'avg_latency_std', 'max_latency', 'error_ping_rate', 'down_ping_rate', 'recent_log_count']
    
    if not all(col in df_train_full.columns for col in feature_names_for_model):
        logger.error(f"NBAD_TRAIN: Satu atau lebih kolom fitur ({feature_names_for_model}) tidak ditemukan dalam data training.")
        missing_cols = [col for col in feature_names_for_model if col not in df_train_full.columns]
        logger.error(f"NBAD_TRAIN: Kolom yang hilang: {missing_cols}")
        return False

    features_to_train = df_train_full[feature_names_for_model]
    
    if features_to_train.empty:
        logger.error("NBAD_TRAIN: Tidak ada fitur valid untuk training setelah pemilihan kolom.")
        return False

    scaler = StandardScaler()
    scaled_features = scaler.fit_transform(features_to_train)

    # Contamination: perkiraan proporsi anomali.
    # 'auto' atau float. Untuk data riil, Anda mungkin perlu tuning ini.
    # Jika Anda tidak yakin, mulai dengan nilai kecil seperti 0.01 (1% anomali) atau 0.05.
    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42, n_jobs=-1)
    logger.info("NBAD_TRAIN: Melatih model Isolation Forest...")
    try:
        model.fit(scaled_features)
    except Exception as e_fit:
        logger.error(f"NBAD_TRAIN: Error saat melatih model Isolation Forest: {e_fit}", exc_info=True)
        return False
    logger.info("NBAD_TRAIN: Model berhasil dilatih.")

    try:
        joblib.dump(model, NBAD_MODEL_PATH)
        joblib.dump(scaler, NBAD_SCALER_PATH)
        logger.info(f"NBAD_TRAIN: Model Isolation Forest disimpan ke: {NBAD_MODEL_PATH}")
        logger.info(f"NBAD_TRAIN: Scaler disimpan ke: {NBAD_SCALER_PATH}")
        return True
    except Exception as e_save:
        logger.error(f"NBAD_TRAIN: Gagal menyimpan model atau scaler: {e_save}", exc_info=True)
        return False

# Variabel global untuk model NBAD yang dimuat
_loaded_nbad_model = None
_loaded_nbad_scaler = None
_nbad_model_load_attempted = False # Flag untuk menandai apakah pemuatan sudah dicoba

def load_nbad_model_once():
    # ... (Implementasi fungsi ini tetap sama seperti di Canvas ml_nbad_utils_file) ...
    pass

def get_anomaly_score_for_host(host_obj):
    """
    Mengambil fitur latency terbaru untuk host, melakukan scaling, 
    dan menghasilkan skor anomali menggunakan model NBAD yang sudah dilatih.
    Returns:
        float: Skor anomali yang dinormalisasi (0-100), atau None jika error/tidak ada data.
    """
    model, scaler = load_nbad_model_once()
    if not model or not scaler or model == "NOT_FOUND" or scaler == "NOT_FOUND":
        logger.warning(f"NBAD_PREDICT: Model NBAD tidak tersedia untuk host {host_obj.ip_address}.")
        return None

    try:
        # Ambil fitur latency terbaru untuk host ini
        host_features = get_latency_features_for_host(host_obj.host_id, num_recent_logs=24) # Gunakan jumlah log yang sama/mirip dengan training
        if not host_features:
            logger.warning(f"NBAD_PREDICT: Tidak bisa mendapatkan fitur latency untuk host {host_obj.ip_address}.")
            return None

        # Siapkan fitur dalam format yang sama seperti saat training
        feature_names_for_model = ['avg_latency_mean', 'avg_latency_std', 'max_latency', 'error_ping_rate', 'down_ping_rate', 'recent_log_count']
        
        # Pastikan semua fitur ada dan dalam urutan yang benar
        features_values = [host_features.get(name, 0) for name in feature_names_for_model] # Default ke 0 jika fitur hilang

        features_df = pd.DataFrame([features_values], columns=feature_names_for_model)
        
        scaled_features = scaler.transform(features_df)
        anomaly_raw_score = model.decision_function(scaled_features) 
        raw_score = anomaly_raw_score[0]
        
        # Normalisasi skor (0-100, semakin tinggi semakin anomali)
        # Nilai negatif dari decision_function adalah anomali. Semakin negatif, semakin anomali.
        # Kita bisa balik dan skala:
        normalized_score = 0
        if raw_score < 0: # Anomali
           
            normalized_score = (0.5 - raw_score) * 100

        else: # Normal atau inlier
            normalized_score = (0.5 - raw_score) * 100 # Ini akan menghasilkan skor < 50

        normalized_score = round(max(0, min(100, normalized_score))) # Pastikan dalam rentang 0-100

        logger.debug(f"NBAD_PREDICT: Host {host_obj.ip_address}, Fitur: {features_values}, Skor Mentah: {raw_score:.4f}, Skor Normalisasi: {normalized_score}")
        return normalized_score

    except Exception as e:
        logger.error(f"NBAD_PREDICT: Error saat prediksi skor anomali untuk {host_obj.ip_address}: {e}", exc_info=True)
        return None
