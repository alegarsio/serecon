# File: app_folder/ml_attack_predictor.py

import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler, OneHotEncoder
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report, hamming_loss, jaccard_score
from sklearn.multioutput import MultiOutputClassifier
import numpy as np
import joblib
import os
import re
from flask import current_app
from sqlalchemy import and_

# Impor model database Anda dari app_folder
# Ini penting agar bisa diakses saat dijalankan dalam konteks Flask
try:
    from . import db # Jika db diinisialisasi di app_folder/__init__.py
    from .models.host import Host
    from .models.open_port import OpenPort
    from .models.port_risk_definition import PortRiskDefinition # Jika digunakan untuk inferensi label
except ImportError:
    # Fallback jika skrip dijalankan di luar konteks aplikasi Flask penuh
    print("PERINGATAN (ml_attack_predictor.py): Tidak dapat mengimpor modul aplikasi Flask. Operasi DB mungkin gagal.")
    db = None; Host = None; OpenPort = None; PortRiskDefinition = None

# Path untuk menyimpan model prediksi serangan
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACK_MODEL_DIR = os.path.join(PROJECT_ROOT, 'ml_attack_models')
ATTACK_MODEL_PIPELINE_PATH = os.path.join(ATTACK_MODEL_DIR, 'attack_prediction_pipeline.joblib')
ATTACK_TARGET_ENCODER_PATH = os.path.join(ATTACK_MODEL_DIR, 'attack_target_encoder.joblib') # Menyimpan daftar nama kelas serangan

# Pastikan direktori model ada
os.makedirs(ATTACK_MODEL_DIR, exist_ok=True)

def get_logger():
    """ Helper untuk mendapatkan logger Flask atau fallback ke print jika current_app tidak tersedia. """
    if current_app:
        return current_app.logger
    else:
        import logging
        logger_instance = logging.getLogger("ml_attack_predictor")
        if not logger_instance.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            logger_instance.addHandler(handler)
            logger_instance.setLevel(logging.INFO)
        return logger_instance
logger = get_logger()

def fetch_attack_prediction_training_data():
    """
    Mengambil dan menyiapkan data training untuk model prediksi serangan.
    TARGET: Memprediksi jenis serangan (bisa multi-label).
    FITUR: port_number, protocol, service_name, service_version, host_os.
    
    PENTING: Bagian ini menggunakan DATA SIMULASI. Ganti dengan query ke sumber data riil Anda.
    """
    logger.info("ATTACK_PRED: Memulai pengambilan data training...")
    
    if not all([db, Host, OpenPort]): 
        logger.error("ATTACK_PRED: Model database Host/OpenPort tidak tersedia. Tidak dapat mengambil data training riil.")
        # Fallback ke data simulasi jika DB tidak bisa diakses
        logger.warning("ATTACK_PRED: Menggunakan data simulasi karena model DB tidak dapat diakses.")
        simulated_data = [
            {'port_number': 22, 'protocol': 'tcp', 'service_name': 'ssh', 'service_version': 'openssh_7.6p1', 'host_os': 'linux', 'attacks': ['SSH_BruteForce', 'SSH_Worm', 'SSH_KeystealExploit']},
            {'port_number': 80, 'protocol': 'tcp', 'service_name': 'http', 'service_version': 'apache/2.4.29', 'host_os': 'linux', 'attacks': ['WebApp_SQLi', 'WebApp_XSS', 'WebApp_DirTraversal', 'WebApp_RCE', 'WebApp_FileUpload']},
            {'port_number': 445, 'protocol': 'tcp', 'service_name': 'microsoft-ds', 'service_version': 'windows_smb', 'host_os': 'windows', 'attacks': ['SMB_Exploit_EternalBlue', 'SMB_BruteForce', 'SMB_Ransomware', 'SMB_ZeroLogon']},
            {'port_number': 3389, 'protocol': 'tcp', 'service_name': 'ms-wbt-server', 'service_version': '10.0', 'host_os': 'windows', 'attacks': ['RDP_BruteForce', 'RDP_BlueKeep', 'RDP_TokenStealing']},
            {'port_number': 21, 'protocol': 'tcp', 'service_name': 'ftp', 'service_version': 'vsftpd_3.0.3', 'host_os': 'linux', 'attacks': ['FTP_AnonymousAccess', 'FTP_BruteForce', 'FTP_BufferOverflow']},
            {'port_number': 3306, 'protocol': 'tcp', 'service_name': 'mysql', 'service_version': '5.7', 'host_os': 'linux', 'attacks': ['DB_BruteForce', 'DB_SQLExposure', 'DB_PrivEsc', 'DB_DataExfiltration']},
            {'port_number': 5432, 'protocol': 'tcp', 'service_name': 'postgresql', 'service_version': '12.3', 'host_os': 'linux', 'attacks': ['DB_BruteForce', 'DB_SQLExposure', 'DB_PrivEsc']},
            {'port_number': 443, 'protocol': 'tcp', 'service_name': 'https', 'service_version': 'nginx/1.20', 'host_os': 'linux', 'attacks': ['WebApp_XSS', 'WebApp_CSRF', 'SSL_Heartbleed', 'SSL_POODLE']},
            {'port_number': 8080, 'protocol': 'tcp', 'service_name': 'http-alt', 'service_version': 'tomcat_9', 'host_os': 'linux', 'attacks': ['WebApp_DefaultCreds', 'WebApp_RCE', 'WebApp_FileUpload']},
            {'port_number': 9200, 'protocol': 'tcp', 'service_name': 'elasticsearch', 'service_version': '7.x', 'host_os': 'linux', 'attacks': ['Elastic_DataExposure', 'Elastic_RCE', 'Elastic_UnauthorizedAccess']},
            {'port_number': 25, 'protocol': 'tcp', 'service_name': 'smtp', 'service_version': 'postfix', 'host_os': 'linux', 'attacks': ['SMTP_Relay', 'SMTP_EnumUsers', 'SMTP_SpamRelay']},
            {'port_number': 161, 'protocol': 'udp', 'service_name': 'snmp', 'service_version': 'net-snmp', 'host_os': 'linux', 'attacks': ['SNMP_DefaultCommunity', 'SNMP_BruteForce']},
            {'port_number': 53, 'protocol': 'udp', 'service_name': 'dns', 'service_version': 'bind9', 'host_os': 'linux', 'attacks': ['DNS_ZoneTransfer', 'DNS_Cache_Poisoning', 'DNS_Amplification']},
            {'port_number': 5000, 'protocol': 'tcp', 'service_name': 'flask-dev', 'service_version': 'werkzeug', 'host_os': 'linux', 'attacks': ['Debug_Console_Exposure', 'WebApp_DevConfig']},
            {'port_number': 9100, 'protocol': 'tcp', 'service_name': 'jetdirect', 'service_version': 'hp_laserjet', 'host_os': 'printer', 'attacks': ['Printer_DefaultPass', 'Printer_InfoLeak']},
        ]
        df = pd.DataFrame(simulated_data)
    else:
        logger.info("ATTACK_PRED: Mengambil data port terbuka dan host dari database untuk training...")
        try:
            query_results = db.session.query(
                OpenPort.port_number,
                OpenPort.protocol,
                OpenPort.service_name,
                OpenPort.service_version,
                Host.operating_system.label('host_os')
            ).select_from(OpenPort)\
             .join(Host, OpenPort.host_id == Host.host_id)\
             .filter(OpenPort.state == 'open')\
             .limit(2000).all() 

            if not query_results:
                logger.warning("ATTACK_PRED: Tidak ada data port terbuka yang ditemukan di database untuk training.")
                return None, None, None
            
            data_for_df = []
            for row in query_results:
                data_for_df.append({
                    'port_number': row.port_number,
                    'protocol': row.protocol,
                    'service_name': row.service_name,
                    'service_version': row.service_version,
                    'host_os': row.host_os,
                    # 'attacks': [] # Anda perlu mengisi ini berdasarkan data riil Anda
                })
            df = pd.DataFrame(data_for_df)
            logger.info(f"ATTACK_PRED: Mengambil {len(df)} baris data port terbuka dari DB.")

            if 'attacks' not in df.columns:
                logger.warning("ATTACK_PRED: Kolom 'attacks' tidak ada dari query DB, melakukan inferensi contoh...")
                def infer_attacks_from_db_row(row):
                    attacks = []
                    service = str(row.get('service_name', '')).lower()
                    port = row.get('port_number')
                    os_host = str(row.get('host_os', '')).lower()
                    if 'ssh' in service: attacks.append('SSH_BruteForce')
                    if port == 80: attacks.append('WebApp_Generic')
                    if port == 445 and 'windows' in os_host: attacks.append('SMB_Exploit')
                    return list(set(attacks)) if attacks else []
                df['attacks'] = df.apply(infer_attacks_from_db_row, axis=1)
            
        except Exception as e:
            logger.error(f"ATTACK_PRED: Error saat mengambil data training dari database: {e}", exc_info=True)
            return None, None, None

    if df.empty:
        logger.warning("ATTACK_PRED: DataFrame training kosong setelah pengambilan data.")
        return None, None, None

    categorical_cols = ['protocol', 'service_name', 'service_version', 'host_os']
    for col in categorical_cols:
        df[col] = df[col].fillna('unknown_val').astype(str).str.lower().str.replace(r'[^a-z0-9_./-]', '_', regex=True)
    df['port_number'] = pd.to_numeric(df['port_number'], errors='coerce').fillna(0).astype(int)

    X = df[['port_number', 'protocol', 'service_name', 'service_version', 'host_os']]
    
    # Target Encoding (Multi-Label)
    all_possible_attacks = sorted(list(set(attack for sublist in df['attacks'] for attack in sublist)))
    if not all_possible_attacks:
        logger.warning("ATTACK_PRED: Tidak ada label serangan unik yang ditemukan setelah inferensi/pengambilan data.")
        return X, np.array([[] for _ in range(len(X))]), {'classes_': []} 

    logger.info(f"ATTACK_PRED: Label serangan yang akan di-encode: {all_possible_attacks}")
    y_multilabel = np.zeros((len(df), len(all_possible_attacks)), dtype=int)
    for i, row_attacks in enumerate(df['attacks']):
        for attack_label in row_attacks:
            if attack_label in all_possible_attacks:
                j = all_possible_attacks.index(attack_label)
                y_multilabel[i, j] = 1
    
    target_encoder = {'classes_': all_possible_attacks}
    return X, y_multilabel, target_encoder


def train_attack_prediction_model():
    logger.info("ATTACK_PRED: Memulai fungsi train_attack_prediction_model...")
    X, y_multilabel, target_encoder = fetch_attack_prediction_training_data()

    if X is None or y_multilabel is None or target_encoder is None or len(X) == 0 or y_multilabel.size == 0:
        logger.error("ATTACK_PRED: Pelatihan model dibatalkan karena data training tidak valid atau target serangan kosong.")
        return False
    
    if not target_encoder.get('classes_'): # Periksa apakah ada kelas serangan
        logger.error("ATTACK_PRED: Tidak ada kelas serangan yang terdefinisi (target_encoder['classes_'] kosong). Pelatihan dibatalkan.")
        return False

    numerical_features = ['port_number']
    categorical_features = ['protocol', 'service_name', 'service_version', 'host_os']

    preprocessor = ColumnTransformer(
        transformers=[
            ('num', StandardScaler(), numerical_features),
            ('cat', OneHotEncoder(handle_unknown='ignore', min_frequency=0.01, sparse_output=False), categorical_features)
        ],
        remainder='drop' 
    )
    
    base_classifier = RandomForestClassifier(n_estimators=100, random_state=42, class_weight='balanced_subsample', min_samples_leaf=5)
    model_pipeline = Pipeline(steps=[
        ('preprocessor', preprocessor),
        ('classifier', MultiOutputClassifier(base_classifier, n_jobs=-1))
    ])
    
    min_samples_for_split = max(10, 2 * len(target_encoder['classes_'])) 
    if len(X) >= min_samples_for_split and y_multilabel.shape[0] >= min_samples_for_split : 
        X_train, X_test, y_train, y_test = train_test_split(X, y_multilabel, test_size=0.25, random_state=42)
    else:
        logger.warning(f"ATTACK_PRED: Data training ({len(X)} baris) terlalu sedikit untuk dibagi. Menggunakan semua data untuk training (evaluasi akan pada data training).")
        X_train, X_test, y_train, y_test = X, pd.DataFrame(), y_multilabel, np.array([])

    if len(X_train) == 0:
        logger.error("ATTACK_PRED: Tidak ada data training setelah pembagian. Pelatihan dibatalkan.")
        return False

    logger.info(f"ATTACK_PRED: Melatih Model Prediksi Serangan dengan {len(X_train)} sampel training...")
    try:
        model_pipeline.fit(X_train, y_train)
        logger.info("ATTACK_PRED: Model berhasil dilatih.")
    except Exception as e_fit:
        logger.error(f"ATTACK_PRED: Error saat melatih model: {e_fit}", exc_info=True)
        return False

    try:
        joblib.dump(model_pipeline, ATTACK_MODEL_PIPELINE_PATH)
        joblib.dump(target_encoder, ATTACK_TARGET_ENCODER_PATH)
        logger.info(f"ATTACK_PRED: Model disimpan ke: {ATTACK_MODEL_PIPELINE_PATH}")
        logger.info(f"ATTACK_PRED: Target encoder disimpan ke: {ATTACK_TARGET_ENCODER_PATH}")
    except Exception as e_save:
        logger.error(f"ATTACK_PRED: Gagal menyimpan model: {e_save}", exc_info=True)
        return False

    if len(X_test) > 0 and len(y_test) > 0 and target_encoder.get('classes_'):
        logger.info("\n--- Evaluasi Model Prediksi Serangan (Test Data) ---")
        try:
            y_pred_binary = model_pipeline.predict(X_test)
            logger.info(f"Hamming Loss: {hamming_loss(y_test, y_pred_binary):.4f}")
            logger.info(f"Jaccard Score (samples): {jaccard_score(y_test, y_pred_binary, average='samples'):.4f}")
            
            for i, attack_name in enumerate(target_encoder['classes_']):
                logger.info(f"\nLaporan untuk serangan: {attack_name}")
                report_single = classification_report(y_test[:, i], y_pred_binary[:, i], zero_division=0, output_dict=False)
                logger.info(f"\n{report_single}")
        except Exception as e_report:
            logger.error(f"ATTACK_PRED: Gagal membuat metrik evaluasi: {e_report}", exc_info=True)
    else:
        logger.info("ATTACK_PRED: Tidak ada data test yang cukup atau tidak ada kelas target untuk evaluasi mendalam.")
    return True

_loaded_attack_pipeline = None
_loaded_attack_target_encoder = None
_attack_model_load_attempted = False

def load_attack_prediction_model_once():
    global _loaded_attack_pipeline, _loaded_attack_target_encoder, _attack_model_load_attempted
    logger_func = logger.info 
    
    if _attack_model_load_attempted and (_loaded_attack_pipeline is None or _loaded_attack_target_encoder is None):
        logger.warning("ATTACK_PRED: Model prediksi serangan sebelumnya gagal dimuat atau tidak ditemukan.")
        return None, None
        
    if _loaded_attack_pipeline and _loaded_attack_target_encoder and \
       _loaded_attack_pipeline != "NOT_FOUND" and _loaded_attack_target_encoder != "NOT_FOUND":
        return _loaded_attack_pipeline, _loaded_attack_target_encoder

    _attack_model_load_attempted = True
    logger_func(f"ATTACK_PRED: Mencoba memuat model prediksi serangan dari file: {ATTACK_MODEL_PIPELINE_PATH}")
    
    if not os.path.exists(ATTACK_MODEL_PIPELINE_PATH) or not os.path.exists(ATTACK_TARGET_ENCODER_PATH):
        logger.error(f"ATTACK_PRED: File model ({ATTACK_MODEL_PIPELINE_PATH}) atau target encoder ({ATTACK_TARGET_ENCODER_PATH}) tidak ditemukan. Latih model 'train-attack-model' terlebih dahulu.")
        _loaded_attack_pipeline = "NOT_FOUND"; _loaded_attack_target_encoder = "NOT_FOUND"
        return None, None
    try:
        _loaded_attack_pipeline = joblib.load(ATTACK_MODEL_PIPELINE_PATH)
        _loaded_attack_target_encoder = joblib.load(ATTACK_TARGET_ENCODER_PATH)
        logger_func("ATTACK_PRED: Model prediksi serangan dan target encoder berhasil dimuat.")
    except Exception as e:
        logger.error(f"ATTACK_PRED: Error saat memuat model prediksi serangan: {e}", exc_info=True)
        _loaded_attack_pipeline = None; _loaded_attack_target_encoder = None
    return _loaded_attack_pipeline, _loaded_attack_target_encoder

def predict_potential_attacks(port_features_dict):
    model_pipeline, target_encoder = load_attack_prediction_model_once()

    if not model_pipeline or not target_encoder or \
       model_pipeline == "NOT_FOUND" or target_encoder == "NOT_FOUND":
        logger.warning(f"ATTACK_PRED: Model prediksi serangan tidak tersedia untuk input: {port_features_dict}")
        return [{"attack_type": "Model Serangan Tidak Tersedia", "probability": 1.0, "info": "Model belum dilatih atau gagal dimuat."}]

    try:
        features_for_df = {
            'protocol': re.sub(r'[^a-z0-9_./-]', '_', str(port_features_dict.get('protocol', 'unknown_val')).lower()),
            'service_name': re.sub(r'[^a-z0-9_./-]', '_', str(port_features_dict.get('service_name', 'unknown_val')).lower()),
            'service_version': re.sub(r'[^a-z0-9_./-]', '_', str(port_features_dict.get('service_version', 'unknown_val')).lower()),
            'host_os': re.sub(r'[^a-z0-9_./-]', '_', str(port_features_dict.get('host_os', 'unknown_val')).lower())
        }
        new_data_df = pd.DataFrame([features_for_df], columns=['port_number', 'protocol', 'service_name', 'service_version', 'host_os'])
        
        logger.debug(f"ATTACK_PRED: Data untuk prediksi serangan (setelah pra-proses input): {new_data_df.to_dict(orient='records')}")
        
        probabilities_per_attack = model_pipeline.predict_proba(new_data_df) 
        attack_labels = target_encoder.get('classes_')

        if not attack_labels:
            logger.warning("ATTACK_PRED: Tidak ada label serangan yang diketahui oleh model (target_encoder kosong).")
            return [{"attack_type": "Label Serangan Tidak Ada di Model", "probability": 1.0, "info":"Target encoder tidak memiliki kelas serangan."}]

        predictions_with_proba = []

        if isinstance(probabilities_per_attack, list) and len(probabilities_per_attack) == len(attack_labels): 
            for i, attack_label in enumerate(attack_labels):
                proba_of_attack = 0.0
                # probabilities_per_attack[i] adalah array [[prob_tidak_serangan, prob_serangan]] untuk serangan ke-i
                if probabilities_per_attack[i].ndim == 2 and probabilities_per_attack[i].shape[0] == 1 and probabilities_per_attack[i].shape[1] == 2:
                    proba_of_attack = probabilities_per_attack[i][0][1] 
                elif probabilities_per_attack[i].ndim == 1 and probabilities_per_attack[i].shape[0] == 2 : 
                    # Kadang outputnya 1D array [prob_0, prob_1]
                    proba_of_attack = probabilities_per_attack[i][1]
                else: 
                    # Fallback jika struktur proba tidak seperti yang diharapkan (misal, hanya 1 nilai jika model bukan biner per output)
                    try:
                        # Coba ambil nilai pertama jika itu array atau bisa diindeks
                        proba_of_attack = float(probabilities_per_attack[i][0]) if hasattr(probabilities_per_attack[i], '__len__') and len(probabilities_per_attack[i]) > 0 else 0.0
                    except:
                        proba_of_attack = 0.0 # Default jika tidak bisa di-parse
                    logger.warning(f"ATTACK_PRED: Format probabilitas tidak standar untuk serangan '{attack_label}'. Menggunakan nilai: {proba_of_attack}. Shape: {probabilities_per_attack[i].shape if hasattr(probabilities_per_attack[i], 'shape') else 'N/A'}")

                predictions_with_proba.append({
                    "attack_type": attack_label,
                    "probability": round(float(proba_of_attack), 3) # Simpan semua probabilitas
                })
        else:
            logger.error(f"ATTACK_PRED: Format probabilitas tidak dikenali atau jumlah label tidak cocok. Tipe Probs: {type(probabilities_per_attack)}, Panjang Probs: {len(probabilities_per_attack) if isinstance(probabilities_per_attack, list) else 'N/A'}, Panjang Label Serangan: {len(attack_labels)}")
            return [{"attack_type": "Error Format Prediksi Internal", "probability": 1.0, "info": "Struktur probabilitas dari model tidak sesuai."}]

        predictions_with_proba.sort(key=lambda x: x['probability'], reverse=True)
        
        logger.info(f"ATTACK_PRED: Prediksi serangan (semua proba) untuk {port_features_dict}: {predictions_with_proba[:5]}...") # Log top 5
        return predictions_with_proba

    except Exception as e:
        logger.error(f"ATTACK_PRED: Error saat prediksi serangan: {e}. Input: {port_features_dict}", exc_info=True)
        return [{"attack_type": "Error Prediksi Internal", "probability": 1.0, "info": str(e)}]
