# File: app_folder/ml_utils.py

import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder, OneHotEncoder, StandardScaler
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report
import numpy as np
import joblib # Untuk menyimpan dan memuat model
import os # Untuk path file
from flask import current_app # Untuk logging dalam konteks Flask

try:
    from . import db # Jika db diinisialisasi di app_folder/__init__.py
    from .models.host import Host
    from .models.open_port import OpenPort
    from .models.port_risk_definition import PortRiskDefinition
except ImportError:
    print("Peringatan: Tidak dapat mengimpor modul aplikasi Flask. Operasi DB mungkin gagal.")
    db = None
    Host = None
    OpenPort = None
    PortRiskDefinition = None

MODEL_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'ml_models') # Naik satu level dari app_folder ke root proyek
MODEL_PATH = os.path.join(MODEL_DIR, 'port_risk_model_pipeline.joblib')
LABEL_ENCODER_PATH = os.path.join(MODEL_DIR, 'port_risk_label_encoder.joblib')

# Pastikan direktori model ada
os.makedirs(MODEL_DIR, exist_ok=True)


def fetch_training_data_from_db():
    """
    Mengambil data dari database (Hosts, OpenPorts, PortRiskDefinitions)
    dan menyiapkannya untuk pelatihan model.
    Di aplikasi nyata, ini akan menggunakan query SQLAlchemy.
    """
    # Pastikan db dan model sudah diimpor dengan benar dan bisa diakses
    if not all([db, Host, OpenPort, PortRiskDefinition]):
        current_app.logger.error("Model database tidak tersedia untuk fetch_training_data_from_db.")
        current_app.logger.warning("Menggunakan data simulasi karena model DB tidak dapat diakses.")
        # Data simulasi untuk fallback jika DB tidak bisa diakses (misalnya saat testing skrip ini mandiri)
        data_simulasi = [
            # Risiko Tinggi
            {'port_number': 21, 'protocol': 'tcp', 'service_name': 'ftp', 'host_os': 'Linux', 'risk_level': 'Tinggi'},
            {'port_number': 21, 'protocol': 'tcp', 'service_name': 'ftp', 'host_os': 'Windows', 'risk_level': 'Tinggi'},
            {'port_number': 23, 'protocol': 'tcp', 'service_name': 'telnet', 'host_os': 'RouterOS', 'risk_level': 'Tinggi'},
            {'port_number': 23, 'protocol': 'tcp', 'service_name': 'telnet', 'host_os': 'Linux', 'risk_level': 'Tinggi'},
            {'port_number': 445, 'protocol': 'tcp', 'service_name': 'microsoft-ds', 'host_os': 'Windows', 'risk_level': 'Tinggi'},
            {'port_number': 137, 'protocol': 'udp', 'service_name': 'netbios-ns', 'host_os': 'Windows', 'risk_level': 'Tinggi'},
            {'port_number': 139, 'protocol': 'tcp', 'service_name': 'netbios-ssn', 'host_os': 'Windows', 'risk_level': 'Tinggi'},
            {'port_number': 3389, 'protocol': 'tcp', 'service_name': 'ms-wbt-server', 'host_os': 'Windows', 'risk_level': 'Tinggi'},
            {'port_number': 5900, 'protocol': 'tcp', 'service_name': 'vnc', 'host_os': 'Linux', 'risk_level': 'Tinggi'},
            {'port_number': 3306, 'protocol': 'tcp', 'service_name': 'mysql', 'host_os': 'Linux', 'risk_level': 'Tinggi'},
            {'port_number': 1433, 'protocol': 'tcp', 'service_name': 'ms-sql-s', 'host_os': 'Windows', 'risk_level': 'Tinggi'},
            {'port_number': 1521, 'protocol': 'tcp', 'service_name': 'oracle', 'host_os': 'Linux', 'risk_level': 'Tinggi'},
            {'port_number': 5432, 'protocol': 'tcp', 'service_name': 'postgresql', 'host_os': 'Linux', 'risk_level': 'Tinggi'},
            
            # Risiko Medium
            {'port_number': 80, 'protocol': 'tcp', 'service_name': 'http', 'host_os': 'Linux', 'risk_level': 'Medium'},
            {'port_number': 80, 'protocol': 'tcp', 'service_name': 'http', 'host_os': 'Windows', 'risk_level': 'Medium'},
            {'port_number': 22, 'protocol': 'tcp', 'service_name': 'ssh', 'host_os': 'Linux', 'risk_level': 'Medium'},
            {'port_number': 22, 'protocol': 'tcp', 'service_name': 'ssh', 'host_os': 'macOS', 'risk_level': 'Medium'},
            {'port_number': 25, 'protocol': 'tcp', 'service_name': 'smtp', 'host_os': 'Linux', 'risk_level': 'Medium'},
            {'port_number': 53, 'protocol': 'udp', 'service_name': 'domain', 'host_os': 'Linux', 'risk_level': 'Medium'},
            {'port_number': 53, 'protocol': 'tcp', 'service_name': 'domain', 'host_os': 'Windows', 'risk_level': 'Medium'},
            {'port_number': 110, 'protocol': 'tcp', 'service_name': 'pop3', 'host_os': 'Linux', 'risk_level': 'Medium'},
            {'port_number': 143, 'protocol': 'tcp', 'service_name': 'imap', 'host_os': 'Linux', 'risk_level': 'Medium'},
            {'port_number': 161, 'protocol': 'udp', 'service_name': 'snmp', 'host_os': 'RouterOS', 'risk_level': 'Medium'},
            {'port_number': 162, 'protocol': 'udp', 'service_name': 'snmptrap', 'host_os': 'Network Device', 'risk_level': 'Medium'},
            {'port_number': 8080, 'protocol': 'tcp', 'service_name': 'http-proxy', 'host_os': 'Linux', 'risk_level': 'Medium'},
            {'port_number': 8443, 'protocol': 'tcp', 'service_name': 'https-alt', 'host_os': 'Linux', 'risk_level': 'Medium'}, # Seringnya aman jika HTTPS
            
            # Risiko Rendah
            {'port_number': 443, 'protocol': 'tcp', 'service_name': 'https', 'host_os': 'Linux', 'risk_level': 'Rendah'},
            {'port_number': 443, 'protocol': 'tcp', 'service_name': 'https', 'host_os': 'Windows', 'risk_level': 'Rendah'},
            {'port_number': 993, 'protocol': 'tcp', 'service_name': 'imaps', 'host_os': 'Linux', 'risk_level': 'Rendah'},
            {'port_number': 995, 'protocol': 'tcp', 'service_name': 'pop3s', 'host_os': 'Linux', 'risk_level': 'Rendah'},
            {'port_number': 9100, 'protocol': 'tcp', 'service_name': 'jetdirect', 'host_os': 'Printer', 'risk_level': 'Rendah'}, # Printer port, risiko tergantung konteks jaringan
            
            # Risiko Informasional (contoh)
            {'port_number': 135, 'protocol': 'tcp', 'service_name': 'msrpc', 'host_os': 'Windows', 'risk_level': 'Informasional'}, # Bisa tinggi jika terekspos
            {'port_number': 111, 'protocol': 'tcp', 'service_name': 'rpcbind', 'host_os': 'Linux', 'risk_level': 'Informasional'},
            {'port_number': 111, 'protocol': 'udp', 'service_name': 'rpcbind', 'host_os': 'Linux', 'risk_level': 'Informasional'},

            # Risiko Tidak Diketahui (contoh port non-standar atau layanan tidak umum)
            {'port_number': 12345, 'protocol': 'tcp', 'service_name': 'unknown_service', 'host_os': 'Linux', 'risk_level': 'Tidak Diketahui'},
            {'port_number': 5555, 'protocol': 'tcp', 'service_name': 'freeciv', 'host_os': 'Windows', 'risk_level': 'Tidak Diketahui'}, # Game port
            {'port_number': 6000, 'protocol': 'tcp', 'service_name': 'x11', 'host_os': 'Linux', 'risk_level': 'Medium'}, # X11 bisa berisiko
            {'port_number': 2049, 'protocol': 'tcp', 'service_name': 'nfs', 'host_os': 'Linux', 'risk_level': 'Tinggi'},
            {'port_number': 2049, 'protocol': 'udp', 'service_name': 'nfs', 'host_os': 'Linux', 'risk_level': 'Tinggi'},
            {'port_number': 6379, 'protocol': 'tcp', 'service_name': 'redis', 'host_os': 'Linux', 'risk_level': 'Tinggi'},
            {'port_number': 27017, 'protocol': 'tcp', 'service_name': 'mongod', 'host_os': 'Linux', 'risk_level': 'Tinggi'},
        ]
        df = pd.DataFrame(data_simulasi)
    else:
        current_app.logger.info("Mengambil data training risiko port dari database...")
        try:
            # Query untuk menggabungkan data yang dibutuhkan
            # Kita hanya melatih berdasarkan port yang 'open' dan memiliki definisi risiko dari PortRiskDefinitions
            query = db.session.query(
                OpenPort.port_number,
                OpenPort.protocol,
                OpenPort.service_name,
                Host.operating_system.label('host_os'), # Ambil OS dari tabel Host
                PortRiskDefinition.risk_level # Ini akan menjadi target kita
            ).select_from(OpenPort) \
             .join(Host, OpenPort.host_id == Host.host_id) \
             .join(PortRiskDefinition, 
                   db.and_(OpenPort.port_number == PortRiskDefinition.port_number,
                           OpenPort.protocol == PortRiskDefinition.protocol)) \
             .filter(OpenPort.state == 'open') \
             .filter(PortRiskDefinition.risk_level.isnot(None)) # Pastikan ada label risiko

            # Ambil semua data atau sampel jika terlalu besar
            # data_from_db = query.limit(5000).all() # Batasi untuk training awal
            data_from_db = query.all() 
            
            if not data_from_db:
                current_app.logger.warning("Tidak ada data training yang ditemukan di database dengan kriteria yang ada.")
                return None, None, None

            df = pd.DataFrame(data_from_db, columns=['port_number', 'protocol', 'service_name', 'host_os', 'risk_level'])
            current_app.logger.info(f"Berhasil mengambil {len(df)} baris data training dari database.")

        except Exception as e:
            current_app.logger.error(f"Error saat mengambil data training dari database: {e}")
            return None, None, None

    if df.empty:
        current_app.logger.warning("DataFrame kosong setelah pengambilan data.")
        return None, None, None

    # Pra-pemrosesan dasar: Tangani nilai NaN/kosong pada fitur kategorikal
    for col in ['protocol', 'service_name', 'host_os']:
        df[col] = df[col].fillna('unknown_val').astype(str) 
    df['port_number'] = pd.to_numeric(df['port_number'], errors='coerce').fillna(0).astype(int)

    X = df[['port_number', 'protocol', 'service_name', 'host_os']]
    y = df['risk_level']
    
    risk_order = ['Rendah', 'Medium', 'Tinggi', 'Informasional', 'Tidak Diketahui'] 
    unique_y_values = y.unique()
    for val_y in unique_y_values:
        if val_y not in risk_order:
            risk_order.append(val_y)

    label_encoder_y = LabelEncoder()
    label_encoder_y.fit(risk_order) 
    
    try:
        y_encoded = label_encoder_y.transform(y)
    except ValueError as e:
        current_app.logger.error(f"Error saat encoding target variable y: {e}")
        current_app.logger.error(f"Nilai unik di y: {y.unique()}")
        current_app.logger.error(f"Kelas yang diketahui LabelEncoder: {label_encoder_y.classes_}")
        return None, None, None
    
    return X, y_encoded, label_encoder_y


def train_and_save_model():
    """
    Mengambil data, melatih model, dan menyimpan pipeline model serta label encoder.
    Fungsi ini bisa dipanggil oleh Flask CLI command.
    """
    X, y_encoded, label_encoder_y = fetch_training_data_from_db()

    if X is None or y_encoded is None or label_encoder_y is None or len(X) == 0:
        current_app.logger.error("Pelatihan model dibatalkan karena tidak ada data training yang valid.")
        return False # Mengindikasikan kegagalan

    current_app.logger.info(f"Label Risiko Ter-encode untuk Training (y): Kelas asli terdeteksi: {label_encoder_y.classes_}")

    numerical_features = ['port_number']
    categorical_features = ['protocol', 'service_name', 'host_os']

    preprocessor = ColumnTransformer(
        transformers=[
            ('num', StandardScaler(), numerical_features),
            ('cat', OneHotEncoder(handle_unknown='ignore', sparse_output=False), categorical_features)
        ],
        remainder='passthrough' 
    )

    # Pembagian data
    stratify_param = y_encoded if len(np.unique(y_encoded)) > 1 and len(y_encoded) >= (2 * len(np.unique(y_encoded))) else None
    try:
        X_train, X_test, y_train, y_test = train_test_split(
            X, y_encoded, test_size=0.25, random_state=42, stratify=stratify_param
        )
    except ValueError as e:
        current_app.logger.warning(f"Error saat membagi data (mungkin karena data terlalu sedikit): {e}. Menggunakan semua data untuk training.")
        X_train, X_test, y_train, y_test = X, X, y_encoded, y_encoded 
    
    if len(X_train) == 0:
        current_app.logger.error("Tidak ada data training setelah pembagian. Pelatihan dibatalkan.")
        return False

    # Model pipeline
    model_pipeline = Pipeline(steps=[
        ('preprocessor', preprocessor),
        ('classifier', RandomForestClassifier(n_estimators=100, random_state=42, class_weight='balanced_subsample' if len(np.unique(y_train)) > 1 else None))
    ])

    current_app.logger.info("--- Melatih Model Risiko Port ---")
    model_pipeline.fit(X_train, y_train)
    current_app.logger.info("Model berhasil dilatih.")

    # Simpan model
    try:
        joblib.dump(model_pipeline, MODEL_PATH)
        joblib.dump(label_encoder_y, LABEL_ENCODER_PATH)
        current_app.logger.info(f"Model pipeline disimpan ke: {MODEL_PATH}")
        current_app.logger.info(f"Label encoder disimpan ke: {LABEL_ENCODER_PATH}")
    except Exception as e:
        current_app.logger.error(f"Gagal menyimpan model atau label encoder: {e}")
        return False

    # Evaluasi (opsional di sini, bisa juga dilakukan terpisah)
    if len(X_test) > 0 and len(y_test) > 0:
        y_pred = model_pipeline.predict(X_test)
        y_pred_labels = label_encoder_y.inverse_transform(y_pred)
        y_test_labels = label_encoder_y.inverse_transform(y_test)
        report_labels = np.unique(np.concatenate((y_test_labels, y_pred_labels)))
        try:
            report = classification_report(y_test_labels, y_pred_labels, labels=report_labels, zero_division=0, output_dict=True)
            current_app.logger.info(f"Evaluasi Model pada Data Test:\n{pd.DataFrame(report).transpose()}")
        except Exception as e_report:
             current_app.logger.error(f"Gagal membuat classification report: {e_report}")
    else:
        current_app.logger.info("Tidak ada data test untuk evaluasi mendalam.")
    return True


# Variabel global untuk menyimpan model yang sudah dimuat (caching sederhana)
_loaded_model_pipeline = None
_loaded_label_encoder_y = None

def load_risk_model_once():
    """
    Memuat model pipeline dan label encoder dari file, hanya sekali per proses aplikasi.
    Menggunakan variabel global untuk caching sederhana.
    """
    global _loaded_model_pipeline, _loaded_label_encoder_y
    
    # Cek apakah model sudah dimuat sebelumnya dan bukan penanda "NOT_FOUND"
    if _loaded_model_pipeline is not None and _loaded_model_pipeline != "NOT_FOUND" and \
       _loaded_label_encoder_y is not None and _loaded_label_encoder_y != "NOT_FOUND":
        # current_app.logger.debug("Model risiko port sudah dimuat sebelumnya (dari cache).")
        return _loaded_model_pipeline, _loaded_label_encoder_y

    # Jika model ditandai "NOT_FOUND" sebelumnya, jangan coba load lagi
    if _loaded_model_pipeline == "NOT_FOUND":
        current_app.logger.warning("Model sebelumnya ditandai tidak ditemukan, tidak mencoba memuat ulang.")
        return None, None

    current_app.logger.info(f"Mencoba memuat model risiko port dari file: {MODEL_PATH}")
    if not os.path.exists(MODEL_PATH) or not os.path.exists(LABEL_ENCODER_PATH):
        current_app.logger.error(f"File model ({MODEL_PATH}) atau label encoder ({LABEL_ENCODER_PATH}) tidak ditemukan. Model belum dilatih atau path salah.")
        _loaded_model_pipeline = "NOT_FOUND" 
        _loaded_label_encoder_y = "NOT_FOUND"
        return None, None
    
    try:
        _loaded_model_pipeline = joblib.load(MODEL_PATH)
        _loaded_label_encoder_y = joblib.load(LABEL_ENCODER_PATH)
        current_app.logger.info("Model risiko port dan label encoder berhasil dimuat.")
    except Exception as e:
        current_app.logger.error(f"Error saat memuat model atau label encoder: {e}")
        _loaded_model_pipeline = None 
        _loaded_label_encoder_y = None
    
    return _loaded_model_pipeline, _loaded_label_encoder_y

def predict_port_risk(port_features_dict):
    """
    Memprediksi risk_level untuk satu set data port baru.
    Args:
        port_features_dict (dict): Contoh: {'port_number': 80, 'protocol': 'tcp', 
                                         'service_name': 'http', 'host_os': 'Linux'}
    Returns:
        str: Prediksi label risiko atau "Model Tidak Tersedia" / "Error Prediksi".
    """
    model_pipeline, label_encoder_y = load_risk_model_once()

    if model_pipeline is None or model_pipeline == "NOT_FOUND" or \
       label_encoder_y is None or label_encoder_y == "NOT_FOUND":
        current_app.logger.warning("Model tidak tersedia untuk prediksi.")
        return "Model Tidak Tersedia"

    try:
        # Pastikan semua fitur yang dibutuhkan model ada dan dalam format yang benar
        features_for_df = {
            'port_number': int(port_features_dict.get('port_number', 0)),
            'protocol': str(port_features_dict.get('protocol', 'unknown_val')),
            'service_name': str(port_features_dict.get('service_name', 'unknown_val')),
            'host_os': str(port_features_dict.get('host_os', 'unknown_val'))
        }
        
        # Buat DataFrame dengan urutan kolom yang sama seperti saat training
        # Kolom yang digunakan oleh preprocessor adalah ['port_number', 'protocol', 'service_name', 'host_os']
        new_data_df = pd.DataFrame([features_for_df], columns=['port_number', 'protocol', 'service_name', 'host_os'])
        
        current_app.logger.debug(f"Data untuk prediksi (setelah pra-pemrosesan internal): {new_data_df.to_dict(orient='records')}")
        
        prediction_encoded = model_pipeline.predict(new_data_df)
        prediction_label = label_encoder_y.inverse_transform(prediction_encoded)
        current_app.logger.info(f"Prediksi risiko untuk {port_features_dict}: {prediction_label[0]}")
        return prediction_label[0]
    except Exception as e:
        current_app.logger.error(f"Error saat prediksi risiko port: {e}. Input: {port_features_dict}")
        return "Error Prediksi"

# Bagian if __name__ == '__main__': bisa dihilangkan jika file ini hanya akan diimpor
# atau dimodifikasi untuk dijalankan dalam konteks aplikasi Flask untuk training.
