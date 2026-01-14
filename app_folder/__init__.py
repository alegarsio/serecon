from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from config import Config 
from flask_wtf.csrf import CSRFProtect 
import threading
db = SQLAlchemy()
login_manager = LoginManager()
login_manager.login_view = 'auth.login' 
login_manager.login_message_category = 'info' 
csrf = CSRFProtect()   

load_general_risk_model_func = None
load_attack_prediction_model_func = None
load_nbad_model_func = None

try:
    from .ml_utils import load_risk_model_once as load_general_risk_model_func
except ImportError:
    print("PERINGATAN (__init__.py): Gagal impor load_risk_model_once dari ml_utils.")

try:
    from .ml_attack_predictor import load_attack_prediction_model_once as load_attack_prediction_model_func
except ImportError:
    print("PERINGATAN (__init__.py): Gagal impor load_attack_prediction_model_once dari ml_attack_predictor.")

try:
    from .ml_nbad_utils import load_nbad_model_once as load_nbad_model_func
except ImportError:
    print("PERINGATAN (__init__.py): Gagal impor load_nbad_model_once dari ml_nbad_utils.")



def _load_model_task(app, load_function, model_name):
    with app.app_context():
        if load_function:
            print(f"INIT_THREAD: Memulai pemuatan {model_name}...")
            try:
                load_function()
            except Exception as e:
                print(f"INIT_THREAD: Error saat memuat {model_name}: {e}")
        else:
            print(f"INIT_THREAD: Fungsi pemuat untuk {model_name} tidak tersedia.")

def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    if not app.config.get('SECRET_KEY'):
        raise ValueError("PENTING: SECRET_KEY tidak diatur dalam konfigurasi! CSRF dan session tidak akan aman.")

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)                  

    from app_folder.controllers.auth_controller import auth_bp
    app.register_blueprint(auth_bp, url_prefix='/auth')

    from app_folder.controllers.host_controller import host_bp
    app.register_blueprint(host_bp, url_prefix='/superadmin/hosts')

    from .controllers.group_controller import group_bp 
    app.register_blueprint(group_bp, url_prefix='/superadmin/groups')

    from .controllers.scan_controller import scan_bp 
    app.register_blueprint(scan_bp, url_prefix='/superadmin/scans')

    from .controllers.alert_controler import alert_bp
    app.register_blueprint(alert_bp, url_prefix='/superadmin/alerts')

    #with app.app_context(): 
    #   print("\n--- Registered Routes (URL Map) ---")
    #    for rule in app.url_map.iter_rules():
    #        print(f"Endpoint: {rule.endpoint:<40} Methods: {str(list(rule.methods)):<30} Path: {rule.rule}")
    #    print("-----------------------------------\n")

    model_loaders = []
    if load_general_risk_model_func:
        model_loaders.append(("Model Risiko Port Umum", load_general_risk_model_func))
    if load_attack_prediction_model_func:
        model_loaders.append(("Model Prediksi Serangan", load_attack_prediction_model_func))
    if load_nbad_model_func:
        model_loaders.append(("Model NBAD", load_nbad_model_func))

    threads = []
    if model_loaders:
        print("INIT: Memulai pemuatan model ML di background thread...")
        for model_name, loader_func in model_loaders:
            # Kita perlu meneruskan 'app' ke fungsi target thread agar bisa membuat app_context
            thread = threading.Thread(target=_load_model_task, args=(app, loader_func, model_name), daemon=True)
            threads.append(thread)
            thread.start()
            print(f"INIT: Thread untuk {model_name} dimulai.")
    
    
    return app