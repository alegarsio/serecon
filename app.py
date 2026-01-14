from app_folder import create_app, db 
from app_folder.models.user import User 
from werkzeug.security import generate_password_hash
from app_folder.models.host import Host 
from app_folder.utils import ping_host   
from app_folder import db 

import os
from apscheduler.schedulers.background import BackgroundScheduler


from app_folder.models.host import Host
from app_folder.models.status_snapshot import HostStatusSnapshot
from app_folder.models.host_latency_log import HostLatencyLog # <-- IMPORT MODEL BARU
from app_folder.utils import ping_host, scan_and_save_ports # Pastikan scan_and_save_ports ada jika masih dipakai
from app_folder import db
import datetime
import time 

try:
    from app_folder.ml_utils import train_and_save_model
except ImportError as e:
    train_and_save_model = None

try:
    from app_folder.ml_attack_predictor import train_attack_prediction_model
except ImportError as e:
    train_attack_prediction_model = None

try:
    from app_folder.ml_nbad_utils import train_and_save_nbad_model
except ImportError as e:
    train_and_save_nbad_model = None


app = create_app()

@app.shell_context_processor
def make_shell_context():
    return {'db': db, 'User': User}

@app.cli.command("create-superadmin")
def create_superadmin_command():
    """Membuat pengguna super-admin awal."""
    username = "superadmin" # Ganti jika perlu
    email = "superadmin@example.com" # Ganti dengan email valid
    password = "passwordkuat123" # Ganti dengan password yang kuat

    if User.query.filter_by(username=username).first():
        print(f"User {username} sudah ada.")
        return

    admin = User(
        username=username,
        email=email,
        role='super-admin'
    )
    admin.set_password(password) # Menggunakan metode set_password untuk hash
    
    try:
        db.session.add(admin)
        db.session.commit()
        print(f"Super admin {username} berhasil dibuat.")
    except Exception as e:
        db.session.rollback()
        print(f"Gagal membuat super admin: {e}")
@app.cli.command("update-all-host-statuses")
def update_all_host_statuses_command():
    """
    Melakukan ping ke semua host, memperbarui status individual mereka,
    menjalankan scan port Nmap untuk host yang UP,
    MENYIMPAN RIWAYAT LATENCY per host,
    dan menyimpan ringkasan jumlah host up/down ke log snapshot.
    """
   

    all_hosts = Host.query.all()
    if not all_hosts:
        print(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Tidak ada host di database untuk diperbarui.")
        return

    print(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Memulai pembaruan status, port scan, & log latency untuk {len(all_hosts)} host...")
    
    updated_individual_hosts = 0
    nmap_scan_errors = 0

    for host_obj in all_hosts:
        print(f"  Memproses Host: {host_obj.ip_address} (ID: {host_obj.host_id})")
        
        ping_result = ping_host(host_obj.ip_address) 
        
        original_status = host_obj.status
        current_status_from_ping = ping_result.get("status", "error")

        if host_obj.status != current_status_from_ping:
            host_obj.status = current_status_from_ping
            updated_individual_hosts +=1
            print(f"    - Status (dari ping) diubah ke '{current_status_from_ping}'.")
        
        host_obj.updated_at = datetime.datetime.utcnow()
        db.session.add(host_obj) 

        try:
            latency_log_entry = HostLatencyLog(
                host_id=host_obj.host_id,
                timestamp=datetime.datetime.utcnow(), # Waktu saat ini untuk log
                avg_latency_ms=ping_result.get("avg_latency_ms"), # Bisa None
                status=current_status_from_ping
            )
            db.session.add(latency_log_entry)
            print(f"    - Log latency untuk {host_obj.ip_address}: status='{current_status_from_ping}', latency={ping_result.get('avg_latency_ms')} ms")
        except Exception as e_log:
            print(f"    - GAGAL menyimpan log latency untuk {host_obj.ip_address}: {e_log}")
            db.session.rollback() # Mungkin tidak perlu rollback di sini jika ingin operasi lain lanjut

        if host_obj.status == 'up':
            print(f"    - Host {host_obj.ip_address} UP, memulai Nmap port scan...")
            nmap_args_for_periodic_scan = '-sS -T4 -F --reason' 
            port_scan_result = scan_and_save_ports(host_obj, nmap_arguments=nmap_args_for_periodic_scan)
            
            if "error" in port_scan_result.get("status", ""):
                nmap_scan_errors += 1
                print(f"    - Nmap port scan GAGAL untuk {host_obj.ip_address}: {port_scan_result.get('message')}")
            else:
                print(f"    - Nmap port scan SELESAI untuk {host_obj.ip_address}.")
            
            # Update status host jika Nmap mengindikasikan perubahan (misal, Nmap bilang down)
            if 'new_host_status' in port_scan_result and host_obj.status != port_scan_result['new_host_status']:
                print(f"    - Status host {host_obj.ip_address} diupdate oleh Nmap menjadi '{port_scan_result['new_host_status']}'.")
                host_obj.status = port_scan_result['new_host_status']
                db.session.add(host_obj) # Pastikan perubahan status dari Nmap juga di-stage
        else:
            print(f"    - Host {host_obj.ip_address} status '{host_obj.status}', Nmap port scan dilewati.")
        
        # time.sleep(0.5) # Jeda antar host jika perlu

    # Simpan semua perubahan (status host, data port, log latency)
    try:
        db.session.commit()
        print(f"  Berhasil memperbarui data untuk {len(all_hosts)} host.")
        if nmap_scan_errors > 0:
            print(f"  Terdapat {nmap_scan_errors} kegagalan Nmap port scan.")
    except Exception as e:
        db.session.rollback()
        print(f"  Error besar saat menyimpan semua pembaruan: {e}")
    
    # Setelah semua host diproses, buat snapshot status global
    # (Kode untuk menyimpan ke HostStatusSnapshots tetap sama seperti sebelumnya)
    try:
        final_up_count = Host.query.filter_by(status='up').count()
        final_down_count = Host.query.filter_by(status='down').count()
        final_unknown_count = Host.query.filter(Host.status.notin_(['up', 'down'])).count()

        new_snapshot = HostStatusSnapshot(
            timestamp=datetime.datetime.utcnow(),
            up_count=final_up_count,
            down_count=final_down_count,
            unknown_count=final_unknown_count
        )
        db.session.add(new_snapshot)
        db.session.commit()
        print(f"  Snapshot status global disimpan: UP={final_up_count}, DOWN={final_down_count}, UNKNOWN={final_unknown_count}")
    except Exception as e:
        db.session.rollback()
        print(f"  Error saat menyimpan snapshot status global: {e}")

    print(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Pembaruan status, port scan, & log latency semua host selesai.")



@app.cli.command("train-risk-model")
def train_risk_model_command():
    if train_and_save_model is None:
        return

    with app.app_context(): 
        success = train_and_save_model()
        if success:
            print("Pelatihan model risiko port selesai dan model disimpan.")
        else:
            print("Pelatihan model risiko port GAGAL. Periksa log untuk detail.")

@app.cli.command("train-attack-model")
def train_attack_model_command():
    """Melatih dan menyimpan model prediksi jenis serangan."""
    if not train_attack_prediction_model:
        print("Fungsi train_attack_prediction_model tidak tersedia. Periksa impor di app.py dan error di ml_attack_predictor.py.")
        return
    with app.app_context(): # Penting untuk operasi database di dalam fungsi training
        print("Memulai pelatihan model prediksi serangan...")
        success = train_attack_prediction_model()
        if success:
            print("Pelatihan model prediksi serangan selesai dan model disimpan.")
            print("Periksa output di atas untuk melihat Classification Report (termasuk akurasi per kelas serangan).")
        else:
            print("Pelatihan model prediksi serangan GAGAL. Periksa log untuk detail.")
@app.cli.command("train-nbad-model")
def train_nbad_model_command():
    """Melatih dan menyimpan model deteksi anomali perilaku jaringan (NBAD)."""
    if not train_and_save_nbad_model:
        print("Fungsi train_and_save_nbad_model tidak tersedia. Periksa impor di app.py dan error di ml_nbad_utils.py.")
        return
    with app.app_context(): 
        print("Memulai pelatihan model NBAD (Deteksi Anomali Perilaku Jaringan)...")
        success = train_and_save_nbad_model() # Panggil fungsi training dari ml_nbad_utils.py
        if success:
            print("Pelatihan model NBAD selesai dan model disimpan.")
        else:
            print("Pelatihan model NBAD GAGAL. Periksa log untuk detail.")

def job_update_host_statuses():
    status = "ERROR"
    try:
        with app.app_context():
            # Directly call the function instead of using os.system
            update_all_host_statuses_command()
            status = "OK"
    except Exception as e:
        print(f"Error updating host statuses: {e}")
    return status

if __name__ == '__main__':
    app.run(debug=True) 