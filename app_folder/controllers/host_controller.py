from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_required, current_user
from app_folder import db
import datetime


from app_folder.models.port_risk_definition import PortRiskDefinition 
from flask import jsonify, current_app
from sqlalchemy import and_ ,or_ , func , case
from flask import Blueprint
from collections import Counter
import ipaddress


"""
Import Utils
"""

from app_folder.utils import (
    ping_host, 
    detect_os_nmap, 
    get_geolocation_for_ip, 
    scan_and_save_ports ,
    get_host_latency_from_ping,
    dns_enumerate,
    get_host_type,
    capture_and_analyze_traffic_scapy
    )


"""
Import machine learning modul
"""
try:
    from ..ml_utils import predict_port_risk ,load_risk_model_once
except ImportError:
    predict_port_risk = None
    load_risk_model_once = None
    
predict_potential_attacks = None
load_attack_prediction_model_once = None

try:
    from app_folder.ml_attack_predictor import predict_potential_attacks as imported_predict_func
    from app_folder.ml_attack_predictor import load_attack_prediction_model_once as imported_load_func
    predict_potential_attacks = imported_predict_func
    load_attack_prediction_model_once = imported_load_func
except ImportError as e_imp:
    print(f"PERINGATAN KRUSIAL (host_controller): Gagal mengimpor fungsi ML dari app_folder.ml_attack_predictor. Error Impor: {e_imp}")
    print("Pastikan file 'app_folder/ml_attack_predictor.py' ada, tidak ada error sintaks di dalamnya, dan semua dependensinya terinstal.")
except Exception as e_gen_imp: 
    print(f"PERINGATAN KRUSIAL (host_controller): Terjadi error umum saat mengimpor fungsi ML dari app_folder.ml_attack_predictor. Error: {e_gen_imp}")


try:
    from ..ml_nbad_utils import get_anomaly_score_for_host, load_nbad_model_once
except ImportError as e:
    print(f"PERINGATAN (host_controller): Gagal impor fungsi NBAD dari ml_nbad_utils: {e}")
    get_anomaly_score_for_host = None
    load_nbad_model_once = None # Untuk NBAD model


"""
Model Library app/models
"""
from app_folder.models.status_snapshot import HostStatusSnapshot 
from app_folder.models.open_port import OpenPort 
from app_folder.forms import AddHostForm 
from app_folder.models.host import Host
from app_folder.models.host_latency_log import HostLatencyLog 

host_bp = Blueprint('host', __name__, template_folder='../templates')

@host_bp.route('/add', methods=['GET', 'POST'])
@login_required
def add_host():
    if current_user.role != 'super-admin':
        flash('Akses ditolak.', 'danger')
        return redirect(url_for('auth.superadmin_dashboard'))
    form = AddHostForm()
    if form.validate_on_submit():
        input_value = form.ip_address.data.strip()
        manual_hostname_override = form.hostname.data.strip() if form.hostname.data else None
        
        current_app.logger.info(f"Add host: Menerima input '{input_value}', hostname manual override: '{manual_hostname_override}'")

        ips_to_add_as_hosts = [] 
        initial_hostname_for_new_hosts = None
        dns_info_messages_for_flash = []
        hosts_added_count = 0
        hosts_skipped_count = 0

        try:
            # Coba parsing sebagai IP address terlebih dahulu
            ip_obj = ipaddress.ip_address(input_value)
            # Jika input adalah IP, proses sesuai versinya
            if ip_obj.version == 4:
                ips_to_add_as_hosts.append(str(ip_obj))
                initial_hostname_for_new_hosts = manual_hostname_override 
                current_app.logger.info(f"Add host: Input '{input_value}' adalah IPv4 valid: {str(ip_obj)}")
                if not initial_hostname_for_new_hosts: # Jika hostname manual kosong, coba reverse DNS
                    dns_results_for_ip = dns_enumerate(str(ip_obj))
                    if dns_results_for_ip.get("resolved_hostname"):
                        initial_hostname_for_new_hosts = dns_results_for_ip["resolved_hostname"]
                        dns_info_messages_for_flash.append(f"Hostname terdeteksi dari IP {str(ip_obj)}: {initial_hostname_for_new_hosts}")
            elif ip_obj.version == 6:
                current_app.logger.warning(f"Add host: Input '{input_value}' adalah IPv6. Sesuai permintaan, hanya IPv4 yang akan diproses untuk penambahan host baru jika input berupa hostname. Jika Anda memasukkan IPv6 secara langsung dan ingin menyimpannya, logika ini perlu disesuaikan.")
                dns_info_messages_for_flash.append(f"Info: Input '{input_value}' adalah IPv6. Hanya IPv4 dari resolusi hostname yang akan diproses.")
                # Jika Anda ingin mengizinkan penambahan IPv6 yang diinput langsung:
                # ips_to_add_as_hosts.append(str(ip_obj))
                # initial_hostname_for_new_hosts = manual_hostname_override

        except ValueError: 
            # Jika ValueError, berarti input_value bukan format IP, anggap sebagai hostname
            current_app.logger.info(f"Add host: Input '{input_value}' bukan format IP, akan diperlakukan sebagai hostname.")
            initial_hostname_for_new_hosts = manual_hostname_override or input_value
            
            dns_results = dns_enumerate(input_value) 
            current_app.logger.debug(f"Add host: Hasil dns_enumerate untuk hostname '{input_value}': {dns_results}")
            
            # FOKUS PADA A RECORDS (IPv4) dari hasil enumerasi DNS
            if dns_results.get("a_records"):
                ips_to_add_as_hosts.extend(dns_results["a_records"]) # Hanya tambahkan A records (IPv4)
                dns_info_messages_for_flash.append(f"Hostname '{input_value}' me-resolve ke IPv4: {', '.join(dns_results['a_records'])}")
                if dns_results.get("aaaa_records"):
                     dns_info_messages_for_flash.append(f"Info DNS: Ditemukan juga alamat IPv6: {', '.join(dns_results['aaaa_records'])} (tidak diproses untuk penambahan host baru dari hostname ini).")
            else:
                # Jika tidak ada A record, maka host tidak bisa ditambahkan berdasarkan hostname ini (karena fokus IPv4)
                current_app.logger.error(f"Add host: Hostname '{input_value}' tidak dapat diresolve ke alamat IPv4 (A record).")
                flash(f"Error: Hostname '{input_value}' tidak dapat diresolve ke alamat IPv4 (A record). Host tidak ditambahkan.", "danger")
                if dns_results.get("aaaa_records"): # Beri info jika ada IPv6
                    flash(f"Info: Ditemukan alamat IPv6 untuk '{input_value}': {', '.join(dns_results['aaaa_records'])} namun tidak diproses.", "info")
                return render_template('add_host.html', title='Tambah Host Baru', form=form)
            
            if dns_results.get("errors"):
                for err_msg in dns_results["errors"]:
                    dns_info_messages_for_flash.append(f"Error DNS: {err_msg}")
        
        if not ips_to_add_as_hosts:
            current_app.logger.info("Add host: Tidak ada alamat IPv4 yang valid untuk diproses setelah semua pengecekan.")
            flash("Tidak ada alamat IPv4 yang valid untuk ditambahkan dari input yang diberikan.", "warning")
            return render_template('add_host.html', title='Tambah Host Baru', form=form)

        # Loop melalui setiap IP yang diresolve (seharusnya hanya IPv4 jika dari hostname)
        for current_ip_str in set(ips_to_add_as_hosts): # Gunakan set untuk menghindari duplikasi IP
            try:
                # Pastikan lagi bahwa IP yang akan diproses adalah IPv4
                ip_obj_to_process = ipaddress.ip_address(current_ip_str)
                if ip_obj_to_process.version != 4:
                    current_app.logger.info(f"Add host: Melewati IP {current_ip_str} karena bukan IPv4 (seharusnya sudah difilter).")
                    dns_info_messages_for_flash.append(f"Info: Alamat {current_ip_str} (dari '{input_value}') adalah IPv6 dan dilewati.")
                    continue
            except ValueError:
                current_app.logger.warning(f"Add host: String IP tidak valid '{current_ip_str}' saat iterasi. Dilewati.")
                continue

            current_app.logger.info(f"Add host: Memproses IP IPv4: {current_ip_str}")
            existing_host_by_ip = Host.query.filter_by(ip_address=current_ip_str).first()
            if existing_host_by_ip:
                current_app.logger.info(f"Add host: Host dengan IP {current_ip_str} sudah ada. Dilewati.")
                dns_info_messages_for_flash.append(f"Info: Host dengan IP {current_ip_str} (dari '{input_value}') sudah ada.")
                hosts_skipped_count += 1
                continue

            # ... (sisa logika untuk tipe, mac, geolokasi, ping, deteksi OS, dan menyimpan host seperti sebelumnya) ...
            # Pastikan new_host dibuat dengan ip_address=current_ip_str dan hostname=initial_hostname_for_new_hosts
            host_tipe_to_save = form.tipe.data
            mac_addr_to_save = form.mac_address.data.upper() if form.mac_address.data else None
            latitude, longitude = get_geolocation_for_ip(current_ip_str) 
            ping_result = ping_host(current_ip_str) 
            status_to_save = ping_result.get("status", "unknown")
            operating_system_to_save = None
            if status_to_save == 'up':
                detected_os = detect_os_nmap(current_ip_str)
                if detected_os and "Error" not in detected_os and detected_os.lower() not in ["not detected", "unknown", ""]:
                    operating_system_to_save = detected_os
            
            new_host = Host(
                ip_address=current_ip_str,
                hostname=initial_hostname_for_new_hosts, 
                mac_address=mac_addr_to_save, 
                status=status_to_save,
                operating_system=operating_system_to_save,
                latitude=latitude,
                longitude=longitude,
                tipe=host_tipe_to_save,
                discovered_at=datetime.datetime.utcnow(),
                updated_at=datetime.datetime.utcnow(),
                last_scanned_at=datetime.datetime.utcnow()
            )
            db.session.add(new_host)
            hosts_added_count += 1
            current_app.logger.info(f"Add host: Menyiapkan penambahan host baru untuk IP {current_ip_str} (Hostname: {initial_hostname_for_new_hosts})")

        resolved_ips_to_process = [] 
        initial_hostname_for_new_hosts = None
        dns_info_messages_for_flash = []
        # ...
        try:
            if hosts_added_count > 0:
                db.session.commit()
                flash(f'{hosts_added_count} host baru (IPv4) berhasil ditambahkan.', 'success')
            
            if hosts_skipped_count > 0 and hosts_added_count == 0:
                 flash(f'{hosts_skipped_count} host dilewati karena IP sudah ada. Tidak ada host baru yang ditambahkan.', 'info')
            elif hosts_skipped_count > 0:
                 flash(f'{hosts_skipped_count} host tambahan dilewati karena IP sudah ada.', 'info')
            elif not hosts_added_count and not hosts_skipped_count and resolved_ips_to_process: # resolved_ips_to_process mungkin berisi IPv6 yang dilewati
                 flash('Tidak ada host IPv4 baru yang valid untuk ditambahkan dari input yang diberikan.', 'warning')
            
            if dns_info_messages_for_flash:
                flash("--- Detail Proses DNS & Penambahan Host ---", "info_header")
                for dns_msg in dns_info_messages_for_flash:
                    flash(dns_msg, "info_detail")
            
            return redirect(url_for('host.list_hosts'))
        except Exception as e:
            db.session.rollback()
            flash(f'Gagal menyimpan host ke database: {str(e)}', 'danger')
            current_app.logger.error(f"Error saat menyimpan host ke database: {e}", exc_info=True)
            
    return render_template('host/add_host.html', title='Tambah Host Baru', form=form)


# ... (fung
@host_bp.route('/') # Ini akan menjadi /superadmin/hosts/
@login_required
def list_hosts():
    if current_user.role != 'super-admin':
        flash('Akses ditolak.', 'danger')
        return redirect(url_for('auth.login'))
    
    page = request.args.get('page', 1, type=int)
    hosts_pagination = Host.query.order_by(Host.discovered_at.desc()).paginate(page=page, per_page=10)
    # hosts = Host.query.all() # Ganti dengan pagination untuk daftar yang panjang
    return render_template('host/list_hosts.html', title='Daftar Host', hosts_pagination=hosts_pagination)

@host_bp.route('/scan_details/<int:host_id>', methods=['POST'])
@login_required
def scan_host_details(host_id):
    if current_user.role != 'super-admin':
        flash('Akses ditolak. Hanya Super Admin yang dapat melakukan aksi ini.', 'danger')
        return redirect(url_for('auth.login'))

    host = Host.query.get_or_404(host_id)
    original_status = host.status
    original_os = host.operating_system

    flash(f"Memulai pemindaian detail on-demand untuk host {host.ip_address}...", "info")

    # 1. Lakukan Ping On-Demand
    current_ping_status = ping_host(host.ip_address)
    if current_ping_status != 'error':
        if host.status != current_ping_status:
            flash(f"Status ping untuk {host.ip_address} berubah dari '{original_status}' menjadi '{current_ping_status}'.", "info")
        host.status = current_ping_status
    else:
        flash(f"Gagal melakukan ping on-demand ke {host.ip_address}. Status terakhir ('{host.status}') tidak diubah oleh ping ini.", "warning")
    
    # Simpan perubahan status dari ping dulu agar OS & port scan tahu status terbaru
    try:
        db.session.add(host) # Add host untuk memastikan perubahannya akan di-commit
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        flash(f"Gagal menyimpan status ping awal: {str(e)}", "danger")
        return redirect(url_for('host.list_hosts')) # Mungkin lebih baik stop jika ini gagal

    # 2. Deteksi Sistem Operasi (Nmap) - hanya jika host merespons ping (UP)
    if host.status == 'up':
        flash(f"Memulai deteksi OS untuk {host.ip_address}...", "info")
        detected_os = detect_os_nmap(host.ip_address)
        if "Error" not in detected_os and detected_os.lower() not in ["not detected", "unknown"]:
            if host.operating_system != detected_os:
                flash(f"OS terdeteksi: {detected_os} (Sebelumnya: {original_os or 'N/A'}).", "success")
            host.operating_system = detected_os
        elif host.operating_system and detected_os.lower() in ["not detected", "unknown"]:
             flash(f"Deteksi OS on-demand tidak menemukan OS, OS sebelumnya ({host.operating_system}) tetap.", "info")
        else: # Gagal atau tidak terdeteksi dan OS sebelumnya kosong
            host.operating_system = "Unknown/Not Detected"
            flash(f"OS untuk {host.ip_address} tidak dapat dideteksi atau terjadi error: {detected_os}", "warning")
    else:
        flash(f"Host {host.ip_address} berstatus '{host.status}', deteksi OS dilewati.", "warning")

    # 3. Lakukan Pemindaian Port (Nmap) - idealnya juga jika host UP
    if host.status == 'up':
        flash(f"Memulai pemindaian port untuk {host.ip_address}...", "info")
       
        nmap_port_args = '-sS -T4 -F --reason' # Scan cepat 100 port
        port_scan_result = scan_and_save_ports(host, nmap_arguments=nmap_port_args)
        
        if port_scan_result["status"] == "success":
            flash(f"Pemindaian port selesai. {len(port_scan_result['ports'])} status port diproses/diperbarui.", "success")
        elif port_scan_result["status"] == "host_down":
            # Jika Nmap mendeteksi host down saat port scan (meskipun ping sebelumnya up)
            host.status = 'down' # Update status host berdasarkan hasil Nmap port scan
            flash(f"Nmap melaporkan host {host.ip_address} down saat pemindaian port. Status diubah menjadi 'down'.", "warning")
        else: # error_nmap atau error_general
            flash(f"Pemindaian port untuk {host.ip_address} gagal: {port_scan_result['message']}", "danger")
    else:
        flash(f"Host {host.ip_address} berstatus '{host.status}', pemindaian port dilewati.", "warning")

    # Update timestamp
    host.last_scanned_at = datetime.datetime.utcnow()
    host.updated_at = datetime.datetime.utcnow()

    try:
        db.session.add(host) # Pastikan host di-stage untuk commit lagi jika ada perubahan status dari Nmap
        db.session.commit()
        flash(f"Proses pemindaian detail untuk host {host.ip_address} selesai dan data disimpan.", "success")
    except Exception as e:
        db.session.rollback()
        flash(f"Gagal menyimpan hasil pemindaian detail untuk host {host.ip_address}: {str(e)}", "danger")
        print(f"Error committing final host scan details: {e}")

    return redirect(url_for('host.list_hosts'))
@host_bp.route('/api/locations')
@login_required
def host_locations_api():
    current_app.logger.info("API endpoint accessed by: %s", current_user.username)
    
    if current_user.role != 'super-admin':
        current_app.logger.warning("Access denied for user %s attempting to access host locations API", current_user.username)
        return jsonify({"error": "Akses ditolak"}), 403
    
    try:
        hosts_with_location = Host.query.filter(Host.latitude.isnot(None), Host.longitude.isnot(None)).all()
        current_app.logger.info("Found %d hosts with location data", len(hosts_with_location))
        
        locations_data = [host.to_dict_for_map() for host in hosts_with_location]
        return jsonify(locations_data)
    except Exception as e:
        current_app.logger.error("Error in host_locations_api: %s", str(e))
        return jsonify({"error": "Terjadi kesalahan internal"}), 500

@host_bp.route('/api/host_status_summary_chart')
@login_required
def host_status_summary_chart_api():
    if current_user.role != 'super-admin':
        return jsonify({"error": "Akses ditolak"}), 403

    try:
        snapshot_count = 48 
        snapshots = HostStatusSnapshot.query.order_by(HostStatusSnapshot.timestamp.desc()).limit(snapshot_count).all()
        snapshots.reverse() 
        if not snapshots:
            return jsonify({"labels": [], "datasets": []}) 
        labels = []
        data_up = []
        data_down = []
        
        for snapshot in snapshots:
            labels.append(snapshot.timestamp.isoformat()) 
            
            data_up.append(snapshot.up_count)
            data_down.append(snapshot.down_count)
           
        chart_data = {
            "labels": labels,
            "datasets": [
                {
                    "label": "Host UP",
                    "data": data_up,
                    "borderColor": "rgba(75, 192, 192, 1)", # Hijau
                    "backgroundColor": "rgba(75, 192, 192, 0.2)",
                    "fill": True,
                    "tension": 0.3
                },
                {
                    "label": "Host DOWN",
                    "data": data_down,
                    "borderColor": "rgba(255, 99, 132, 1)", # Merah
                    "backgroundColor": "rgba(255, 99, 132, 0.2)",
                    "fill": True,
                    "tension": 0.3
                }
            ]
        }
        return jsonify(chart_data)
    except Exception as e:
        print(f"Error di API host_status_summary_chart: {str(e)}")
        return jsonify({"error": "Gagal mengambil data chart", "message": str(e)}), 500

@host_bp.route('/api/dashboard/open_ports', methods=['GET']) 
@login_required
def api_dashboard_open_ports(): 
    if current_user.role != 'super-admin':
        return jsonify({"error": "Akses ditolak"}), 403

    try:
        limit_results = 50 
        query = db.session.query(
            Host.ip_address,
            Host.hostname,
            OpenPort.port_number,
            OpenPort.protocol,
            OpenPort.service_name,
            OpenPort.service_version,
            OpenPort.state,
            OpenPort.last_seen
        ).join(OpenPort, Host.host_id == OpenPort.host_id).filter(
            or_(OpenPort.state == 'open', OpenPort.state == 'filtered') 
        ).order_by(
            Host.ip_address.asc(),
            OpenPort.last_seen.desc(), 
            OpenPort.port_number.asc()
        ).limit(limit_results) 

        results = query.all()

        open_ports_data = []
        if results:
            for row in results:
                open_ports_data.append({
                    "host_ip": row.ip_address,
                    "hostname": row.hostname or 'N/A',
                    "port_number": row.port_number,
                    "protocol": row.protocol.lower(),
                    "service_name": row.service_name or 'unknown',
                    "service_version": row.service_version or '',
                    "state": row.state, # Akan 'open' atau 'filtered'
                    "last_seen": row.last_seen.strftime('%d %b %y, %H:%M') if row.last_seen else 'N/A'
                })
        
        return jsonify(open_ports_data)

    except Exception as e:
        print(f"Error in api_dashboard_open_ports (Observium style): {str(e)}")
        return jsonify({"error": "Gagal mengambil data port terbuka", "message": str(e)}), 500
@host_bp.route('/api/dashboard/all_hosts_summary')
@login_required
def api_all_hosts_summary():
    """Mengembalikan daftar ringkas semua host untuk dashboard."""
    if current_user.role != 'super-admin':
        return jsonify({"error": "Akses ditolak"}), 403
    try:
        hosts = Host.query.order_by(Host.hostname.asc(), Host.ip_address.asc()).all()
        summary_data = [
            {
                "host_id": host.host_id,
                "ip_address": host.ip_address,
                "hostname": host.hostname or host.ip_address, # Tampilkan IP jika hostname kosong
                "status": host.status
            } for host in hosts
        ]
        return jsonify(summary_data)
    except Exception as e:
        print(f"Error in api_all_hosts_summary: {str(e)}")
        return jsonify({"error": "Gagal mengambil summary host", "message": str(e)}), 500

@host_bp.route('/api/host/<int:host_id>/open_ports_list') 
@login_required
def api_host_open_ports_list(host_id):
    if current_user.role != 'super-admin':
        return jsonify({"error": "Akses ditolak"}), 403
    
    host = Host.query.get_or_404(host_id)
    try:
        open_ports = OpenPort.query.filter_by(host_id=host.host_id, state='open').order_by(OpenPort.port_number.asc()).all()
        
        port_data = [
            {"port": p.port_number, "protocol": p.protocol.lower(), "service": p.service_name or 'unknown'}
            for p in open_ports
        ]
        return jsonify(port_data)
    except Exception as e:
        print(f"Error in api_host_open_ports_list for host {host_id}: {str(e)}")
        return jsonify({"error": "Gagal mengambil daftar port terbuka host", "message": str(e)}), 500
    
@host_bp.route('/api/host_status_log_data') 
@login_required
def host_status_log_data_api(): 
    if current_user.role != 'super-admin':
        return jsonify({"error": "Akses ditolak"}), 403

    try:
        log_limit = 50 
        snapshots = HostStatusSnapshot.query.order_by(HostStatusSnapshot.timestamp.desc()).limit(log_limit).all()

        log_entries = []
        if snapshots:
            for s in snapshots:
                log_entries.append({
                    "timestamp": s.timestamp.isoformat(), 
                    "up_count": s.up_count,
                    "down_count": s.down_count,
                    "unknown_count": s.unknown_count 
                })
        
        return jsonify(log_entries) 
    except Exception as e:
        print(f"Error in host_status_log_data_api: {str(e)}")
        return jsonify({"error": "Gagal mengambil data log status host", "message": str(e)}), 500

@host_bp.route('/<int:host_id>/port_scan_page')
@login_required
def port_scan_page(host_id):
        current_app.logger.info(f"Mengakses port_scan_page untuk host_id: {host_id}") 
        if current_user.role != 'super-admin':
            current_app.logger.warning(f"Akses ditolak ke port_scan_page untuk host_id: {host_id} oleh pengguna: {current_user.username} (bukan super-admin)") # LOG: Akses ditolak
            flash('Akses ditolak.', 'danger')
            return redirect(url_for('auth.superadmin_dashboard'))
        
        host = Host.query.get_or_404(host_id) 
        if host:
            current_app.logger.info(f"Host ditemukan: {host.ip_address} untuk port_scan_page.") 
         
        return render_template('host/detailed_port_scan.html', title=f"Pemindaian Port: {host.hostname or host.ip_address}", host=host)

@host_bp.route('/api/host/<int:host_id>/trigger_detailed_port_scan', methods=['POST'])
@login_required
def trigger_detailed_port_scan_api(host_id):
        current_app.logger.info(f"API trigger_detailed_port_scan dipanggil untuk host_id: {host_id}")
        if current_user.role != 'super-admin':
            current_app.logger.warning(f"Akses API trigger_detailed_port_scan ditolak untuk host_id: {host_id} oleh pengguna: {current_user.username}")
            return jsonify({"error": "Akses ditolak", "message":"Tidak ada izin."}), 403
        
        host = Host.query.get_or_404(host_id)
        nmap_args_default = '-sS -T4 -F --reason' 
        nmap_args = request.json.get('nmap_args', nmap_args_default) if request.is_json else nmap_args_default
        current_app.logger.info(f"Argumen Nmap untuk host {host.ip_address}: {nmap_args}")

        if host.status != 'up':
            current_app.logger.info(f"Host {host.ip_address} status '{host.status}', melakukan ping ulang sebelum scan port.")
            ping_result = ping_host(host.ip_address)
            if ping_result["status"] != 'up':
                current_app.logger.warning(f"Host {host.ip_address} tetap tidak aktif (status: {ping_result['status']}). Pemindaian port dibatalkan.")
                host.status = ping_result["status"]
                db.session.add(host) 
                # Tidak commit di sini, biarkan commit utama atau rollback
                return jsonify({"error": f"Host {host.ip_address} tidak aktif (status: {ping_result['status']}). Pemindaian port dibatalkan."}), 400
            else:
                current_app.logger.info(f"Host {host.ip_address} sekarang UP setelah ping ulang.")
                host.status = 'up'
                db.session.add(host)

        scan_result_summary = scan_and_save_ports(host, nmap_arguments=nmap_args)
        scan_result_summary['new_host_status'] = host.status # Status host mungkin diupdate oleh scan_and_save_ports
        current_app.logger.debug(f"Hasil ringkasan scan_and_save_ports untuk {host.ip_address}: {scan_result_summary}")

        if "error" in scan_result_summary.get("status", "error_unknown"):
            current_app.logger.error(f"Error saat scan_and_save_ports untuk {host.ip_address}: {scan_result_summary.get('message')}")
            db.session.rollback() 
            return jsonify({"error": f"Pemindaian port untuk {host.ip_address} gagal.", "message": scan_result_summary.get("message", "Terjadi kesalahan tidak diketahui.")}), 500
        try:
            all_scanned_ports = OpenPort.query.filter(OpenPort.host_id == host_id, or_(OpenPort.state == 'open', OpenPort.state == 'closed', OpenPort.state == 'filtered')).order_by(OpenPort.port_number.asc()).all()
            port_details_for_display = [port.to_dict() for port in all_scanned_ports]
            host.last_scanned_at = datetime.datetime.utcnow()
            db.session.add(host) 
            db.session.commit() 
            current_app.logger.info(f"Pemindaian port detail untuk {host.ip_address} berhasil disimpan. Jumlah port dilaporkan: {len(port_details_for_display)}")
            return jsonify({"message": f"Pemindaian port detail untuk {host.ip_address} selesai.", "scan_summary": scan_result_summary, "detailed_ports": port_details_for_display})
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"Error fetching/committing detailed ports setelah scan untuk host {host.ip_address}: {str(e)}")
            return jsonify({"error": "Gagal mengambil atau menyimpan detail port setelah pemindaian", "message": str(e)}), 500

@host_bp.route('/api/host/<int:host_id>/get_latency')
@login_required
def api_get_host_latency(host_id):
    current_app.logger.info(f"API api_get_host_latency dipanggil untuk host_id: {host_id} oleh {current_user.username}")
    if current_user.role != 'super-admin':
        current_app.logger.warning(f"Akses API api_get_host_latency ditolak untuk host_id: {host_id} oleh pengguna: {current_user.username}")
        return jsonify({"error": "Akses ditolak"}), 403

    host = Host.query.get_or_404(host_id)
    if not host: # Seharusnya sudah ditangani oleh get_or_404
        return jsonify({"error": "Host tidak ditemukan"}), 404

    ping_result = ping_host(host.ip_address) # Menggunakan fungsi ping_host dari utils.py
    current_app.logger.info(f"Hasil ping untuk {host.ip_address} (latency check): {ping_result}")
    
    # Update status host di DB berdasarkan ping terbaru ini
    if host.status != ping_result["status"]:
        host.status = ping_result["status"]
        host.updated_at = datetime.datetime.utcnow()
        try:
            db.session.commit()
            current_app.logger.info(f"Status host {host.ip_address} diupdate menjadi {host.status} setelah cek latency.")
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f"Gagal update status host {host.ip_address} setelah cek latency: {e}")

    return jsonify({
        "host_id": host.host_id,
        "ip_address": host.ip_address,
        "hostname": host.hostname or host.ip_address,
        "status": ping_result["status"],
        "avg_latency_ms": ping_result["avg_latency_ms"],
        "message": ping_result.get("message", "")
    })
@host_bp.route('/<int:host_id>/detail') 
@login_required
def scan_detail_page(host_id): 
    current_app.logger.info(f"Mengakses scan_detail_page untuk host_id: {host_id}")
    if current_user.role != 'super-admin':
        flash('Akses ditolak.', 'danger')
        return redirect(url_for('auth.superadmin_dashboard'))
    
    host = Host.query.get_or_404(host_id)
    current_app.logger.info(f"Host ditemukan: {host.ip_address} (OS: {host.operating_system}) untuk scan_detail_page.")
    
    known_ports_from_db_objects = OpenPort.query.filter(
        OpenPort.host_id == host.host_id,
        or_(OpenPort.state == 'open', OpenPort.state == 'closed', OpenPort.state == 'filtered')
    ).order_by(OpenPort.port_number.asc()).all()

    known_ports_with_all_risk_info = []
    if predict_port_risk: # Hanya lakukan prediksi jika model ML bisa diimpor
        # Pastikan model dimuat sekali saja saat aplikasi start atau request pertama ke fungsi ini
        load_risk_model_once() # Fungsi dari ml_utils.py
        
    for port_obj in known_ports_from_db_objects:
        port_dict = port_obj.to_dict() # Ini sudah menyertakan risk_info dari PortRiskDefinitions

        # Tambahkan prediksi risiko ML jika port terbuka
        if port_obj.state == 'open' and predict_port_risk:
            port_features = {
                'port_number': port_obj.port_number,
                'protocol': port_obj.protocol.lower() if port_obj.protocol else 'unknown',
                'service_name': port_obj.service_name or 'unknown_service',
                'host_os': host.operating_system or 'unknown_os' # Ambil OS dari objek Host
            }
            ml_risk = predict_port_risk(port_features)
            port_dict['ml_predicted_risk'] = ml_risk
            current_app.logger.debug(f"Prediksi ML untuk {host.ip_address}:{port_obj.port_number} - Fitur: {port_features}, Prediksi: {ml_risk}")
        else:
            port_dict['ml_predicted_risk'] = None # Atau "N/A"
        
        known_ports_with_all_risk_info.append(port_dict)
    
    current_app.logger.info(f"Ditemukan {len(known_ports_with_all_risk_info)} port (dengan info risiko DB & ML) untuk host {host.ip_address}.")

    current_latency_info = get_host_latency_from_ping(host) 
    if host.status != current_latency_info["status"] and current_latency_info["status"] != "error":
        host.status = current_latency_info["status"]; host.updated_at = datetime.datetime.utcnow()
        try: db.session.commit()
        except Exception as e: db.session.rollback(); current_app.logger.error(f"Gagal update status host {host.ip_address}: {e}")
    
    latency_history_logs = HostLatencyLog.query.filter_by(host_id=host_id) \
                            .order_by(HostLatencyLog.timestamp.desc()) \
                            .limit(50).all()
            
    return render_template(
        'host/scan_detail_page.html', 
        title=f"Detail Host: {host.hostname or host.ip_address}", 
        host=host,
        known_ports_from_db=known_ports_with_all_risk_info, # Sekarang berisi risk_info dan ml_predicted_risk
        current_latency_info=current_latency_info,
        latency_history_logs=latency_history_logs
    )
@host_bp.route('/api/host/<int:host_id>/latency_history')
@login_required
def api_host_latency_history(host_id):
    """
    Mengembalikan data riwayat latency untuk host tertentu dari tabel HostLatencyLog.
    Data diformat untuk digunakan oleh Chart.js.
    """
    current_app.logger.info(f"API Latency History dipanggil untuk host_id: {host_id} oleh {current_user.username}")

    # Cek apakah user memiliki akses sebagai super-admin
    if current_user.role != 'super-admin':
        current_app.logger.warning(f"Akses API Latency History ditolak untuk host_id: {host_id} oleh pengguna: {current_user.username}")
        return jsonify({"error": "Akses ditolak: Anda tidak memiliki hak akses ke data ini."}), 403

    # Cek apakah host ada di database
    host = Host.query.get_or_404(host_id)

    series_data = []
    try:
        history_limit = 48  # Contoh: 48 entri terakhir (misalnya 24 jam dengan interval 30 menit)

        # Ambil data riwayat latency
        latency_logs = (HostLatencyLog.query
                        .filter_by(host_id=host_id)
                        .order_by(HostLatencyLog.timestamp.desc())
                        .limit(history_limit)
                        .all())

        latency_logs.reverse()  # Balik urutan agar dari waktu terlama ke terbaru

        if latency_logs:
            for log_entry in latency_logs:
                try:
                    # Konversi nilai latency ke float jika mungkin, jika tidak None
                    latency_value = float(log_entry.avg_latency_ms) if log_entry.avg_latency_ms is not None else None
                except (ValueError, TypeError):
                    latency_value = None
                    current_app.logger.warning(f"Data latency tidak valid untuk host {host.ip_address}, ID log: {log_entry.id}")

                # Tambahkan data ke series dengan mempertimbangkan status host
                timestamp_iso = log_entry.timestamp.isoformat() + "Z"
                if log_entry.status == 'up':
                    series_data.append([timestamp_iso, latency_value])
                else:
                    series_data.append([timestamp_iso, None])  # Jika down, latency tidak relevan
                
            current_app.logger.info(f"Mengembalikan {len(series_data)} titik data riwayat latency untuk {host.ip_address}")
        else:
            current_app.logger.warning(f"Tidak ada data riwayat latency untuk {host.ip_address}.")
            
    except Exception as e:
        current_app.logger.error(f"Error saat mengambil riwayat latency untuk {host.ip_address}: {e}", exc_info=True)
        return jsonify({"error": "Kesalahan server saat mengambil data latency"}), 500

    return jsonify({
        "host_ip": host.ip_address,
        "series": [{
            "name": "Avg Latency (ms)",
            "data": series_data
        }]
    })
@host_bp.route('/api/status_distribution')
@login_required
def api_host_status_distribution():
    """
    Mengembalikan jumlah host berdasarkan status (up, down, error/unknown).
    """
    if current_user.role != 'super-admin':
        return jsonify({"error": "Akses ditolak"}), 403

    try:
        status_counts = db.session.query(
            Host.status,
            func.count(Host.host_id)
        ).group_by(Host.status).all()

        # Inisialisasi counts
        counts = {
            'up': 0,
            'down': 0,
            'other': 0 # Untuk 'unknown', 'error', atau status lain
        }
        
        status_map = {
            'up': 'up',
            'down': 'down'
            # Status lain akan dikelompokkan ke 'other'
        }

        for status_name, count in status_counts:
            if status_name in status_map:
                counts[status_map[status_name]] += count
            else:
                counts['other'] += count
        
        # Data untuk Chart.js bar chart
        chart_data = {
            "labels": ["UP", "DOWN", "LAINNYA (Error/Unknown)"],
            "datasets": [{
                "label": 'Jumlah Host',
                "data": [counts['up'], counts['down'], counts['other']],
                "backgroundColor": [
                    'rgba(75, 192, 192, 0.6)',  # Hijau untuk UP
                    'rgba(255, 99, 132, 0.6)',   
                    'rgba(201, 203, 207, 0.6)'   
                ],
                "borderColor": [
                    'rgba(75, 192, 192, 1)',
                    'rgba(255, 99, 132, 1)',
                    'rgba(201, 203, 207, 1)'
                ],
                "borderWidth": 1
            }]
        }
        current_app.logger.info(f"API Host Status Distribution: UP={counts['up']}, DOWN={counts['down']}, OTHER={counts['other']}")
        return jsonify(chart_data)

    except Exception as e:
        current_app.logger.error(f"Error di api_host_status_distribution: {str(e)}")
        return jsonify({"error": "Gagal mengambil distribusi status host", "message": str(e)}), 500

@host_bp.route('/api/dashboard/average_latency_per_host')
@login_required
def api_average_latency_per_host():
    """
    Mengembalikan rata-rata latency untuk setiap host yang memiliki log latency 'up'.
    """
    if current_user.role != 'super-admin':
        return jsonify({"error": "Akses ditolak"}), 403

    try:
        current_app.logger.info("API: Mengambil data rata-rata latency per host...")
        
        avg_latency_data = db.session.query(
            Host.hostname,
            Host.ip_address,
            func.avg(HostLatencyLog.avg_latency_ms).label('average_latency')
        ).join(HostLatencyLog, Host.host_id == HostLatencyLog.host_id) \
         .filter(HostLatencyLog.status == 'up') \
         .filter(HostLatencyLog.avg_latency_ms.isnot(None)) \
         .group_by(Host.host_id, Host.hostname, Host.ip_address) \
         .order_by(func.avg(HostLatencyLog.avg_latency_ms).asc()) \
         .all() # Ambil semua atau batasi jika perlu

        labels = []
        data_values = []
        background_colors = []
        border_colors = []

        if avg_latency_data:
            for host_info in avg_latency_data:
                label = host_info.hostname or host_info.ip_address
                avg_lat = float(host_info.average_latency) if host_info.average_latency is not None else 0
                
                labels.append(label)
                data_values.append(round(avg_lat, 2))
                
                if avg_lat > 150: 
                    background_colors.append('rgba(255, 159, 64, 0.6)') 
                    border_colors.append('rgba(255, 159, 64, 1)')
                elif avg_lat > 70: 
                    background_colors.append('rgba(255, 205, 86, 0.6)') 
                    border_colors.append('rgba(255, 205, 86, 1)')
                else: 
                    background_colors.append('rgba(75, 192, 192, 0.6)') 
                    border_colors.append('rgba(75, 192, 192, 1)')
        
        chart_data = {
            "labels": labels,
            "datasets": [{
                "label": 'Rata-rata Latency (ms)',
                "data": data_values,
                "backgroundColor": background_colors,
                "borderColor": border_colors,
                "borderWidth": 1
            }]
        }
        current_app.logger.info(f"API Average Latency: Mengembalikan {len(labels)} host.")
        return jsonify(chart_data)

    except Exception as e:
        current_app.logger.error(f"Error di api_average_latency_per_host: {str(e)}")
        return jsonify({"labels": [], "datasets": [{"label": "Rata-rata Latency (ms)", "data": []}]}), 500
    
@host_bp.route('/api/dashboard/ml_port_risk_distribution')
@login_required
def api_ml_port_risk_distribution():
        """
        Returns ML risk prediction distribution for all open ports across hosts.
        Optimized for performance and memory usage.
        """
        # Early permission check
        if current_user.role != 'super-admin':
            return jsonify({"error": "Akses ditolak"}), 403

        # Early ML availability check
        if not all([predict_port_risk, load_risk_model_once]):
            current_app.logger.error("API ML Port Risk: ML prediction service unavailable")
            return jsonify({"error": "ML prediction service unavailable", "labels": [], "datasets": []}), 503

        try:
            # Load ML model once
            load_risk_model_once()

            # Optimize query to fetch only required fields
            open_ports = db.session.query(
                OpenPort.port_number,
                OpenPort.protocol,
                OpenPort.service_name,
                Host.operating_system
            ).join(Host).filter(OpenPort.state == 'open').all()

            if not open_ports:
                return jsonify({
                    "labels": [],
                    "datasets": [{"label": "ML Risk Prediction", "data": []}],
                    "message": "No open ports found for analysis"
                })

            # Pre-define risk levels and colors for better performance
            RISK_COLORS = {
                'Tinggi': ('rgba(239, 68, 68, 0.6)', 'rgba(239, 68, 68, 1)'),
                'Medium': ('rgba(245, 158, 11, 0.6)', 'rgba(245, 158, 11, 1)'),
                'Rendah': ('rgba(34, 197, 94, 0.6)', 'rgba(34, 197, 94, 1)'),
                'Informasional': ('rgba(59, 130, 246, 0.6)', 'rgba(59, 130, 246, 1)'),
                'Tidak Diketahui (ML)': ('rgba(107, 114, 128, 0.6)', 'rgba(107, 114, 128, 1)')
            }
            DEFAULT_COLOR = ('rgba(156, 163, 175, 0.6)', 'rgba(156, 163, 175, 1)')
            RISK_ORDER = ['Tinggi', 'Medium', 'Rendah', 'Informasional', 'Tidak Diketahui (ML)']

            # Use Counter for efficient counting
            risk_counter = Counter()
            
            # Process ports in batches for better memory management
            for port in open_ports:
                features = {
                    'port_number': port.port_number,
                    'protocol': port.protocol.lower() if port.protocol else 'unknown',
                    'service_name': port.service_name or 'unknown_service',
                    'host_os': port.operating_system or 'unknown_os'
                }
                
                risk = predict_port_risk(features)
                if risk and risk not in ("Error Prediksi", "Model Tidak Tersedia"):
                    risk_counter[risk] += 1
                else:
                    risk_counter["Tidak Diketahui (ML)"] += 1

            # Generate chart data efficiently
            labels = [risk for risk in RISK_ORDER if risk_counter[risk] > 0]
            labels.extend(risk for risk in risk_counter if risk not in RISK_ORDER)
            
            chart_data = {
                "labels": labels,
                "datasets": [{
                    "label": 'Port Distribution by ML Risk Prediction',
                    "data": [risk_counter[label] for label in labels],
                    "backgroundColor": [RISK_COLORS.get(label, DEFAULT_COLOR)[0] for label in labels],
                    "borderColor": [RISK_COLORS.get(label, DEFAULT_COLOR)[1] for label in labels],
                    "borderWidth": 1
                }]
            }

            return jsonify(chart_data)

        except Exception as e:
            current_app.logger.error(f"Error in ML port risk distribution API: {str(e)}")
            return jsonify({
                "error": "Failed to get ML risk distribution",
                "message": str(e),
                "labels": [],
                "datasets": []
            }), 500
@host_bp.route('/api/dashboard/ml_attack_prediction_summary')
@login_required
def api_ml_attack_prediction_summary():
    """
    Optimized version for attack prediction summary using batched processing and caching
    """
    if current_user.role != 'super-admin':
        return jsonify({"error": "Akses ditolak"}), 403

    # Early validation of ML dependencies
    if not all([predict_potential_attacks, load_attack_prediction_model_once]):
        return jsonify({"error": "ML service unavailable"}), 503

    try:
        # Load model once and cache it
        model_pipeline, target_encoder = load_attack_prediction_model_once()
        if not model_pipeline or model_pipeline == "NOT_FOUND":
            return jsonify({"error": "ML model not available"}), 503

        # Optimize query to fetch only required fields and use indexing
        query = db.session.query(
            Host.operating_system,
            OpenPort.port_number,
            OpenPort.protocol,
            OpenPort.service_name,
            OpenPort.service_version
        ).join(
            OpenPort, 
            db.and_(
                Host.host_id == OpenPort.host_id,
                OpenPort.state == 'open'
            )
        ).yield_per(100)  # Process in batches of 100

        # Use dictionary for faster lookups
        attack_counter = {}
        PROB_THRESHOLD = 0.3
        BATCH_SIZE = 50

        # Process ports in batches
        port_batch = []
        for port_data in query:
            port_features = {
                'port_number': port_data.port_number,
                'protocol': port_data.protocol.lower() if port_data.protocol else 'unknown',
                'service_name': port_data.service_name or 'unknown_service', 
                'service_version': port_data.service_version or 'unknown_version',
                'host_os': port_data.operating_system or 'unknown_os'
            }
            port_batch.append(port_features)
            
            # Process batch when it reaches batch size
            if len(port_batch) >= BATCH_SIZE:
                predictions = [predict_potential_attacks(features) for features in port_batch]
                for pred_list in predictions:
                    if pred_list and isinstance(pred_list, list):
                        for pred in pred_list:
                            if pred.get('probability', 0) >= PROB_THRESHOLD:
                                attack_type = pred['attack_type']
                                attack_counter[attack_type] = attack_counter.get(attack_type, 0) + 1
                port_batch.clear()

        # Process remaining ports
        if port_batch:
            predictions = [predict_potential_attacks(features) for features in port_batch]
            for pred_list in predictions:
                if pred_list and isinstance(pred_list, list):
                    for pred in pred_list:
                        if pred.get('probability', 0) >= PROB_THRESHOLD:
                            attack_type = pred['attack_type']
                            attack_counter[attack_type] = attack_counter.get(attack_type, 0) + 1

        # Get top N attacks efficiently
        TOP_N = 7
        sorted_attacks = sorted(
            attack_counter.items(),
            key=lambda x: x[1],
            reverse=True
        )[:TOP_N]

        if not sorted_attacks:
            return jsonify({
                "labels": [],
                "datasets": [{"label": "Prediksi Serangan ML", "data": []}],
                "message": "No significant attack predictions found"
            })

        # Generate chart data efficiently
        labels, values = zip(*sorted_attacks)
        num_attacks = len(labels)
        
        # Pre-calculate colors
        bg_colors = [
            f'hsla({(i * 360 / (num_attacks + 2) + 30) % 360}, 70%, 60%, 0.7)'
            for i in range(num_attacks)
        ]
        border_colors = [
            f'hsla({(i * 360 / (num_attacks + 2) + 30) % 360}, 70%, 50%, 1)'
            for i in range(num_attacks)
        ]

        return jsonify({
            "labels": labels,
            "datasets": [{
                "label": 'Jumlah Prediksi Potensi Serangan',
                "data": values,
                "backgroundColor": bg_colors,
                "borderColor": border_colors,
                "borderWidth": 1
            }]
        })

    except Exception as e:
        current_app.logger.error(f"Error in ML attack prediction: {str(e)}")
        return jsonify({"error": "Failed to process attack predictions"}), 500
@host_bp.route('/api/host/<int:host_id>/high_risk_port_timeline')
@login_required
def api_high_risk_port_timeline(host_id):
    current_app.logger.info(f"API High Risk Port Timeline untuk host_id: {host_id} oleh {current_user.username}")
    if current_user.role != 'super-admin':
        return jsonify({"error": "Akses ditolak"}), 403

    host = Host.query.get_or_404(host_id)
    
    # Pastikan model ML dimuat jika akan digunakan
    ml_model_loaded = False
    if predict_potential_attacks and load_attack_prediction_model_once:
        model_pipeline, _ = load_attack_prediction_model_once()
        if model_pipeline and model_pipeline != "NOT_FOUND":
            ml_model_loaded = True
        else:
            current_app.logger.warning(f"Model ML tidak dimuat untuk timeline host {host.ip_address}. Hanya risiko berbasis aturan yang akan dipertimbangkan jika ada.")

    timeline_events = []
    try:
        # Ambil semua port terbuka untuk host ini, beserta definisi risikonya (jika ada)
        open_ports_with_rule_risk = db.session.query(OpenPort, PortRiskDefinition) \
            .outerjoin(PortRiskDefinition, 
                       db.and_(OpenPort.port_number == PortRiskDefinition.port_number,
                               OpenPort.protocol == PortRiskDefinition.protocol)) \
            .filter(OpenPort.host_id == host_id) \
            .filter(OpenPort.state == 'open') \
            .all()

        high_risk_attack_types_ml = ["SMB_Exploit_EternalBlue", "RDP_BlueKeep_Like", "SSH_KnownExploit", "DB_SQLExposure", "Redis_UnauthAccess", "MongoDB_UnauthAccess", "Elastic_DataExposure"] # Contoh, sesuaikan!
        ml_prediction_threshold = 0.6 # Probabilitas minimal untuk dianggap berisiko dari ML

        for port_obj, rule_risk_obj in open_ports_with_rule_risk:
            is_high_risk = False
            risk_details = []

            # 1. Cek risiko berbasis aturan
            if rule_risk_obj and rule_risk_obj.risk_level == 'Tinggi':
                is_high_risk = True
                risk_details.append(f"Aturan: {rule_risk_obj.service_name_common or port_obj.service_name} (Tinggi)")

            # 2. Cek prediksi risiko ML
            if ml_model_loaded:
                port_features = {
                    'port_number': port_obj.port_number,
                    'protocol': port_obj.protocol.lower(),
                    'service_name': port_obj.service_name or 'unknown_service',
                    'service_version': port_obj.service_version or 'unknown_version',
                    'host_os': host.operating_system or 'unknown_os'
                }
                ml_predictions = predict_potential_attacks(port_features)
                
                if ml_predictions and ml_predictions[0].get("attack_type") not in ["Model Serangan Tidak Tersedia", "Error Prediksi Internal", "Label Serangan Tidak Ada di Model"]:
                    for pred in ml_predictions:
                        if pred['attack_type'] in high_risk_attack_types_ml and pred['probability'] >= ml_prediction_threshold:
                            is_high_risk = True
                            risk_details.append(f"ML: {pred['attack_type']} ({pred['probability']:.1%})")
            
            if is_high_risk and port_obj.first_seen:
                label = f"Port {port_obj.port_number}/{port_obj.protocol.upper()} ({port_obj.service_name or 'unknown'}) terbuka. Risiko: {'; '.join(risk_details)}"
                timeline_events.append({
                    "x": port_obj.first_seen.isoformat() + "Z", # Timestamp
                    "y": 1, # Nilai Y bisa konstan untuk scatter plot timeline sederhana
                    "label": label,
                    "port": port_obj.port_number,
                    "protocol": port_obj.protocol,
                    "service": port_obj.service_name or 'unknown'
                })
        
        # Urutkan event berdasarkan timestamp
        timeline_events.sort(key=lambda e: e['x'])
        current_app.logger.info(f"Mengembalikan {len(timeline_events)} event port berisiko tinggi untuk timeline host {host.ip_address}")

    except Exception as e:
        current_app.logger.error(f"Error di api_high_risk_port_timeline untuk host {host.ip_address}: {str(e)}", exc_info=True)
        return jsonify({"error": "Gagal mengambil data timeline port berisiko", "message": str(e), "events": []}), 500

    return jsonify({"events": timeline_events})


@host_bp.route('/api/host/<int:host_id>/security_profile_radar')
@login_required
def api_host_security_profile_radar(host_id):
    current_app.logger.info(f"API Security Profile Radar untuk host_id: {host_id} oleh {current_user.username}")
    if current_user.role != 'super-admin':
        return jsonify({"error": "Akses ditolak"}), 403

    host = Host.query.get_or_404(host_id)
    if not host:
        return jsonify({"error": "Host tidak ditemukan"}), 404

    try:
        # 1. Metric: Jumlah Port Terbuka Total
        total_open_ports = OpenPort.query.filter_by(host_id=host_id, state='open').count()
        # Normalisasi: 0 port = 100, >=10 port = 0. (Semakin sedikit semakin baik)
        score_open_ports = max(0, 100 - (total_open_ports * 10))

        # 2. Metric: Jumlah Port Berisiko Tinggi Terbuka (berdasarkan PortRiskDefinitions)
        high_risk_open_ports = db.session.query(func.count(OpenPort.port_id))\
            .join(PortRiskDefinition, 
                  db.and_(OpenPort.port_number == PortRiskDefinition.port_number,
                          OpenPort.protocol == PortRiskDefinition.protocol))\
            .filter(OpenPort.host_id == host_id)\
            .filter(OpenPort.state == 'open')\
            .filter(PortRiskDefinition.risk_level == 'Tinggi').scalar() or 0
        # Normalisasi: 0 port risiko tinggi = 100, >=3 port risiko tinggi = 0
        score_high_risk_ports = max(0, 100 - (high_risk_open_ports * 33))


        # 3. Metric: Jumlah Layanan dengan Versi Teridentifikasi
        versioned_services = OpenPort.query.filter(OpenPort.host_id == host_id)\
            .filter(OpenPort.state == 'open')\
            .filter(OpenPort.service_version.isnot(None) & (OpenPort.service_version != ''))\
            .count()
        # Normalisasi: >=5 layanan dengan versi = 100, 0 layanan = 0. (Semakin banyak semakin baik)
        score_versioned_services = min(100, versioned_services * 20)

        # 4. Metric: Skor Latency (Terbalik, dari ping saat ini)
        ping_result = get_host_latency_from_ping(host) # Fungsi ini mengembalikan dict
        avg_latency = ping_result.get('avg_latency_ms')
        score_latency = 0
        if ping_result.get('status') == 'up' and avg_latency is not None:
            GOOD_LATENCY = 50  # ms (skor 100)
            BAD_LATENCY = 300   # ms (skor 0)
            if avg_latency <= GOOD_LATENCY:
                score_latency = 100
            elif avg_latency >= BAD_LATENCY:
                score_latency = 0
            else:
                score_latency = 100 * (BAD_LATENCY - avg_latency) / (BAD_LATENCY - GOOD_LATENCY)
            score_latency = round(max(0, min(100, score_latency))) # Pastikan antara 0-100
        else: # Host down atau latency tidak tersedia
            score_latency = 0
            
        # (Opsional) 5. Metric: Status Host (UP = 100, selain itu = 0)
        score_host_status = 100 if host.status == 'up' else (50 if ping_result.get('status') == 'up' else 0)


        labels = [
            "Keamanan Port (Sedikit Terbuka)", 
            "Minim Port Risiko Tinggi", 
            "Identifikasi Versi Layanan", 
            "Kualitas Koneksi (Latency Rendah)",
            "Status Host Aktif"
        ]
        data_values = [
            score_open_ports,
            score_high_risk_ports,
            score_versioned_services,
            score_latency,
            score_host_status
        ]
        
        # Warna untuk radar chart bisa konsisten atau dinamis
        # Untuk radar, biasanya satu set warna untuk dataset
        dataset_color = 'rgba(54, 162, 235, 0.6)' # Biru
        dataset_border_color = 'rgba(54, 162, 235, 1)'

        chart_data = {
            "labels": labels,
            "datasets": [{
                "label": f'Profil Keamanan {host.hostname or host.ip_address}',
                "data": data_values,
                "backgroundColor": dataset_color,
                "borderColor": dataset_border_color,
                "pointBackgroundColor": dataset_border_color,
                "pointBorderColor": "#fff",
                "pointHoverBackgroundColor": "#fff",
                "pointHoverBorderColor": dataset_border_color,
                "borderWidth": 2
            }]
        }
        current_app.logger.info(f"API Security Profile Radar Data for {host.ip_address}: {chart_data}")
        return jsonify(chart_data)

    except Exception as e:
        current_app.logger.error(f"Error di api_host_security_profile_radar untuk host {host_id}: {str(e)}", exc_info=True)
        return jsonify({"error": "Gagal mengambil data profil keamanan", "message": str(e), "labels": [], "datasets":[]}), 500


@host_bp.route('/api/dashboard/host_anomaly_scores')
@login_required
def api_host_anomaly_scores():
    # Log ini akan muncul di konsol Flask saat API dipanggil
    current_app.logger.info(f"API 'api_host_anomaly_scores' dipanggil oleh {current_user.username}")
    if current_user.role != 'super-admin':
        current_app.logger.warning(f"Akses API 'api_host_anomaly_scores' ditolak untuk {current_user.username}")
        return jsonify({"error": "Akses ditolak"}), 403

    # 1. Pastikan fungsi-fungsi NBAD berhasil diimpor
    if not get_anomaly_score_for_host or not load_nbad_model_once: 
        current_app.logger.error("API Anomaly Scores: Fungsi NBAD (get_anomaly_score_for_host atau load_nbad_model_once) tidak tersedia (kemungkinan gagal diimpor saat startup).")
        return jsonify({"error": "Layanan deteksi anomali tidak tersedia.", 
                        "labels": [], "datasets": [{"label": "Skor Anomali", "data": []}]}), 503

    # 2. Pastikan model NBAD dimuat dengan sukses
    # Fungsi load_nbad_model_once() akan menangani logging internal jika gagal
    nbad_model, nbad_scaler = load_nbad_model_once()
    if not nbad_model or nbad_model == "NOT_FOUND" or \
       not nbad_scaler or nbad_scaler == "NOT_FOUND":
        current_app.logger.error("API Anomaly Scores: Model NBAD tidak berhasil dimuat atau tidak ditemukan. Pastikan model sudah dilatih dengan 'flask train-nbad-model'.")
        return jsonify({"error": "Model deteksi anomali tidak tersedia atau belum dilatih.", 
                        "labels": [], "datasets": [{"label": "Skor Anomali", "data": []}]}), 503
        
    try:
        all_hosts = Host.query.order_by(Host.hostname.asc(), Host.ip_address.asc()).all()
        if not all_hosts:
            current_app.logger.info("API Anomaly Scores: Tidak ada host di database.")
            return jsonify({"labels": [], "datasets": [{"label": "Skor Anomali", "data": []}], "message": "Tidak ada host untuk dianalisis anomalinya."})

        anomaly_scores_data = []
        for host_obj in all_hosts: # Loop melalui objek Host
            # Fungsi get_anomaly_score_for_host sekarang mengambil fitur riil dari HostLatencyLog
            # untuk host_obj yang diberikan.
            score = get_anomaly_score_for_host(host_obj) 
            
            if score is not None: 
                anomaly_scores_data.append({
                    "name": host_obj.hostname or host_obj.ip_address,
                    "ip": host_obj.ip_address,
                    "score": score 
                })
                current_app.logger.debug(f"Skor anomali untuk {host_obj.ip_address}: {score}")
            else:
                current_app.logger.warning(f"Tidak dapat menghitung skor anomali untuk host {host_obj.ip_address} (mungkin tidak ada data log latency yang cukup).")
        
        # Urutkan berdasarkan skor tertinggi (paling anomali) dan ambil N teratas
        anomaly_scores_data.sort(key=lambda x: x['score'], reverse=True)
        top_n = 10 # Tampilkan top 10 host paling anomali
        top_anomalous_hosts = anomaly_scores_data[:top_n]

        if not top_anomalous_hosts: # Jika tidak ada host dengan skor (misal semua None)
             current_app.logger.info("API Anomaly Scores: Tidak ada host dengan skor anomali valid untuk ditampilkan.")
             return jsonify({"labels": [], "datasets": [{"label": "Skor Anomali", "data": []}], "message": "Tidak ada data skor anomali valid."})


        labels = [h['name'] for h in top_anomalous_hosts]
        data_values = [h['score'] for h in top_anomalous_hosts]
        
        # Logika pewarnaan dinamis berdasarkan skor anomali
        background_colors = []
        border_colors = []
        for score_val in data_values:
            if score_val > 80: bg = 'rgba(239, 68, 68, 0.7)'; border = 'rgba(239, 68, 68, 1)'       # Merah (Sangat Anomali)
            elif score_val > 60: bg = 'rgba(245, 158, 11, 0.7)'; border = 'rgba(245, 158, 11, 1)'  # Oranye
            elif score_val > 40: bg = 'rgba(250, 204, 21, 0.7)'; border = 'rgba(250, 204, 21, 1)' # Kuning
            else: bg = 'rgba(75, 192, 192, 0.6)'; border = 'rgba(75, 192, 192, 1)'               # Hijau/Teal (Relatif Normal)
            background_colors.append(bg)
            border_colors.append(border)
        
        chart_data = {
            "labels": labels,
            "datasets": [{
                "label": 'Skor Anomali Perilaku Host (0-100)',
                "data": data_values,
                "backgroundColor": background_colors,
                "borderColor": border_colors,
                "borderWidth": 1
            }]
        }
        current_app.logger.info(f"API Anomaly Scores: Mengembalikan {len(labels)} host dengan skor anomali untuk chart.")
        return jsonify(chart_data)

    except Exception as e:
        current_app.logger.error(f"Error besar di api_host_anomaly_scores: {str(e)}", exc_info=True)
        return jsonify({"error": "Gagal mengambil skor anomali host", "message": str(e), "labels": [], "datasets":[]}), 500


@host_bp.route('/api/host/<int:host_id>/live_traffic_scapy', methods=['POST'])
@login_required
def api_live_traffic_analysis_scapy(host_id):
    current_app.logger.info(f"API Live Traffic Scapy untuk host_id: {host_id} oleh {current_user.username}")
    if current_user.role != 'super-admin':
        return jsonify({"error": "Akses ditolak"}), 403

    host = Host.query.get_or_404(host_id)
    
    data = request.get_json() or {}
    duration = data.get('duration', 10) 
    interface = data.get('interface') 
    packet_count = data.get('packet_count', 200)

    try:
        duration = int(duration)
        if not (3 <= duration <= 30): # Batasi durasi capture (3-30 detik)
            duration = 10 
            # flash("Durasi capture disesuaikan menjadi 10 detik (batas 3-30 detik).", "warning") # Flash tidak bisa di API
        packet_count = int(packet_count)
        if not (20 <= packet_count <= 1000): # Batasi jumlah paket
            packet_count = 200
    except ValueError:
        duration = 10
        packet_count = 200
        current_app.logger.warning("Input durasi/jumlah paket tidak valid, menggunakan nilai default untuk Scapy.")

    traffic_results = capture_and_analyze_traffic_scapy(
        target_ip=host.ip_address, 
        duration=duration, 
        interface=interface,
        packet_count=packet_count
    )

    if traffic_results.get("error"):
        current_app.logger.error(f"Error saat analisis trafik Scapy untuk {host.ip_address}: {traffic_results['error']}")
        return jsonify(traffic_results), 500 

    return jsonify(traffic_results)

