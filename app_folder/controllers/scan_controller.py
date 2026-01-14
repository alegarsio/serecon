# File: app_folder/controllers/scan_controller.py

from flask import Blueprint, render_template, redirect, url_for, flash, jsonify, current_app
from flask_login import login_required, current_user
from app_folder import db
from app_folder.models.host import Host
from app_folder.models.open_port import OpenPort
from sqlalchemy import func, case 

scan_bp = Blueprint('scan', __name__, template_folder='../templates')

@scan_bp.route('/')
@login_required
def scan_dashboard():
    """
    Halaman utama untuk fitur Pemindaian.
    Menampilkan ringkasan status port UP/DOWN semua host, data diambil di sini (server-side).
    """
    current_app.logger.info(f"User {current_user.username} mengakses scan_dashboard.")
    if current_user.role != 'super-admin':
        flash('Akses ditolak. Fitur ini hanya untuk Super Admin.', 'danger')
        return redirect(url_for('auth.superadmin_dashboard'))
    
    hosts_summary_data = []
    try:
        # Query untuk mengambil ringkasan status host dan jumlah port open/closed
        results = db.session.query(
            Host.host_id,
            Host.ip_address,
            Host.hostname,
            Host.status.label("host_status"),
            func.sum(case((OpenPort.state == 'open', 1), else_=0)).label("open_ports_count"),
            func.sum(case((OpenPort.state == 'closed', 1), else_=0)).label("closed_ports_count")
        ).outerjoin(OpenPort, Host.host_id == OpenPort.host_id) \
         .group_by(Host.host_id, Host.ip_address, Host.hostname, Host.status) \
         .order_by(Host.ip_address.asc()) \
         .all()

        if results:
            for host_data in results:
                hosts_summary_data.append({
                    "host_id": host_data.host_id,
                    "ip_address": host_data.ip_address,
                    "hostname": host_data.hostname or host_data.ip_address,
                    "host_status": host_data.host_status,
                    "open_ports_count": host_data.open_ports_count or 0,
                    "closed_ports_count": host_data.closed_ports_count or 0,
                })
        current_app.logger.info(f"Mengirim {len(hosts_summary_data)} entri host summary ke template scan_dashboard.")
    except Exception as e:
        current_app.logger.error(f"Error saat mengambil data untuk scan_dashboard: {str(e)}")
        flash("Gagal memuat data ringkasan perangkat.", "danger")
        # hosts_summary_data akan tetap list kosong

    return render_template(
        'scan/scan_dashboard.html', 
        title="Dasbor Pemindaian - Status Port Host",
        hosts_summary_data=hosts_summary_data # Kirim data langsung ke template
    )


# API endpoint 'scan.api_host_port_summary_simple' bisa DIHAPUS atau DIKOMENTARI
# jika tidak lagi digunakan oleh JavaScript atau bagian lain.
# @scan_bp.route('/api/host_port_summary_simple')
# @login_required
# def api_host_port_summary_simple():
#     # ... (kode API lama) ...
#     pass

# API lain yang mungkin ada untuk fitur lain (latency, traffic, traceroute)
# bisa tetap ada jika Anda berencana mengembangkannya nanti dengan panggilan JS.
# Untuk saat ini, kita fokus pada penyederhanaan tampilan port.
