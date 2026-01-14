# File: app_folder/controllers/alert_controller.py

from flask import Blueprint, render_template, redirect, url_for, flash, request, jsonify, current_app
from flask_login import login_required, current_user
from app_folder import db
from app_folder.models.alert import Alert
from app_folder.models.host import Host # Untuk join jika perlu
from app_folder.models.user import User # Untuk join jika perlu

alert_bp = Blueprint('alert', __name__, template_folder='../templates')

@alert_bp.route('/')
@login_required
def list_alerts():
    """
    Menampilkan daftar semua peringatan dengan pagination dan filter dasar.
    """
    if current_user.role != 'super-admin': # Atau peran lain yang diizinkan melihat alert
        flash('Akses ditolak.', 'danger')
        return redirect(url_for('auth.superadmin_dashboard'))

    page = request.args.get('page', 1, type=int)
    per_page = 15

    filter_status = request.args.get('status', None)
    filter_severity = request.args.get('severity', None)

    query = Alert.query
    if filter_status and filter_status != 'semua':
        query = query.filter(Alert.status == filter_status)
    if filter_severity and filter_severity != 'semua':
        query = query.filter(Alert.severity == filter_severity)

    # Join dengan Host dan User untuk mendapatkan nama, jika perlu
    alerts_pagination = query.join(Host, Alert.host_id == Host.host_id, isouter=True)\
                             .join(User, Alert.acknowledged_by_user_id == User.user_id, isouter=True)\
                             .add_columns(Host.hostname, Host.ip_address, User.username.label("acknowledged_username"))\
                             .order_by(Alert.timestamp.desc())\
                             .paginate(page=page, per_page=per_page, error_out=False)
    
    # Untuk dropdown filter
    possible_statuses = db.session.query(Alert.status).distinct().all()
    possible_severities = db.session.query(Alert.severity).distinct().all()
    
    statuses = [s[0] for s in possible_statuses if s[0]]
    severities = [s[0] for s in possible_severities if s[0]]

    return render_template(
        'alert/list_alerts.html', 
        title="Daftar Peringatan Keamanan",
        alerts_pagination=alerts_pagination,
        statuses=statuses,
        severities=severities,
        current_filter_status=filter_status,
        current_filter_severity=filter_severity
    )

@alert_bp.route('/<int:alert_id>/update_status', methods=['POST'])
@login_required
def update_alert_status(alert_id):
    if current_user.role != 'super-admin':
        return jsonify({"success": False, "message": "Akses ditolak"}), 403

    alert = Alert.query.get_or_404(alert_id)
    new_status = request.form.get('new_status')

    if not new_status:
        return jsonify({"success": False, "message": "Status baru tidak diberikan"}), 400

    allowed_statuses = ['Baru', 'Dilihat', 'Ditangani', 'Selesai', 'Diabaikan'] # Sesuaikan
    if new_status not in allowed_statuses:
        return jsonify({"success": False, "message": "Status tidak valid"}), 400

    try:
        alert.status = new_status
        if new_status != 'Baru' and not alert.acknowledged_by_user_id: # Otomatis acknowledge jika status diubah dari 'Baru'
            alert.acknowledged_by_user_id = current_user.user_id
            alert.acknowledged_at = datetime.datetime.utcnow()
        
        db.session.commit()
        flash(f"Status peringatan ID {alert.alert_id} berhasil diubah menjadi '{new_status}'.", "success")
        return jsonify({"success": True, "message": "Status berhasil diubah.", "new_status": new_status})
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Gagal mengubah status alert ID {alert.alert_id}: {e}")
        return jsonify({"success": False, "message": f"Gagal mengubah status: {str(e)}"}), 500

# Anda bisa menambahkan route lain untuk melihat detail alert, membuat alert manual, dll.
# Contoh fungsi untuk membuat alert (bisa dipanggil dari bagian lain aplikasi Anda)
def create_new_alert(source: str, description: str, severity: str = "Medium", host_id: int = None, details: dict = None):
    """
    Fungsi helper untuk membuat entri alert baru.
    Ini tidak dipanggil via route HTTP langsung, tapi oleh logika aplikasi lain.
    """
    try:
        alert = Alert(
            source=source,
            description=description,
            severity=severity,
            host_id=host_id,
            details=details,
            status="Baru" # Status awal
        )
        db.session.add(alert)
        db.session.commit()
        current_app.logger.info(f"Alert baru dibuat: Source='{source}', Severity='{severity}', HostID='{host_id}'")
        return alert
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Gagal membuat alert baru: {e}", exc_info=True)
        return None
