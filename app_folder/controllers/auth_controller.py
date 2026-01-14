from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_user, logout_user, current_user, login_required
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Length
from app_folder.models.user import User
from app_folder import db 
from werkzeug.security import check_password_hash 
import datetime
from app_folder.models.host import Host 

auth_bp = Blueprint('auth', __name__)

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired(), Length(min=4, max=50)])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        if current_user.role == 'super-admin':
            return redirect(url_for('auth.superadmin_dashboard')) # Nanti kita buat route ini
        return redirect(url_for('auth.some_other_page_for_viewers')) # Jika ada halaman untuk viewer

    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user and user.check_password(form.password.data):
            if user.role == 'super-admin':
                login_user(user)
                
                user.last_login = datetime.datetime.utcnow() # atau datetime.now(timezone.utc) di Python 3.11+
               
                try:
                    db.session.commit()
                except Exception as e:
                    db.session.rollback()
                    flash(f'Terjadi masalah saat update data login: {e}', 'danger')

                flash('Login berhasil sebagai Super Admin!', 'success')
                next_page = request.args.get('next')
                return redirect(next_page) if next_page else redirect(url_for('auth.superadmin_dashboard'))
            else:
                flash('Anda tidak memiliki hak akses Super Admin.', 'warning')
        else:
            flash('Login gagal. Periksa username dan password Anda.', 'danger')
    return render_template('login.html', title='Super Admin Login', form=form)

@auth_bp.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Anda telah logout.', 'info')
    return redirect(url_for('auth.login'))

# Halaman dashboard sederhana untuk Super Admin (sementara)
@auth_bp.route('/superadmin/dashboard')
@login_required
def superadmin_dashboard():
    if current_user.role != 'super-admin':
        flash('Akses ditolak. Hanya untuk Super Admin.', 'danger')
        return redirect(url_for('auth.login'))

    try:
        host_count = Host.query.count()
    except Exception as e:
        host_count = "N/A" # Beri nilai default jika ada error
        print(f"Error counting hosts: {e}")
        # flash("Tidak dapat mengambil jumlah host.", "warning") # Opsional: flash message

    # Variabel lain untuk dashboard (contoh)
    active_alerts_count = "N/A" # Ganti dengan query sebenarnya nanti
    running_scans_count = "N/A" # Ganti dengan query sebenarnya nanti

    current_time = datetime.datetime.now() # <-- DAPATKAN WAKTU SAAT INI

    return render_template(
        'superadmin_dashboard.html', 
        title='Super Admin Dashboard',
        host_count=host_count,
        active_alerts_count=active_alerts_count,
        running_scans_count=running_scans_count,
        current_timestamp=current_time # <-- KIRIM WAKTU KE TEMPLATE
    )
# Contoh halaman untuk viewer (jika diperlukan)
@auth_bp.route('/viewerpage')
@login_required
def some_other_page_for_viewers():
    if current_user.role != 'viewer':
        # Mungkin redirect ke dashboard yang sesuai atau halaman login
        flash('Akses khusus viewer.', 'warning')
        return redirect(url_for('auth.login'))
    return "<h1>Halaman untuk Viewer</h1>"