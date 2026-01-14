# app_folder/controllers/group_controller.py
from flask import Blueprint, render_template, redirect, url_for, flash, request
from flask_login import login_required, current_user
from app_folder import db
from app_folder.models.host import Host
from app_folder.models.group import Group
from app_folder.forms import GroupForm, AssignHostToGroupForm

group_bp = Blueprint('group', __name__, template_folder='../templates') 


@group_bp.route('/')
@login_required
def list_groups():
    if current_user.role != 'super-admin':
        flash('Akses ditolak.', 'danger')
        return redirect(url_for('auth.superadmin_dashboard'))
    
    page = request.args.get('page', 1, type=int)
    groups_pagination = Group.query.order_by(Group.name.asc()).paginate(page=page, per_page=10)
    return render_template('group/list_groups.html', title='Manajemen Grup Host', groups_pagination=groups_pagination)

@group_bp.route('/create', methods=['GET', 'POST'])
@login_required
def create_group():
    if current_user.role != 'super-admin':
        flash('Akses ditolak.', 'danger')
        return redirect(url_for('group.list_groups'))
    
    form = GroupForm()
    if form.validate_on_submit():
        new_group = Group(
            name=form.name.data,
            description=form.description.data,
            created_by_user_id=current_user.user_id # Asumsi user_id adalah PK di model User Anda
        )
        try:
            db.session.add(new_group)
            db.session.commit()
            flash(f'Grup "{new_group.name}" berhasil dibuat.', 'success')
            return redirect(url_for('group.list_groups'))
        except Exception as e:
            db.session.rollback()
            flash(f'Gagal membuat grup: {str(e)}', 'danger')
    return render_template('group/create_edit_group.html', title='Buat Grup Baru', form=form, form_action=url_for('group.create_group'))

@group_bp.route('/<int:group_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_group(group_id):
    if current_user.role != 'super-admin':
        flash('Akses ditolak.', 'danger')
        return redirect(url_for('group.list_groups'))
        
    group = Group.query.get_or_404(group_id)
    form = GroupForm(obj=group, original_group_name=group.name) # Kirim original_group_name untuk validasi
    
    if form.validate_on_submit():
        group.name = form.name.data
        group.description = form.description.data
        try:
            db.session.commit()
            flash(f'Grup "{group.name}" berhasil diperbarui.', 'success')
            return redirect(url_for('group.view_group', group_id=group.group_id))
        except Exception as e:
            db.session.rollback()
            flash(f'Gagal memperbarui grup: {str(e)}', 'danger')
            
    return render_template('group/create_edit_group.html', title=f'Edit Grup: {group.name}', form=form, group=group, form_action=url_for('group.edit_group', group_id=group_id))

@group_bp.route('/<int:group_id>/delete', methods=['POST'])
@login_required
def delete_group(group_id):
    if current_user.role != 'super-admin':
        flash('Akses ditolak.', 'danger')
        return redirect(url_for('group.list_groups'))
        
    group = Group.query.get_or_404(group_id)
    try:
        # Hapus semua asosiasi host dari grup ini (SQLAlchemy menangani ini jika cascade diset di tabel asosiasi)
        # atau lakukan manual: group.hosts.clear() jika relasi didefinisikan memungkinkan
        # Karena kita menggunakan tabel asosiasi murni, menghapus grup dengan cascade di DB akan cukup.
        group_name = group.name
        db.session.delete(group)
        db.session.commit()
        flash(f'Grup "{group_name}" dan semua asosiasi host-nya telah dihapus.', 'success')
    except Exception as e:
        db.session.rollback()
        flash(f'Gagal menghapus grup: {str(e)}', 'danger')
    return redirect(url_for('group.list_groups'))

# --- Rute untuk Manajemen Anggota Grup ---
@group_bp.route('/<int:group_id>', methods=['GET', 'POST']) # View detail grup dan kelola anggota
@login_required
def view_group(group_id):
    if current_user.role != 'super-admin':
        flash('Akses ditolak.', 'danger')
        return redirect(url_for('auth.superadmin_dashboard'))

    group = Group.query.get_or_404(group_id)
    
    # Form untuk menambah host ke grup
    add_host_form = AssignHostToGroupForm()
    # Dapatkan semua host yang BELUM menjadi anggota grup ini
    # Ini bisa jadi query yang berat jika banyak host. Pertimbangkan pagination/search di sini.
    hosts_not_in_group = Host.query.filter(~Host.groups.any(group_id=group.group_id)).order_by(Host.hostname, Host.ip_address).all()
    add_host_form.hosts_to_add.choices = [(h.host_id, f"{h.hostname or h.ip_address} ({h.ip_address})") for h in hosts_not_in_group]

    if add_host_form.validate_on_submit() and add_host_form.submit_add_hosts.data:
        selected_host_ids = add_host_form.hosts_to_add.data
        hosts_added_count = 0
        for host_id_to_add in selected_host_ids:
            host_to_add = Host.query.get(host_id_to_add)
            if host_to_add and host_to_add not in group.hosts:
                group.hosts.append(host_to_add)
                hosts_added_count += 1
        try:
            db.session.commit()
            if hosts_added_count > 0:
                flash(f'{hosts_added_count} host berhasil ditambahkan ke grup "{group.name}".', 'success')
            else:
                flash('Tidak ada host baru yang dipilih atau ditambahkan.', 'info')
            return redirect(url_for('group.view_group', group_id=group.group_id))
        except Exception as e:
            db.session.rollback()
            flash(f'Gagal menambahkan host ke grup: {str(e)}', 'danger')

    # Dapatkan host yang SUDAH menjadi anggota grup ini (dengan pagination)
    page = request.args.get('page', 1, type=int)
    hosts_in_group_pagination = group.hosts.order_by(Host.hostname, Host.ip_address).paginate(page=page, per_page=10, error_out=False)
    
    return render_template(
        'group/view_group.html', 
        title=f'Detail Grup: {group.name}', 
        group=group, 
        hosts_in_group_pagination=hosts_in_group_pagination,
        add_host_form=add_host_form
    )

@group_bp.route('/<int:group_id>/remove_host/<int:host_id>', methods=['POST'])
@login_required
def remove_host_from_group(group_id, host_id):
    if current_user.role != 'super-admin':
        flash('Akses ditolak.', 'danger')
        return redirect(request.referrer or url_for('group.list_groups'))

    group = Group.query.get_or_404(group_id)
    host_to_remove = Host.query.get_or_404(host_id)

    if host_to_remove in group.hosts:
        try:
            group.hosts.remove(host_to_remove)
            db.session.commit()
            flash(f'Host "{host_to_remove.hostname or host_to_remove.ip_address}" berhasil dihapus dari grup "{group.name}".', 'success')
        except Exception as e:
            db.session.rollback()
            flash(f'Gagal menghapus host dari grup: {str(e)}', 'danger')
    else:
        flash('Host tidak ditemukan dalam grup ini.', 'warning')
    
    return redirect(url_for('group.view_group', group_id=group.group_id))