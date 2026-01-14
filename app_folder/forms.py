from flask_wtf import FlaskForm
from wtforms import StringField, SubmitField, SelectMultipleField, TextAreaField,SelectField
from wtforms.validators import DataRequired, IPAddress, Optional, Regexp, ValidationError, Length
from app_folder.models.host import Host 
from app_folder.models.group import Group


class AddHostForm(FlaskForm):

    ip_address = StringField('Alamat IP atau Hostname', 
                             validators=[DataRequired(message="Alamat IP atau Hostname wajib diisi.")]) 
    hostname = StringField('Hostname', validators=[Optional()])
    mac_address = StringField('Alamat MAC', 
                              validators=[Optional(), 
                                Regexp(r'^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$', 
                                                 message="Format alamat MAC tidak valid (contoh: 00:1A:2B:3C:4D:5E).")])
    tipe = SelectField('Tipe Host', 
                       choices=[('public', 'Public'), ('local', 'Local')], 
                       default='public',
                       validators=[DataRequired(message="Tipe host wajib dipilih.")])
    
    submit = SubmitField('Tambah Host')

    def validate_ip_address(self, ip_address):
        host = Host.query.filter_by(ip_address=ip_address.data).first()
        if host:
            raise ValidationError('Alamat IP ini sudah terdaftar. Gunakan alamat IP lain.')

    def validate_mac_address(self, mac_address):
        if mac_address.data: # Hanya validasi jika ada data
            host = Host.query.filter_by(mac_address=mac_address.data.upper()).first() # Simpan MAC dalam format standar jika perlu
            if host:
                raise ValidationError('Alamat MAC ini sudah terdaftar. Gunakan alamat MAC lain.')
            
class GroupForm(FlaskForm):
    name = StringField('Nama Grup', 
                       validators=[DataRequired(message="Nama grup wajib diisi."), 
                                   Length(min=3, max=100)])
    description = TextAreaField('Deskripsi', 
                                validators=[Optional(), Length(max=500)])
    submit = SubmitField('Simpan Grup')

    # Untuk validasi nama grup unik saat membuat atau mengedit
    def __init__(self, original_group_name=None, *args, **kwargs):
        super(GroupForm, self).__init__(*args, **kwargs)
        self.original_group_name = original_group_name

    def validate_name(self, name):
        if name.data != self.original_group_name: # Hanya cek jika nama berubah atau grup baru
            group = Group.query.filter_by(name=name.data).first()
            if group:
                raise ValidationError('Nama grup ini sudah digunakan. Pilih nama lain.')

class AssignHostToGroupForm(FlaskForm):
    hosts_to_add = SelectMultipleField('Pilih Host untuk Ditambahkan', coerce=int, validators=[Optional()])
    submit_add_hosts = SubmitField('Tambahkan Host Terpilih')
