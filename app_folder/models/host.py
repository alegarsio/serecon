
from app_folder import db
import datetime
from sqlalchemy.orm import relationship # Pastikan relationship diimpor
from .group import host_groups_table 
class Host(db.Model):
    __tablename__ = 'Hosts'

    host_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False)
    mac_address = db.Column(db.String(17), unique=True, nullable=True)
    hostname = db.Column(db.String(255), nullable=True)
    operating_system = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(20), nullable=False, default='unknown')

    latitude = db.Column(db.Numeric(10, 7), nullable=True) 
    longitude = db.Column(db.Numeric(10, 7), nullable=True)
    tipe = db.Column(db.String(20), nullable=True, default='public') 

    discovered_at = db.Column(db.TIMESTAMP, nullable=False, default=datetime.datetime.utcnow)
    last_scanned_at = db.Column(db.TIMESTAMP, nullable=True)
    updated_at = db.Column(db.TIMESTAMP, nullable=False, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)
    open_ports = db.relationship('OpenPort', backref='host', lazy='dynamic', cascade="all, delete-orphan")
    latency_logs = db.relationship('HostLatencyLog', backref='host', lazy='dynamic', cascade="all, delete-orphan")
    
    def __repr__(self):
        return f'<Host {self.ip_address} - {self.hostname or "N/A"}>'

    def to_dict_for_map(self): 
        return {
            "id": self.host_id,
            "ip_address": self.ip_address,
            "hostname": self.hostname or "N/A",
            "status": self.status,
            "latitude": float(self.latitude) if self.latitude is not None else None,
            "longitude": float(self.longitude) if self.longitude is not None else None,
            "os": self.operating_system or "Unknown",
            "tipe": self.tipe or "public"
        }