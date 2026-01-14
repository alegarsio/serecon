# File: app_folder/models/open_port.py
from app_folder import db
import datetime
from .port_risk_definition import PortRiskDefinition # Impor model PortRiskDefinition

class OpenPort(db.Model):
    __tablename__ = 'OpenPorts'

    port_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    host_id = db.Column(db.Integer, db.ForeignKey('Hosts.host_id', ondelete='CASCADE'), nullable=False)
    
    port_number = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(10), nullable=False)
    service_name = db.Column(db.String(100), nullable=True)
    service_version = db.Column(db.String(100), nullable=True)
    state = db.Column(db.String(20), default='unknown', nullable=False)

    # Menggunakan TIMESTAMP dengan kesadaran zona waktu (UTC)
    first_seen = db.Column(db.TIMESTAMP(timezone=True), default=lambda: datetime.datetime.now(datetime.timezone.utc))
    last_seen = db.Column(db.TIMESTAMP(timezone=True), default=lambda: datetime.datetime.now(datetime.timezone.utc), onupdate=lambda: datetime.datetime.now(datetime.timezone.utc))

    risk_definition = db.relationship(
        "PortRiskDefinition",
        # Menggunakan lambda untuk primaryjoin
        primaryjoin=lambda: db.and_(
            OpenPort.port_number == PortRiskDefinition.port_number,
            OpenPort.protocol == PortRiskDefinition.protocol 
            # Pastikan tipe data kolom protocol sama di kedua tabel, atau gunakan cast jika perlu
            # Contoh dengan cast: OpenPort.protocol == PortRiskDefinition.protocol.cast(db.String)
        ),
        foreign_keys="[OpenPort.port_number, OpenPort.protocol]", 
        remote_side="[PortRiskDefinition.port_number, PortRiskDefinition.protocol]",
        uselist=False, 
        lazy='joined' 
    )

    __table_args__ = (db.UniqueConstraint('host_id', 'port_number', 'protocol', name='uq_host_port_protocol_openport_db'),)

    def __repr__(self):
        return f'<OpenPort HostID:{self.host_id} - {self.port_number}/{self.protocol} ({self.state})>'

    def to_dict(self):
        return {
            "port_id": self.port_id,
            "host_id": self.host_id,
            "port_number": self.port_number,
            "protocol": self.protocol.lower() if self.protocol else None,
            "service_name": self.service_name or 'unknown',
            "service_version": self.service_version or '',
            "state": self.state.lower() if self.state else 'unknown',
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "risk_info": self.risk_definition.to_dict() if self.risk_definition else None
        }
