# app_folder/models/host_latency_log.py
from app_folder import db
import datetime

class HostLatencyLog(db.Model):
    __tablename__ = 'HostLatencyLog'

    log_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    host_id = db.Column(db.Integer, db.ForeignKey('Hosts.host_id', ondelete='CASCADE'), nullable=False)
    timestamp = db.Column(db.TIMESTAMP, nullable=False, default=datetime.datetime.utcnow)
    avg_latency_ms = db.Column(db.Numeric(10, 2), nullable=True)
    status = db.Column(db.String(20), nullable=False)

    # Relasi kembali ke Host (opsional, tapi bisa berguna)
    # host = db.relationship('Host', backref=db.backref('latency_logs', lazy='dynamic'))

    def __repr__(self):
        return f'<HostLatencyLog {self.host_id} @ {self.timestamp} - {self.avg_latency_ms}ms ({self.status})>'

    def to_dict(self):
        return {
            "timestamp": self.timestamp.isoformat() + "Z", # Format ISO untuk JS
            "avg_latency_ms": float(self.avg_latency_ms) if self.avg_latency_ms is not None else None,
            "status": self.status
        }
