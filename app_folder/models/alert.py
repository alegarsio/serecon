from app_folder import db
import datetime

class Alert(db.Model):
    __tablename__ = 'Alerts'

    alert_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    host_id = db.Column(db.Integer, db.ForeignKey('Hosts.host_id', ondelete='SET NULL'), nullable=True)
    timestamp = db.Column(db.TIMESTAMP, nullable=False, default=datetime.datetime.utcnow)
    severity = db.Column(db.String(20), nullable=False, default='Medium')
    source = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), nullable=False, default='Baru')
    acknowledged_by_user_id = db.Column(db.Integer, db.ForeignKey('Users.user_id', ondelete='SET NULL'), nullable=True)
    acknowledged_at = db.Column(db.TIMESTAMP, nullable=True)
    details = db.Column(db.JSON, nullable=True)
    
    host = db.relationship('Host', backref=db.backref('alerts', lazy='dynamic'))
    acknowledged_by = db.relationship('User', backref=db.backref('acknowledged_alerts', lazy='select'))

    def __repr__(self):
        return f'<Alert {self.alert_id} - {self.severity} - {self.source}>'

    def to_dict(self):
        return {
            "alert_id": self.alert_id,
            "host_id": self.host_id,
            "host_ip": self.host.ip_address if self.host else None, # Contoh menyertakan IP host
            "host_hostname": self.host.hostname if self.host else None,
            "timestamp": self.timestamp.isoformat() + "Z" if self.timestamp else None,
            "severity": self.severity,
            "source": self.source,
            "description": self.description,
            "status": self.status,
            "acknowledged_by_username": self.acknowledged_by.username if self.acknowledged_by else None,
            "acknowledged_at": self.acknowledged_at.isoformat() + "Z" if self.acknowledged_at else None,
            "details": self.details
        }
