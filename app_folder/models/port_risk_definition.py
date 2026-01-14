from app_folder import db

class PortRiskDefinition(db.Model):
    __tablename__ = 'PortRiskDefinitions'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    port_number = db.Column(db.Integer, nullable=False)
    protocol = db.Column(db.String(10), nullable=False, default='tcp')
    service_name_common = db.Column(db.String(100), nullable=True)
    risk_level = db.Column(db.String(20), nullable=False) 
    description = db.Column(db.Text, nullable=True)
    recommendation = db.Column(db.Text, nullable=True)

    __table_args__ = (db.UniqueConstraint('port_number', 'protocol', name='uq_port_protocol_db_def'),)

    def __repr__(self):
        return f'<PortRiskDefinition {self.port_number}/{self.protocol} - {self.risk_level}>'

    def to_dict(self):
        return {
            "port_number": self.port_number,
            "protocol": self.protocol,
            "service_name_common": self.service_name_common,
            "risk_level": self.risk_level,
            "description": self.description,
            "recommendation": self.recommendation
        }
