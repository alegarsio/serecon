# app_folder/models/status_snapshot.py
from app_folder import db
import datetime

class HostStatusSnapshot(db.Model):
    __tablename__ = 'HostStatusSnapshots'

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    timestamp = db.Column(db.TIMESTAMP, nullable=False, default=datetime.datetime.utcnow) 
    up_count = db.Column(db.Integer, nullable=False, default=0)
    down_count = db.Column(db.Integer, nullable=False, default=0)
    unknown_count = db.Column(db.Integer, nullable=False, default=0) 

    def __repr__(self):
        return f'<HostStatusSnapshot @ {self.timestamp}: UP={self.up_count}, DOWN={self.down_count}>'