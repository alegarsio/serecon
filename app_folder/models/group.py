# app_folder/models/group.py
from app_folder import db
import datetime
from sqlalchemy.orm import relationship 

host_groups_table = db.Table('Host_Groups',
    db.Column('host_id', db.Integer, db.ForeignKey('Hosts.host_id', ondelete='CASCADE'), primary_key=True),
    db.Column('group_id', db.Integer, db.ForeignKey('Groups.group_id', ondelete='CASCADE'), primary_key=True),
    db.Column('assigned_at', db.TIMESTAMP, default=datetime.datetime.utcnow)
)

class Group(db.Model):
    __tablename__ = 'Groups'

    group_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    description = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.TIMESTAMP, default=datetime.datetime.utcnow)
    updated_at = db.Column(db.TIMESTAMP, default=datetime.datetime.utcnow, onupdate=datetime.datetime.utcnow)

    created_by_user_id = db.Column(db.Integer, db.ForeignKey('Users.user_id'), nullable=True)

    def __repr__(self):
        return f'<Group {self.name}>'