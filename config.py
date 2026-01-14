import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'you-will-never-guess'
    MYSQL_USER = os.environ.get('DATABASE_USER')
    MYSQL_PASSWORD = os.environ.get('DATABASE_PASSWORD')
    MYSQL_HOST = os.environ.get('DATABASE_HOST')
    MYSQL_DB = os.environ.get('DATABASE_NAME')
    
    SQLALCHEMY_DATABASE_URI = f'mysql+mysqlconnector://{MYSQL_USER}:{MYSQL_PASSWORD}@{MYSQL_HOST}/{MYSQL_DB}'
    SQLALCHEMY_TRACK_MODIFICATIONS = False