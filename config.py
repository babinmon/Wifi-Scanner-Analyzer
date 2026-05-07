import os

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', 'wifiaudit-secret-key-2024')
    DATABASE_PATH = os.path.join(os.path.dirname(__file__), 'data', 'wifi_audit.db')
    KISMET_URL = os.environ.get('KISMET_URL', 'http://localhost:2501')
    KISMET_USER = os.environ.get('KISMET_USER', 'kismet')
    KISMET_PASS = os.environ.get('KISMET_PASS', 'kismet')
    REPORT_DIR = os.path.join(os.path.dirname(__file__), 'reports')
    CAPTURE_DIR = os.path.join(os.path.dirname(__file__), 'captures')
    DEBUG = os.environ.get('DEBUG', 'true').lower() == 'true'

# Ensure directories exist
for d in [os.path.dirname(Config.DATABASE_PATH), Config.REPORT_DIR, Config.CAPTURE_DIR]:
    os.makedirs(d, exist_ok=True)
