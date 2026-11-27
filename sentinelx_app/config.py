import os
from dotenv import load_dotenv

# Load environment variables from .env file
base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
env_path = os.path.join(base_dir, '.env')
load_dotenv(env_path)

class Config:
    SECRET_KEY = os.getenv('SECRET_KEY', 'sentinelx_default_dev_key_8899')
    BASE_DIR = base_dir
    DATA_DIR = os.path.join(base_dir, 'data')
    DATABASE_PATH = os.path.join(base_dir, os.getenv('DATABASE_PATH', 'data/sentinelx.db'))
    
    # Parse log file paths
    raw_logs = os.getenv('LOG_FILES', '/var/log/auth.log,data/test_auth.log')
    LOG_FILES = [f.strip() for f in raw_logs.split(',') if f.strip()]
    
    # Threat Intelligence API Keys
    ABUSEIPDB_API_KEY = os.getenv('ABUSEIPDB_API_KEY', '')
    VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY', '')
    
    # Admin Credentials
    ADMIN_USERNAME = os.getenv('ADMIN_USERNAME', 'admin')
    ADMIN_PASSWORD = os.getenv('ADMIN_PASSWORD', 'sentinelx123')
       
    # Agent Authentication
    AGENT_TOKEN = os.getenv('SENTINELX_AGENT_TOKEN', '')
