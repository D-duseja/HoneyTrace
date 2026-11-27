import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# SSH Honeypot
SSH_HOST = "0.0.0.0"
SSH_PORT = 2222
MAX_CONNECTIONS = 10

# HTTP Honeypot
HTTP_HOST = "127.0.0.1"
HTTP_PORT = 8080

# Database
DATABASE_PATH = os.path.join(BASE_DIR, "data", "honeytrace.db")

# Logging
LOG_DIR = os.path.join(BASE_DIR, "logs")
EVENT_LOG = os.path.join(LOG_DIR, "events.jsonl")

# Application
APP_NAME = "HoneyTrace"
DEBUG = True

os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(os.path.join(BASE_DIR, "data"), exist_ok=True)