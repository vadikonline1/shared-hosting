# hpanel: pgAdmin 4 settings, copied by install/pgadmin/setup-pgadmin.sh.
import logging
import os

# Set for the temporary instance of one database (hpanel-pgadmin-full@.service).
FULL = os.environ.get("HPANEL_PGADMIN_FULL", "")

DATA_DIR = FULL or os.environ.get("HPANEL_PGADMIN_DATA", "/var/lib/hppgadmin")
SQLITE_PATH = os.path.join(DATA_DIR, "pgadmin4.db")
SESSION_DB_PATH = os.path.join(DATA_DIR, "sessions")
STORAGE_DIR = os.path.join(DATA_DIR, "storage")
LOG_FILE = os.path.join(DATA_DIR, "pgadmin4.log")
LOG_ROTATION_MAX_LOG_FILES = 3
CONSOLE_LOG_LEVEL = FILE_LOG_LEVEL = logging.WARNING

# The panel logs people in: see hpanel_pgadmin.py. REMOTE_USER is set there
# and a request header cannot set it.
SERVER_MODE = True
AUTHENTICATION_SOURCES = ["webserver"]
WEBSERVER_AUTO_CREATE_USER = False
MASTER_PASSWORD_REQUIRED = False
ALLOW_SAVE_PASSWORD = False
MFA_ENABLED = False
SESSION_COOKIE_SECURE = True
PROXY_X_HOST_COUNT = 0

# No shell, no programs of the server, no network.
ENABLE_PSQL = bool(FULL)
if FULL:
    _bin = os.environ.get("HPANEL_PG_BIN", "/usr/bin")
    FIXED_BINARY_PATHS = {"pg": _bin}
    FIXED_BINARY_PATHS.update(("pg-%d" % v, _bin) for v in range(13, 25))
ENABLE_BINARY_PATH_BROWSING = False
ENABLE_SERVER_PASS_EXEC_CMD = False
SUPPORT_SSH_TUNNEL = False
AUTO_DISCOVER_SERVERS = False
UPGRADE_CHECK_ENABLED = False
SHOW_GRAVATAR_IMAGE = False
LLM_ENABLED = False
MAIL_SERVER = ""
