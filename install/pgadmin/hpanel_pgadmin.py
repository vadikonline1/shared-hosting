"""pgAdmin 4 behind hpanel (gunicorn entry point, hpanel-pgadmin.service).

Only the panel can open the socket this listens on. For every request it has
already checked that the logged-in panel user may reach the database, and it
says which one in the headers:

    X-HPanel-DB    database name; also the pgAdmin account's name
    X-HPanel-User  PostgreSQL role to connect as
    X-HPanel-Pass  that role's password
    X-HPanel-Idle  "1" when the request does not show someone is working

Each database has its own pgAdmin account, with one server that connects to
that database. A session of one account is refused for another database.

With HPANEL_PGADMIN_FULL=<directory> this is a temporary instance with all tools
(hpanel-pgadmin-full@.service): it serves the first database it is asked for
and no other.
"""
import os
import secrets
import signal
import sys
import tempfile
import threading
import time

ROOT = os.environ["HPANEL_PGADMIN_ROOT"]      # .../site-packages/pgadmin4
PG_HOST = os.environ.get("HPANEL_PG_HOST", "/var/run/postgresql")
PG_PORT = int(os.environ.get("HPANEL_PG_PORT", "5432"))
FULL = os.environ.get("HPANEL_PGADMIN_FULL", "")
IDLE = 0 if FULL else int(os.environ.get("HPANEL_PGADMIN_IDLE", "1200"))  # seconds, 0 = never stop

if FULL:  # it starts empty; the account it asks for cannot log in
    os.makedirs(FULL, mode=0o700, exist_ok=True)
    os.environ["PGADMIN_SETUP_EMAIL"] = "setup@hpanel.local"
    os.environ["PGADMIN_SETUP_PASSWORD"] = secrets.token_hex(24)

sys.path.insert(0, ROOT)
import builtins  # noqa: E402

builtins.SERVER_MODE = True
import config  # noqa: E402
from pgAdmin4 import app  # noqa: E402
from pgadmin import socketio as sio  # noqa: E402
from flask import request, session  # noqa: E402
from flask_login import current_user  # noqa: E402
from flask_security import logout_user  # noqa: E402
from pgadmin.model import Role, Server, ServerGroup, User, db  # noqa: E402
from pgadmin.utils.constants import WEBSERVER  # noqa: E402
from pgadmin.utils.paths import get_storage_directory  # noqa: E402

# What an account may use. Left out: registering other servers, and the tools
# that run psql or pg_restore as pgAdmin's own user (a file made for psql can
# run shell commands, and that user holds every database's password).
PERMISSIONS = ["tools_query_tool", "tools_search_objects", "tools_schema_diff",
               "tools_grant_wizard", "tools_erd_tool", "storage_remove_folder"]
if FULL:
    PERMISSIONS += ["tools_backup", "tools_restore", "tools_import_export_data",
                    "tools_maintenance", "tools_psql_tool", "storage_add_folder"]

_lock = threading.Lock()
_known = {}
_only = None
_last = time.monotonic()


def _setup_role():
    role = Role.query.filter_by(name="User").first()
    if role and sorted(role.permissions or []) != sorted(PERMISSIONS):
        role.permissions = PERMISSIONS
        db.session.commit()
    return role


def _write_passfile(user, role, password):
    path = os.path.join(get_storage_directory(user), ".pgpass")
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path))  # 0600
    with os.fdopen(fd, "w") as f:
        f.write("*:*:*:%s:%s\n" % (role, password))
    os.replace(tmp, path)


def _ensure(name, role, password):
    """Create or refresh the pgAdmin account and server of a database."""
    with _lock:
        if _known.get(name) == (role, password):
            return
        user = User.query.filter_by(username=name).first()
        if user is None:
            user = User(username=name, email=None, active=True, auth_source=WEBSERVER,
                        roles=[_setup_role()])
            db.session.add(user)
            db.session.commit()
        group = ServerGroup.query.filter_by(user_id=user.id).order_by(ServerGroup.id).first()
        if group is None:
            group = ServerGroup(user_id=user.id, name="hpanel")
            db.session.add(group)
            db.session.commit()
        servers = Server.query.filter_by(user_id=user.id).order_by(Server.id).all()
        srv = servers[0] if servers else Server(user_id=user.id)
        for other in servers[1:]:
            db.session.delete(other)
        srv.servergroup_id = group.id
        srv.name = name
        srv.host, srv.port = PG_HOST, PG_PORT
        srv.maintenance_db, srv.username = name, role
        srv.db_res, srv.db_res_type = name, "databases"
        srv.save_password = srv.use_ssh_tunnel = srv.tunnel_authentication = 0
        srv.tunnel_prompt_password = 0
        srv.password = None
        srv.shared = False
        srv.connection_params = {"sslmode": "disable", "connect_timeout": 10, "passfile": "/.pgpass"}
        db.session.add(srv)
        db.session.commit()
        _write_passfile(user, role, password)
        _known[name] = (role, password)


@app.before_request
def _same_account():
    """The session cookie must belong to the database of this request."""
    name = request.environ.get("REMOTE_USER")
    if current_user.is_authenticated and current_user.username != name:
        logout_user()
        session.clear()
        return "sesiune pentru altă bază de date", 403
    return None


# First, before pgAdmin's own check logs the request in.
_funcs = app.before_request_funcs[None]
_funcs.insert(0, _funcs.pop())

with app.app_context():
    _setup_role()

if FULL:
    # PSQL: by default each key gets its own thread and fast typing arrives
    # out of order.
    sio.server.async_handlers = False


def application(environ, start_response):
    global _last, _only
    name = environ.pop("HTTP_X_HPANEL_DB", "")
    role = environ.pop("HTTP_X_HPANEL_USER", "")
    password = environ.pop("HTTP_X_HPANEL_PASS", "")
    if environ.pop("HTTP_X_HPANEL_IDLE", "") != "1":
        _last = time.monotonic()
    if not (name and role and password):
        start_response("403 Forbidden", [("Content-Type", "text/plain")])
        return [b"forbidden"]
    if FULL:
        with _lock:
            _only = _only or name
        if name != _only:
            start_response("403 Forbidden", [("Content-Type", "text/plain")])
            return [b"forbidden"]
    with app.app_context():
        _ensure(name, role, password)
    environ["REMOTE_USER"] = name
    return app(environ, start_response)


def _stop_when_idle():
    # The socket unit stays: the next request starts the service again.
    while True:
        time.sleep(min(30, max(1, IDLE // 4)))
        if time.monotonic() - _last > IDLE:
            os.kill(os.getppid(), signal.SIGTERM)
            return


def _stop_after(seconds):
    time.sleep(seconds)  # before systemd has to (RuntimeMaxSec), which logs a failure
    os.kill(os.getppid(), signal.SIGTERM)


if FULL:
    threading.Thread(target=_stop_after, args=(615,), daemon=True).start()
if IDLE > 0 and os.environ.get("HPANEL_PGADMIN_SETUP") != "1":
    threading.Thread(target=_stop_when_idle, daemon=True).start()
