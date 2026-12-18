import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path

from dotenv import load_dotenv
from flask import Flask, jsonify, request

load_dotenv()
from .config import Config
from .extensions import cors, db, jwt, migrate
from .routes.api import api
from . import models


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    if os.getenv("VERCEL"):
        log_dir = Path("/tmp/cloudguard")
    else:
        log_dir = Path(__file__).resolve().parents[2] / "logs"
    log_dir.mkdir(exist_ok=True, parents=True)
    file_handler = RotatingFileHandler(log_dir / "cloudguard.log", maxBytes=2_000_000, backupCount=3)
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))

    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    root_logger.handlers.clear()
    root_logger.addHandler(file_handler)
    root_logger.propagate = False

    app.logger.handlers.clear()
    app.logger.addHandler(file_handler)
    app.logger.setLevel(logging.INFO)
    app.logger.info("APPLICATION_START app=CloudGuard")

    db.init_app(app)
    migrate.init_app(app, db)
    jwt.init_app(app)
    cors.init_app(
        app,
        resources={r"/api/*": {"origins": "*", "allow_headers": ["Content-Type", "Authorization"], "methods": ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]}},
        supports_credentials=True,
    )

    @app.before_request
    def ensure_database_schema_compatibility():
        if db.engine.url.get_backend_name() != "sqlite":
            return
        with app.app_context():
            table_exists = db.session.execute(db.text("SELECT 1 FROM sqlite_master WHERE type='table' AND name='finding'")).fetchone()
            if not table_exists:
                return
            columns = db.session.execute(db.text("PRAGMA table_info(finding)")).fetchall()
            existing = {row[1] for row in columns}
            if "source" not in existing:
                db.session.execute(db.text("ALTER TABLE finding ADD COLUMN source VARCHAR(32) NOT NULL DEFAULT 'CLOUDGUARD_NATIVE'"))
                db.session.commit()

    @app.before_request
    def log_request_start():
        app.logger.info("API_REQUEST method=%s path=%s", request.method, request.path)

    @app.after_request
    def add_cors_headers(response):
        from flask import request as flask_request
        origin = flask_request.headers.get("Origin")
        if origin:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        return response

    app.register_blueprint(api)
    @app.get("/health")
    def health():
        app.logger.info("HEALTH_CHECK status=ok")
        return jsonify({"status": "ok"})

    @app.get("/ready")
    def ready():
        try:
            db.session.execute(db.text("SELECT 1"));
            app.logger.info("READY_CHECK status=ready")
            return jsonify({"status": "ready"})
        except Exception as exc:
            app.logger.exception("READY_CHECK status=not_ready")
            database_url = app.config.get("SQLALCHEMY_DATABASE_URI", "")
            if database_url.startswith("postgresql"):
                host = database_url.split("@", 1)[1].split("/", 1)[0] if "@" in database_url else "configured-host"
            else:
                host = "sqlite"
            detail = " ".join(str(exc).split())[:300]
            return jsonify({"status": "not_ready", "database": host, "error": type(exc).__name__, "detail": detail}), 503

    @app.errorhandler(Exception)
    def handle_exception(e):
        app.logger.exception("Unhandled exception occurred")
        return jsonify({"success": False, "data": None, "error": {"code": "INTERNAL_ERROR", "message": "An internal error occurred"}}), 500

    return app
