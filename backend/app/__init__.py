import logging
from dotenv import load_dotenv
from flask import Flask, jsonify
load_dotenv()
from .config import Config
from .extensions import cors, db, jwt, migrate
from .routes.api import api
from . import models


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    db.init_app(app); migrate.init_app(app, db); jwt.init_app(app); cors.init_app(app, resources={r"/api/*": {"origins": "*"}})
    app.register_blueprint(api)
    @app.get("/health")
    def health(): return jsonify({"status": "ok"})
    @app.get("/ready")
    def ready():
        try: db.session.execute(db.text("SELECT 1")); return jsonify({"status": "ready"})
        except Exception: return jsonify({"status": "not_ready"}), 503
    return app
