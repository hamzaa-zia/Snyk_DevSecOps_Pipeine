import os

from flask import Flask, jsonify

from commerce.db import close_db, init_db
from commerce.payments import simulate_payment
from commerce.routes import commerce


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        DATABASE=os.path.join(app.instance_path, "commerce.sqlite3"),
        TOKEN_TTL_SECONDS=3600,
    )
    if test_config:
        app.config.update(test_config)

    os.makedirs(app.instance_path, exist_ok=True)
    app.register_blueprint(commerce)
    app.extensions["payment_simulator"] = simulate_payment
    app.teardown_appcontext(close_db)
    init_db(app)

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.errorhandler(404)
    def not_found(_error):
        return jsonify(error={"code": "not_found", "message": "Resource not found"}), 404

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
