from flask import Flask

from .config import Config


def create_app(config_overrides=None):
    """Build and return the Flask app (the 'application factory' pattern)."""
    app = Flask(__name__)
    app.config.from_object(Config)
    if config_overrides:
        app.config.update(config_overrides)

    from .routes import bp
    app.register_blueprint(bp)
    return app