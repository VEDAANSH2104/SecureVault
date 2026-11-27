"""Application entry point for SecureVault."""

import os
from dotenv import load_dotenv
from app import create_app

load_dotenv()

config_name = os.environ.get("FLASK_ENV", "development").strip().lower()
app = create_app(config_name if config_name in {"development", "production"} else "development")

if __name__ == "__main__":
    app.run(
        host=os.environ.get("FLASK_HOST", "127.0.0.1"),
        port=int(os.environ.get("FLASK_PORT", "5000")),
        debug=app.config.get("DEBUG", False),
    )
