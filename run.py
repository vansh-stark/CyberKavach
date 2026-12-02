import os
from pathlib import Path
from backend import create_app

default_model = Path(__file__).resolve().parent / "models" / "rf-v1"
config = {}
if not os.environ.get("CYBERKAVACH_MODEL_DIR") and (default_model / "manifest.json").exists():
    config["MODEL_DIR"] = str(default_model)
app = create_app(config)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
