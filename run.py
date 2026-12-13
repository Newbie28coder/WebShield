from app import create_app

app = create_app()

if __name__ == "__main__":
    # debug stays off: Flask's debug mode exposes a code console, which a
    # security tool must not do.
    app.run(host="127.0.0.1", port=5000, debug=False)