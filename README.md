# WebShield

A defensive web security configuration checker. It inspects HTTP security
headers, TLS and certificates, and cookie flags, then reports findings by severity.

Use it only on your own demo target, localhost, or a site you have
explicit permission to test. It never exploits anything.

## Run the demo target
    python -m venv .venv
    pip install -r requirements.txt
    python demo_target/app.py