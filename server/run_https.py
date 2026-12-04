"""Start the FastAPI server strictly over HTTPS using certificates from create_tls.py."""
from pathlib import Path
import uvicorn

HERE = Path(__file__).resolve().parent
CERT = HERE / 'tls' / 'server.pem'
KEY = HERE / 'tls' / 'server.key'

if __name__ == '__main__':
    if not CERT.exists() or not KEY.exists():
        raise SystemExit(
            'Certificatele TLS lipsesc. Ruleaza intai: python create_tls.py --ip <IP_LOCAL>'
        )
    uvicorn.run(
        'main:app',
        host='0.0.0.0',
        port=8443,
        ssl_certfile=str(CERT),
        ssl_keyfile=str(KEY),
    )
