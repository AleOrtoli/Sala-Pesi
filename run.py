from gymapp import create_app
from mtls import server_context
from security import HiddenVersionRequestHandler

app = create_app()  # per gunicorn: gunicorn -b 127.0.0.1:5000 --certfile certs/flask-fullchain.crt --keyfile keys/flask.key --ca-certs certs/ca-chain.crt --cert-reqs 2 run:app

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        ssl_context=server_context(),  # mTLS: solo Apache (certificato client) puo' parlare con Flask
        request_handler=HiddenVersionRequestHandler,
    )