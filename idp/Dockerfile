FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir flask pyjwt pyotp cryptography gunicorn
COPY app.py .
COPY keys ./keys
EXPOSE 8000
CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:8000 --workers 2 --certfile=${TLS_CERTFILE:-/app/certs/server.crt} --keyfile=${TLS_KEYFILE:-/app/certs/server.key} app:app"]
