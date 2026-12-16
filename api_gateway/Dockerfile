FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir flask pyjwt requests cryptography gunicorn
COPY app.py .
EXPOSE 8003
CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:8003 --workers 2 --certfile=${TLS_CERTFILE:-/app/certs/server.crt} --keyfile=${TLS_KEYFILE:-/app/certs/server.key} app:app"]
