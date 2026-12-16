FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir flask requests pyjwt cryptography gunicorn
COPY app.py .
EXPOSE 8002
CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:8002 --workers 2 --certfile=${TLS_CERTFILE:-/app/certs/server.crt} --keyfile=${TLS_KEYFILE:-/app/certs/server.key} app:app"]
