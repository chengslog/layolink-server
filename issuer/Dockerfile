FROM python:3.12-slim-bookworm
LABEL org.opencontainers.image.source="https://github.com/chengslog/layolink-server"
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && pip check && mkdir /state /tls && chown 1000:1000 /state /tls && chmod 700 /state /tls
COPY issue.py .
USER 1000:1000
CMD ["python","-Bu","issue.py"]
