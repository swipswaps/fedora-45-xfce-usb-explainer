# syntax=docker/dockerfile:1
# Reference: https://docs.docker.com/reference/dockerfile/
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WORKSPACE_DIR=/workspace \
    BIND_HOST=127.0.0.1 \
    PORT=8745

WORKDIR /app
COPY docker_backend_server.py /app/docker_backend_server.py
RUN chmod 0755 /app/docker_backend_server.py

EXPOSE 8745
CMD ["python3", "/app/docker_backend_server.py"]
