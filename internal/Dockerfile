# Internal-only SSRF target. No published port in docker-compose.yml: it is only
# reachable from other containers on the lab's internal Docker network.
FROM python:3.11-slim
WORKDIR /app
COPY internal/service.py .
RUN useradd -m svc
USER svc
EXPOSE 9100
CMD ["python3", "service.py", "0.0.0.0"]
