# INTENTIONALLY INSECURE - lab "before" state.
FROM python:latest
ARG API_TOKEN=REPLACE_ME_NOT_A_REAL_VALUE
ADD https://example.com/tools/agent.tar.gz /opt/agent/
COPY app/ /app/
WORKDIR /app
CMD ["python", "main.py"]
