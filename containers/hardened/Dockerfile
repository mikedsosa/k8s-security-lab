# Hardened "after" state. Digests are PLACEHOLDERS; pin your real base image digest.
FROM registry.example.internal/lab/python-build@sha256:0000000000000000000000000000000000000000000000000000000000000000 AS build
WORKDIR /src
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt
COPY app/ ./app/

FROM registry.example.internal/lab/python-runtime@sha256:0000000000000000000000000000000000000000000000000000000000000000
COPY --from=build /install /usr/local
COPY --from=build /src/app /app
WORKDIR /app
# Numeric UID so runAsNonRoot can be verified by the kubelet.
USER 10001:10001
ENTRYPOINT ["python", "main.py"]
