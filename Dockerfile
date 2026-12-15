# One image for every AI-SEMES role (verifier, validator, agent, enroller).
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml README.md ./
COPY aisemes ./aisemes
RUN pip install --no-cache-dir ".[postgres]" && useradd -r -u 10001 aisemes
# The measured software of a simulated IoT node: the official Alpine 3.21 minirootfs.
COPY data/artefacts/alpine-rootfs /srv/node
COPY docker/services.yaml docker/enrol.sh /app/
ENTRYPOINT ["aisemes"]
