FROM python:3.12-slim

LABEL org.opencontainers.image.title="Sourceline SAST" \
      org.opencontainers.image.description="Static taint tracking for Python web applications" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /opt/sourceline
COPY pyproject.toml README.md LICENSE ./
COPY sourceline_sast ./sourceline_sast
RUN pip install --no-cache-dir . && useradd --create-home sourceline

USER sourceline
WORKDIR /scan
ENTRYPOINT ["sourceline"]
CMD ["--help"]
