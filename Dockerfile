FROM python:3.11-slim

# Labels for container
LABEL maintainer="PathShield Team <team@pathshield.io>"
LABEL description="AWS Cloud Privilege Escalation Attack Path Scanner"

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY pyproject.toml .
COPY pathshield/ ./pathshield/

# Create non-root user for security
RUN useradd --create-home --shell /bin/bash appuser && \
    chown -R appuser:appuser /app
USER appuser

# Set entrypoint
ENTRYPOINT ["python", "-m", "pathshield"]

# Default command
CMD ["--help"]

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import pathshield; print('PathShield is running')"]

