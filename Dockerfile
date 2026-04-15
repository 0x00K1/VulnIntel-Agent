FROM python:3.11-slim

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PORT=8010 \
    METRICS_PORT=8015 \
    AGENT_KEY=test-agent-001

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    libffi-dev \
    libssl-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user for security
RUN groupadd -r vulnintel && useradd -r -g vulnintel vulnintel

# Create app directory
WORKDIR /app

# Create data directory for SQLite database and set proper ownership
RUN mkdir -p /data && chown -R vulnintel:vulnintel /data && chmod -R 755 /data

# Copy requirements first for better caching
COPY agents/vulnintel/requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY agents/vulnintel/src/ ./src/

# Set ownership of app directory
RUN chown -R vulnintel:vulnintel /app

# Switch to non-root user
USER vulnintel

# Expose ports
EXPOSE $PORT $METRICS_PORT

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:$PORT/info || exit 1

# Run the application
CMD ["python", "-m", "src.app.main"]
