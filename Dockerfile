# Build from the repo root:  docker build -t phishing-detector .
# Use official Python 3.12 slim image for smaller size
FROM python:3.12-slim

# Set working directory inside container
WORKDIR /app

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CUDA_VISIBLE_DEVICES="" \
    PORT=8000

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better Docker layer caching
COPY phishing-detector/backend/requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy the backend application and the ML models and scripts
COPY phishing-detector/backend/ ./backend/
COPY phishing-detector/ml/ ./ml/
COPY LICENSE THIRD_PARTY_NOTICES.md ./

# Run as an unprivileged user
RUN useradd --system --no-create-home appuser
USER appuser

# Expose the FastAPI port
EXPOSE 8000

# Health check — verifies the API is running
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:8000/ || exit 1

# Run the FastAPI application. main.py imports its siblings (schemas, model)
# as top-level modules, so the backend directory is the app dir.
CMD ["uvicorn", "main:app", "--app-dir", "backend", "--host", "0.0.0.0", "--port", "8000"]
