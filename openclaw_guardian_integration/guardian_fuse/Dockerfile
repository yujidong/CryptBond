FROM python:3.10-slim

# Install FUSE dependencies
RUN apt-get update && apt-get install -y \
    fuse \
    libfuse-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy guardian package (proper Python package with __init__.py)
COPY guardian_package/ /app/guardian_package/

# Copy FUSE test script
COPY fuse_benchmark.py /app/fuse_benchmark.py

# Install Python dependencies
RUN pip install --no-cache-dir fusepy

# Create test data directories
RUN mkdir -p /real-data/testdir && \
    echo "Hello World" > /real-data/testdir/file1.txt && \
    echo "Secret data" > /real-data/testdir/secret.txt && \
    echo "Config content" > /real-data/testdir/config.json && \
    mkdir -p /mnt/guardian && \
    mkdir -p /app/results

# Run the FUSE benchmark
CMD ["python3", "/app/fuse_benchmark.py"]
