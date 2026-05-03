FROM python:3.11-slim

WORKDIR /app

# Install dependencies required for presidio/spacy
RUN apt-get update && apt-get install -y build-essential && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .

# Install python dependencies and download the spaCy model required by presidio
RUN pip install --no-cache-dir -r requirements.txt && \
    python -m spacy download en_core_web_lg

COPY . .

# Default command
CMD ["python", "main.py"]
