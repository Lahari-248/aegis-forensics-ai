# 1. Start with a mini Linux computer that already has Python 3.12
FROM python:3.12-slim

# 2. Keep Python logs clean and fast
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# 3. Make a folder called /app inside the box and move into it
WORKDIR /app

# 4. Install ExifTool (optional tool your app uses to inspect file metadata)
RUN apt-get update && apt-get install -y --no-install-recommends libimage-exiftool-perl \
    && rm -rf /var/lib/apt/lists/*

# 5. Copy requirements.txt and install all Python libraries + gunicorn (a production web server)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn

# 6. Copy the rest of your AegisForensics AI code into the box
COPY . .

# 7. Open door #8000 so the browser can talk to the app
EXPOSE 8000

# 8. Turn on the app using gunicorn (1 worker, 4 threads, 5-minute timeout for AI training)
CMD ["gunicorn", "--workers", "1", "--threads", "4", "--timeout", "300", "--bind", "0.0.0.0:8000", "app:app"]