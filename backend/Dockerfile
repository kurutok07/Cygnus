FROM python:3.12-slim
WORKDIR /app
# Not renamed: offline/Dockerfile.api builds FROM siaga-base-api:p5,
# which already exists in the air-gapped host's image store and has
# only this user. The uid is what the audit volume is owned by.
RUN useradd -u 10001 -m siaga
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY migrations ./migrations
COPY scripts ./scripts
COPY worker.py .
USER siaga
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
