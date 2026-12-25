FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py db.py explorer.py connections.py ./
COPY templates/ ./templates/
COPY static/ ./static/
RUN useradd --uid 10001 --create-home app && mkdir -p /app/logs /app/state && chown app:app /app/logs /app/state
USER app
EXPOSE 5000
CMD ["waitress-serve", "--host=0.0.0.0", "--port=5000", "app:app"]
