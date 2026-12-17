# Runs the dashboard. The data is NOT inside the image: mount data/ and results/ from your machine.
#
#   docker build -t sentinelai .
#   docker run -p 8501:8501 -v "%cd%/data:/app/data" -v "%cd%/results:/app/results" sentinelai
#
# API instead (bind to localhost only: there is no authentication):
#   docker run -p 127.0.0.1:8000:8000 -v "%cd%/data:/app/data" -v "%cd%/results:/app/results" sentinelai \
#       uvicorn api:app --host 0.0.0.0 --port 8000
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
EXPOSE 8501 8000
CMD ["streamlit", "run", "dashboard.py", "--server.address=0.0.0.0", "--server.port=8501"]
