FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY siem_api/ siem_api/
RUN useradd --system --uid 10001 --no-create-home siem
USER siem
EXPOSE 8000
CMD ["python", "-m", "siem_api"]
