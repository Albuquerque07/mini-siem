FROM python:3.12-slim
RUN useradd --create-home --uid 10001 bait
WORKDIR /app
COPY bait.py .
USER bait
EXPOSE 8000
CMD ["python", "-u", "bait.py"]
