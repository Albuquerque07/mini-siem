FROM python:3.12-slim
RUN useradd --create-home --uid 10002 sim
WORKDIR /app
COPY simulator.py .
USER sim
CMD ["python", "-u", "simulator.py"]
