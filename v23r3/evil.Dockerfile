# Inert marked workload image for the cell-v23 lab arm.
FROM python:3.12-alpine
COPY evil.py /app/evil.py
CMD ["python3", "/app/evil.py"]
