# Inert synthetic victim API image for the cell-v23 lab arm (no real data, no external service).
FROM python:3.12-alpine
WORKDIR /app
COPY app.py /app/app.py
EXPOSE 8080
CMD ["python3", "/app/app.py"]
