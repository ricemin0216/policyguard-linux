FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 APP_PORT=8000
WORKDIR /app
COPY app.py /app/app.py
COPY secret.txt /app/secret.txt
COPY data /app/data
EXPOSE 8000
CMD ["python", "/app/app.py"]
