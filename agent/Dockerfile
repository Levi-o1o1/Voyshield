FROM mcr.microsoft.com/playwright/python:v1.49.0-jammy

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY agent /app/agent
COPY mock_target/sample_logs /app/mock_target/sample_logs

RUN mkdir -p /app/data

EXPOSE 8000

CMD ["uvicorn", "agent.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
