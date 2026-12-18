FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY mock_target /app/mock_target

EXPOSE 8001

CMD ["uvicorn", "mock_target.app:app", "--host", "0.0.0.0", "--port", "8001"]
