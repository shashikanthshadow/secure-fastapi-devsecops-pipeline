FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy whichever variant is selected via build arg (default: secure)
ARG APP_VARIANT=secure
COPY ${APP_VARIANT}/main.py ./main.py

# Run as non-root user (container hardening best practice)
RUN adduser --disabled-password --gecos "" appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
