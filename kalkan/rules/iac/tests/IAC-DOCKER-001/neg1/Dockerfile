FROM python:3.12-slim
COPY app /app
USER 10001
HEALTHCHECK CMD python -c "print(1)"
CMD ["python", "/app/main.py"]
