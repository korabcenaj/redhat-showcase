FROM registry.access.redhat.com/ubi9/python-311:latest
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY audit.py .
USER 1000
EXPOSE 8080
CMD ["python3", "audit.py"]
