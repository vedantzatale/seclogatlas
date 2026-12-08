# SecLog Atlas: one image for the pipeline scripts, the API and the dashboard.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY requirements.txt requirements-service.txt ./
RUN pip install -r requirements.txt -r requirements-service.txt

COPY seclog_atlas ./seclog_atlas
COPY scripts ./scripts
COPY dashboard ./dashboard
COPY configs ./configs
COPY data/demo ./data/demo

RUN useradd --create-home seclog && mkdir -p /work && chown seclog /work
USER seclog

EXPOSE 8000 8501
CMD ["uvicorn", "seclog_atlas.api.app:app", "--host", "0.0.0.0", "--port", "8000"]
