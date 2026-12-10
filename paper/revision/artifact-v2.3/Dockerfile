FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
WORKDIR /artifact

COPY code ./code
COPY eval ./eval
COPY paper ./paper
RUN pip install --no-cache-dir ./code pytest
RUN python eval/verify_all.py

CMD ["python", "eval/verify_all.py"]
