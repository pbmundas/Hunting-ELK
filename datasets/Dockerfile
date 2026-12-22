FROM python:3.13-slim AS packages
COPY datasets/requirements.txt .
RUN pip install --no-cache-dir --target=/packages -r requirements.txt

# The Zeek image also ships Python 3.13. Zeek turns packet captures into logs.
FROM zeek/zeek:9.0.2
COPY --from=packages /packages /packages
ENV PYTHONPATH=/packages
WORKDIR /app
COPY datasets/load.py datasets/parsers.py ./
ENTRYPOINT ["python3", "-u", "load.py"]
