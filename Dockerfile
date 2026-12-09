# Trainify - deliberately vulnerable training app (formerly ATVP)
#
# Based on python:3.8-slim because the intentionally-vulnerable PyYAML==5.3.1
# (A06:2021) only ships wheels for CPython <= 3.8. A 3.11 base would fail at
# `pip install` trying to compile PyYAML from source. 3.8 keeps the deliberate
# vulnerability installable, which is the point of this training range.
FROM python:3.8-slim

WORKDIR /app

# iputils-ping so the "network diagnostics" tool (command-injection lab) can run a
# real ping for benign input; the injection works regardless.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# A09:2021 - world-readable plaintext request log.
# Create the log dir/file and make it 644 (world-readable) on purpose.
RUN mkdir -p /app/logs /app/static/uploads \
    && touch /app/logs/access.log \
    && chmod 644 /app/logs/access.log

EXPOSE 5000

CMD ["python", "app.py"]
