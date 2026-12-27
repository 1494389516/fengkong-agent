FROM python:3.11-slim AS native
RUN apt-get update && apt-get install -y --no-install-recommends cargo gcc libc6-dev
COPY native /native
RUN pip wheel --no-cache-dir --no-deps -w /wheels /native

FROM python:3.11-slim
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY --from=native /wheels /tmp/wheels
RUN pip install --no-cache-dir --no-index --no-deps /tmp/wheels/*.whl && rm -r /tmp/wheels
COPY . .
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 MPLCONFIGDIR=/tmp/matplotlib
USER 10001:10001
