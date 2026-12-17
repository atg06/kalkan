# KALKAN v0.2 - offline config/CI security scanner. No network access is needed at run time.
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml ./
COPY kalkan ./kalkan
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim
COPY --from=build /install /usr/local
RUN useradd --create-home --uid 10001 kalkan
USER kalkan
WORKDIR /work
ENTRYPOINT ["kalkan"]
CMD ["scan", "."]
