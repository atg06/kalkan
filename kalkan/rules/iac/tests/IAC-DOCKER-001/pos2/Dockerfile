FROM python:3.12-slim AS build
RUN pip install build
FROM python:3.12-slim
COPY --from=build /x /x
USER root
