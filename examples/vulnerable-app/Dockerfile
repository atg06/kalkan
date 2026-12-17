# SAHTE demo: kasitli olarak guvensiz Dockerfile
FROM python:latest
ENV DEBIAN_FRONTEND=noninteractive
ARG API_TOKEN=demo
ADD https://downloads.invalid/tool.sh /tmp/tool.sh
RUN apt-get update && apt-get install -y curl wget openssh-server
RUN curl -fsSL https://downloads.invalid/install.sh | sh
COPY . /app
WORKDIR /app
RUN pip install -r requirements.txt
EXPOSE 22 8000
CMD ["python", "main.py"]
