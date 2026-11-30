FROM python:3.12-slim
WORKDIR /app
# ssh/scp/sshpass — для подключения к MikroTik по SSH
RUN apt-get update && apt-get install -y --no-install-recommends \
      openssh-client sshpass ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
EXPOSE 8000
CMD ["gunicorn","-b","0.0.0.0:8000","-w","1","--threads","4","--access-logfile","-","app:app"]
