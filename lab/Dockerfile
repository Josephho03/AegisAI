FROM python:3.12-slim
RUN pip install --no-cache-dir fastapi==0.168.5 uvicorn && useradd -u 10001 lab && mkdir /data && chown lab /data
WORKDIR /srv
COPY fixtures ./fixtures
COPY service ./service
USER lab
VOLUME /data
HEALTHCHECK --interval=5s --timeout=3s --retries=10 CMD ["python","-c","import urllib.request as u;u.urlopen('http://localhost:9000/health')"]
CMD ["uvicorn","service.main:app_from_env","--factory","--host","0.0.0.0","--port","9000"]
