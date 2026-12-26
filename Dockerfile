FROM node:24-bookworm-slim AS ui
WORKDIR /web
COPY package*.json ./
RUN npm ci
COPY tsconfig.json vite.config.js index.html ./
COPY src src
RUN npm run build

FROM python:3.12-slim
WORKDIR /service
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --create-home shield && mkdir instance && chown shield instance
COPY --from=ui /web/dist dist
COPY app.py simulation.py ./
COPY samples/agent.conf samples/policy.conf ./samples/
USER shield
EXPOSE 10000
HEALTHCHECK CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.getenv('PORT','10000')+'/health',timeout=3)"
CMD ["sh","-c","exec gunicorn --bind 0.0.0.0:${PORT:-10000} --workers 1 --threads 4 'app:create_app()'"]
