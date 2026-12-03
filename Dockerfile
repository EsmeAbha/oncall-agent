FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
# Pick up Debian security fixes published after the base image was built (Trivy gates on them).
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY oncall_agent oncall_agent
COPY evals evals
COPY services.yaml .
RUN useradd --uid 10001 --no-create-home app
USER 10001
EXPOSE 8080
CMD ["uvicorn", "oncall_agent.app:app", "--host", "0.0.0.0", "--port", "8080"]
