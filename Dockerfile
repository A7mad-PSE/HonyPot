FROM python:3.14-slim
WORKDIR /app
RUN --network=none mkdir logs && chown 10001:10001 logs
COPY honeypot.py report.py ./
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python", "-B", "honeypot.py", "--bind", "0.0.0.0"]
