FROM python:3.11-slim
WORKDIR /app
COPY app.py /app/app.py
RUN pip install --no-cache-dir flask
ENV PORT=8080 HONEYPOT_LOG=/data/honeypot.log
VOLUME /data
EXPOSE 8080
CMD ["python","/app/app.py"]
