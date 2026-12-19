FROM python:3.13-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 EXPOSURE_DB=/var/lib/exposure/exposure.sqlite3
COPY contract.py dependency_planning.py fleet.py history.py planning.py service.py versions.py dashboard.html dashboard.css dashboard.js ./
RUN python -c "from pathlib import Path; import secrets; Path('transfer.key').write_bytes(secrets.token_bytes(32))"
EXPOSE 8080
CMD ["python", "service.py"]
