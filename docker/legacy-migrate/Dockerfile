# Minimal, isolated environment for the one-time --legacy migration of a pre-3.1.0 Luggage.
# See ROADMAP.md item 17 and migrate-legacy.sh. Intentionally has no network access at run
# time (see the docker run --network none in migrate-legacy.sh): even in the worst case of a
# RestrictedUnpickler bypass, the code that would run here cannot reach anything beyond the
# single mounted Luggage file.
FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml setup.py /app/
COPY cryptoluggage /app/cryptoluggage
RUN pip install --no-cache-dir /app
COPY docker/legacy-migrate/migrate.py /app/migrate.py

ENTRYPOINT ["python3", "/app/migrate.py"]
