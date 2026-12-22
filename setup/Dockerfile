# Stage 1 downloads and converts the Sigma rules, so the running stack needs no
# internet access.
FROM python:3.13-slim AS rules
WORKDIR /app
COPY setup/requirements-convert.txt .
RUN pip install --no-cache-dir -r requirements-convert.txt
ARG SIGMA_REF
ARG ATTACK_VERSION
ADD https://github.com/SigmaHQ/sigma.git#${SIGMA_REF} /tmp/sigma
ADD https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-${ATTACK_VERSION}.json /tmp/attack.json
COPY mapping mapping
COPY setup/hunting hunting
COPY setup/convert.py .
RUN python convert.py /tmp/sigma /tmp/attack.json /rules

FROM python:3.13-slim
WORKDIR /app
RUN pip install --no-cache-dir requests==2.32.5
COPY mapping mapping
COPY setup/hunting hunting
COPY setup/bootstrap.py ./
COPY --from=rules /rules /rules
USER nobody
ENTRYPOINT ["python", "-u"]
