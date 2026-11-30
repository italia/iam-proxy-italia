# --- BUILDER ---
FROM alpine:3.22 AS builder

RUN apk add --no-cache \
    xmlsec-dev libffi-dev openssl-dev python3 py3-pip python3-dev \
    openssl build-base gcc git ca-certificates

WORKDIR /djangosaml2_sp

COPY iam-proxy-italia-project-demo-examples/djangosaml2_sp/requirements.txt /requirements.txt

RUN python3 -m venv .venv \
 && . .venv/bin/activate \
 && pip3 install --upgrade pip setuptools \
 && pip3 install -r /requirements.txt --ignore-installed --root-user-action=ignore \
 && rm -rf /root/.cache

# --- RUNTIME ---
FROM alpine:3.22

# Keep tzdata: Python zoneinfo (3.9+) needs /usr/share/zoneinfo or the tzdata package.
# Removing it (apk del tzdata) breaks Django timezone handling in slim/minimal images.
RUN apk add --no-cache \
    tzdata xmlsec libffi openssl python3 \
    procps bash wget jq yq ca-certificates \
 && cp /usr/share/zoneinfo/Europe/Rome /etc/localtime \
 && echo "Europe/Rome" > /etc/timezone

COPY iam-proxy-italia-project-demo-examples/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

WORKDIR /djangosaml2_sp

COPY --from=builder /djangosaml2_sp/.venv ./.venv
