# --- BUILDER ---
FROM alpine:3.22 AS builder

# Build deps for native extensions (ahocorasick-rs, cryptography, uwsgi, …).
# git is required for git+https dependencies in pyproject.toml.
RUN apk add --no-cache \
    tzdata mailcap xmlsec \
    libffi-dev openssl-dev python3-dev py3-pip openssl \
    build-base gcc wget bash pcre-dev git ca-certificates

# Install poetry on the system interpreter so it is not copied into the runtime venv.
RUN pip3 install --upgrade pip --break-system-packages \
 && pip3 install poetry --break-system-packages

ENV VIRTUAL_ENV=/.venv
RUN python3 -m venv $VIRTUAL_ENV
ENV PATH="$VIRTUAL_ENV/bin:$PATH"

COPY pyproject.toml poetry.lock /

WORKDIR /
# Building ahocorasick-rs on Alpine downloads a Rust toolchain into /root/.cache.
# Removing the cache in the same layer keeps about 1.8 GB out of the image.
RUN poetry config virtualenvs.in-project true \
 && poetry install --no-root \
 && pip install --no-cache-dir pdbpp \
 && rm -rf /root/.cache

# --- RUNTIME ---
FROM alpine:3.22

# Metadata params
ARG BUILD_DATE
ARG VERSION
ARG VCS_URL="https://github.com/italia/iam-proxy-italia.git"
ARG VCS_REF
ARG AUTHORS
ARG VENDOR

# Metadata : https://github.com/opencontainers/image-spec/blob/main/annotations.md
LABEL org.opencontainers.image.authors=$AUTHORS \
      org.opencontainers.image.vendor=$VENDOR \
      org.opencontainers.image.title="iam-proxy-italia" \
      org.opencontainers.image.created=$BUILD_DATE \
      org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.source=$VCS_URL \
      org.opencontainers.image.revision=$VCS_REF \
      org.opencontainers.image.description="Docker Image di iam-proxy-italia."

ENV BASEDIR="/satosa_proxy"
RUN mkdir $BASEDIR \
 && addgroup -S satosa && adduser -S satosa -G satosa && chown satosa:satosa $BASEDIR

# "tzdata"  package is required to set timezone with TZ environment
# "mailcap" package is required to add mimetype support
# Runtime only: no build-base/gcc/python3-dev/poetry
RUN apk add --no-cache \
    tzdata mailcap xmlsec openssl python3 bash wget pcre libffi ca-certificates

ENV VIRTUAL_ENV=/.venv
ENV PATH="$VIRTUAL_ENV/bin:$PATH"

COPY --from=builder /.venv /.venv

WORKDIR $BASEDIR/
