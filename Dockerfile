# Official UV base image with Python 3.12 - https://github.com/astral-sh/uv-docker-example/blob/main/compose.ym
FROM astral/uv:python3.12-bookworm-slim AS base

# Set working directory
WORKDIR /app

# Environment configuration
ENV UV_COMPILE_BYTECODE=1 \
    # Enable bytecode compilation
    UV_TOOL_BIN_DIR=/usr/local/bin \ 
    # Ensure installed tools can be executed out of the box
    UV_LINK_MODE=copy \
    # Copy from the cache instead of linking since it's a mounted volume
    PATH="/app/.venv/bin:$PATH"
    # Place executables in the environment at the front of the path

# Pre-install needed packages
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN apt-get clean && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/lib/apt/lists/partial \
    && apt-get update -o Acquire::CompressionTypes::Order::=gz

RUN apt-get update -o Acquire::Retries=5 && \
    apt-get install -y --no-install-recommends curl wget unzip jq xz-utils

# Pre-install system dependencies for Python and Mono
RUN apt-get install -y --no-install-recommends ca-certificates gnupg && \
    apt-get install -y --no-install-recommends mono-runtime mono-devel && \
    # Will be used if we want to load .NET binaries
    rm -rf /var/lib/apt/lists/*

# Install Dependencies for RetDec [https://github.com/avast/retdec/tree/master]
RUN mkdir -p /opt/retdec && \
    curl -s https://api.github.com/repos/avast/retdec/releases/latest \
        | jq -r '.assets[].browser_download_url | select(test("Linux"; "i"))' \
        | wget -q -i - -O retdec.tar.xz && \
    tar xf retdec.tar.xz -C /opt/retdec && \
    ln -s /opt/retdec/bin/retdec-unpacker.py /usr/local/bin/retdec-unpacker && \
    rm -rf retdec.tar.xz

# Install Dependencies for Qiling [https://docs.qiling.io/en/latest/install/]
RUN wget -q https://github.com/qilingframework/rootfs/archive/refs/heads/master.zip -O qiling-rootfs-master.zip && \
    mkdir -p /opt/qiling-rootfs && \
    unzip -q qiling-rootfs-master.zip "*/x8664_windows/*" -d /opt/qiling-rootfs && \
    unzip -q qiling-rootfs-master.zip "*/x86_windows/*" -d /opt/qiling-rootfs && \
    mv /opt/qiling-rootfs/*/x8664_windows /opt/qiling-rootfs/ && \
    mv /opt/qiling-rootfs/*/x86_windows /opt/qiling-rootfs/ && \
    rm -f qiling-rootfs-master.zip

# ---------- Build stage ----------
FROM base AS build

# Install the project's dependencies using the lockfile and settings
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock,readonly \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml,readonly \
    uv sync --locked --no-install-project --no-dev

# Then, add the rest of the project source code and install it
# Installing separately from its dependencies allows optimal layer caching
COPY .python-version pyproject.toml uv.lock README.md /app/
COPY src/ /app/src/
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev

# Apply required fix to Karton package
RUN sed -i \
    "s/{bind\.identity:50} {bind\.service_version or \"-\"/{bind.identity:50} {bind.service_version or '-'/g" \
    /app/.venv/lib/python3.12/site-packages/karton/core/main.py

# ---------- Final runtime stage ----------
FROM base AS runtime

# Copy virtual environment and app from build stage
COPY --from=build /app /app
COPY extra_qiling/x86_windows/Windows /opt/qiling-rootfs/x86_windows/Windows
COPY extra_qiling/x8664_windows/Windows /opt/qiling-rootfs/x8664_windows/Windows

RUN missing="" \
    && [ -d /opt/qiling-rootfs/x86_windows/Windows ] || missing="$missing /opt/qiling-rootfs/x86_windows/Windows" \
    && [ -d /opt/qiling-rootfs/x8664_windows/Windows ] || missing="$missing /opt/qiling-rootfs/x8664_windows/Windows" \
    && [ -z "$missing" ] || (echo "ERROR: The following directories are missing:$missing" >&2 && exit 1)

# Default entrypoint
ENTRYPOINT ["karton-unpacker"]
