FROM node:22-bookworm-slim

# Install system runtime dependencies: python3 (for PTY shim), zsh, git, curl, ca-certificates, procps (pgrep), tini (PID 1 reaper)
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 \
    git \
    zsh \
    curl \
    ca-certificates \
    procps \
    ripgrep \
    poppler-utils \
    tini \
  && rm -rf /var/lib/apt/lists/*

# Install pnpm matching package.json packageManager
RUN npm install -g pnpm@11.25.0

# Install rtk CLI for compressing command output
RUN curl -fsSL https://raw.githubusercontent.com/rtk-ai/rtk/refs/heads/master/install.sh | sh && \
    if [ -x /root/.local/bin/rtk ] && [ ! -e /usr/local/bin/rtk ]; then \
      ln -s /root/.local/bin/rtk /usr/local/bin/rtk; \
    fi

# Install lightweight ruff binary for Python diagnostics (accessible to UID 1001)
RUN arch="$(uname -m)" && \
    case "$arch" in \
      x86_64) target="x86_64-unknown-linux-gnu" ;; \
      aarch64|arm64) target="aarch64-unknown-linux-gnu" ;; \
      *) echo "Unsupported arch: $arch" >&2; exit 1 ;; \
    esac && \
    curl -fsSL "https://github.com/astral-sh/ruff/releases/latest/download/ruff-${target}.tar.gz" \
      | tar -xz --strip-components=1 -C /usr/local/bin "ruff-${target}/ruff" && \
    chmod 0755 /usr/local/bin/ruff

WORKDIR /app

# Copy dependency manifests first to leverage Docker layer caching
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.json tsconfig.build.json ./

# Install dependencies
RUN pnpm install --frozen-lockfile

# Copy application source
COPY bin ./bin
COPY src ./src
COPY README.md README.zh-CN.md LICENSE ./

# Strip potential Windows CRLF endings from all bin files
RUN find bin -type f -exec sed -i 's/\r$//' {} +

# Build TypeScript to dist
RUN pnpm build

# Ensure bin scripts are executable and symlink to PATH
RUN chmod +x bin/gemini-space.js bin/devspace.js bin/mcp-stdio.js && \
    ln -s /app/bin/gemini-space.js /usr/local/bin/gemini-space && \
    ln -s /app/bin/mcp-stdio.js /usr/local/bin/gemini-space-stdio && \
    ln -s /app/bin/gemini-space.js /usr/local/bin/devspace

# Create workspace and devspace state directories
RUN mkdir -p /workspace /root/.devspace /root/.local/share/devspace

# Set default environment variables
ENV DEVSPACE_HOST=0.0.0.0 \
    DEVSPACE_LISTEN_PORT=7676 \
    DEVSPACE_AGY_WORKSPACE=/workspace \
    DEVSPACE_CONFIG_DIR=/root/.devspace \
    SHELL=/bin/zsh

COPY docker-entrypoint.sh /app/docker-entrypoint.sh
RUN sed -i 's/\r$//' /app/docker-entrypoint.sh

# P0: 建立非特權 sandbox 使用者（UID/GID 1001）與執行期快取目錄，並鎖定 /app 與狀態目錄權限
RUN groupadd -g 1001 sandbox \
    && useradd -m -u 1001 -g 1001 -s /bin/sh -d /home/sandbox sandbox \
    && mkdir -p /home/sandbox/.cache /home/sandbox/.config /home/sandbox/.npm \
    && chown -R 1001:1001 /home/sandbox \
    && chmod 0700 /home/sandbox \
    && chown -R 0:0 /app /root/.devspace /root/.local/share/devspace \
    && chmod 0700 /app /root/.devspace /root/.local/share/devspace \
    && chmod 0755 /app/docker-entrypoint.sh

ENV DEVSPACE_SHELL_UID=1001 \
    DEVSPACE_SHELL_GID=1001 \
    DEVSPACE_SHELL_HOME=/home/sandbox

EXPOSE 7676

WORKDIR /workspace

ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
RUN npx -y playwright install --with-deps chromium \
    && chmod -R a+rX /ms-playwright

# Install ffmpeg (and ffprobe) for direct video inspection and merging
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg \
    && rm -rf /var/lib/apt/lists/*

ENTRYPOINT ["/usr/bin/tini", "-s", "--", "/app/docker-entrypoint.sh"]
CMD ["serve"]
