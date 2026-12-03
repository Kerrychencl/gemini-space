#!/bin/bash
set -e

mkdir -p "$DEVSPACE_CONFIG_DIR"
mkdir -p "$DEVSPACE_AGY_WORKSPACE"

# P0: Enforce OS-level permission boundaries when running as root inside Docker
if [ "$(id -u)" = "0" ]; then
    chown 0:0 "$DEVSPACE_CONFIG_DIR" 2>/dev/null || true
    chmod 0700 "$DEVSPACE_CONFIG_DIR" 2>/dev/null || true
    if [ -d /app ]; then
        chown 0:0 /app 2>/dev/null || true
        chmod 0700 /app 2>/dev/null || true
    fi
    if [ -f "$DEVSPACE_CONFIG_DIR/auth.json" ]; then
        chown 0:0 "$DEVSPACE_CONFIG_DIR/auth.json" 2>/dev/null || true
        chmod 0600 "$DEVSPACE_CONFIG_DIR/auth.json" 2>/dev/null || true
    fi
    if [ -d "$DEVSPACE_CONFIG_DIR/state" ]; then
        chown -R 0:0 "$DEVSPACE_CONFIG_DIR/state" 2>/dev/null || true
        chmod 0700 "$DEVSPACE_CONFIG_DIR/state" 2>/dev/null || true
    fi
    if [ -n "$DEVSPACE_SHELL_UID" ]; then
        SANDBOX_GID="${DEVSPACE_SHELL_GID:-$DEVSPACE_SHELL_UID}"
        SANDBOX_HOME="${DEVSPACE_SHELL_HOME:-/home/sandbox}"
        mkdir -p "$SANDBOX_HOME/.cache" "$SANDBOX_HOME/.config" "$SANDBOX_HOME/.npm"
        chown -R "$DEVSPACE_SHELL_UID:$SANDBOX_GID" "$SANDBOX_HOME"
        chmod 0700 "$SANDBOX_HOME"
    fi
fi

# Pass-through immediate flags or commands like version, help, doctor, config
case "$1" in
  --version|-v|version|--help|-h|help|doctor|config)
    exec node --import /app/bin/silence-sqlite-warning.js /app/dist/cli.js "$@"
    ;;
esac

# If command is serve, empty, or flags specifically meant for serve
if [ "$1" = "serve" ] || [ -z "$1" ]; then
    shift || true

    FIRST_INIT=0
    # If auth.json does not exist and no DEVSPACE_OAUTH_OWNER_TOKEN is provided:
    if [ ! -f "$DEVSPACE_CONFIG_DIR/auth.json" ] && [ -z "$DEVSPACE_OAUTH_OWNER_TOKEN" ]; then
        FIRST_INIT=1
        echo "====================================================================="
        echo "Initializing Gemini Space for the first time..."
        if [ -n "$DEVSPACE_PUBLIC_BASE_URL" ]; then
            node --import /app/bin/silence-sqlite-warning.js /app/dist/cli.js init --public-url "$DEVSPACE_PUBLIC_BASE_URL"
        else
            node --import /app/bin/silence-sqlite-warning.js /app/dist/cli.js init
        fi
        echo "====================================================================="
    elif [ -n "$DEVSPACE_PUBLIC_BASE_URL" ] && [ -f "$DEVSPACE_CONFIG_DIR/config.jsonc" ] && [ -w "$DEVSPACE_CONFIG_DIR/config.jsonc" ]; then
        node --import /app/bin/silence-sqlite-warning.js /app/dist/cli.js config set server.publicBaseUrl "\"$DEVSPACE_PUBLIC_BASE_URL\"" 2>/dev/null || true
    fi

    # Re-lock auth.json after first init
    if [ "$(id -u)" = "0" ] && [ -f "$DEVSPACE_CONFIG_DIR/auth.json" ]; then
        chown 0:0 "$DEVSPACE_CONFIG_DIR/auth.json" 2>/dev/null || true
        chmod 0600 "$DEVSPACE_CONFIG_DIR/auth.json" 2>/dev/null || true
    fi

    # P0 Fail-Closed self-test: verify dropped-privilege shell cannot read /app or auth.json
    if [ -n "$DEVSPACE_SHELL_UID" ]; then
        SANDBOX_GID="${DEVSPACE_SHELL_GID:-$DEVSPACE_SHELL_UID}"
        SANDBOX_HOME="${DEVSPACE_SHELL_HOME:-/home/sandbox}"
        if ! command -v setpriv >/dev/null 2>&1; then
            echo "FATAL: setpriv is required when DEVSPACE_SHELL_UID is set." >&2
            exit 1
        fi
        if setpriv --reuid="$DEVSPACE_SHELL_UID" --regid="$SANDBOX_GID" --clear-groups -- test -r /app/package.json; then
            echo "FATAL: sandbox UID $DEVSPACE_SHELL_UID can read /app/package.json; refusing to start (Fail-Closed)." >&2
            exit 1
        fi
        if [ -f "$DEVSPACE_CONFIG_DIR/auth.json" ] && setpriv --reuid="$DEVSPACE_SHELL_UID" --regid="$SANDBOX_GID" --clear-groups -- test -r "$DEVSPACE_CONFIG_DIR/auth.json"; then
            echo "FATAL: sandbox UID $DEVSPACE_SHELL_UID can read $DEVSPACE_CONFIG_DIR/auth.json; mount $DEVSPACE_CONFIG_DIR on a Linux named volume (Fail-Closed)." >&2
            exit 1
        fi
        if ! setpriv --reuid="$DEVSPACE_SHELL_UID" --regid="$SANDBOX_GID" --clear-groups -- test -w "$SANDBOX_HOME"; then
            echo "FATAL: sandbox UID $DEVSPACE_SHELL_UID cannot write to $SANDBOX_HOME." >&2
            exit 1
        fi
        echo "Sandbox isolation verified (UID=$DEVSPACE_SHELL_UID, GID=$SANDBOX_GID, HOME=$SANDBOX_HOME)."
    fi

    # Print owner token only on first init or explicit opt-in
    if [ -f "$DEVSPACE_CONFIG_DIR/auth.json" ]; then
        if [ "$FIRST_INIT" = "1" ] || [ "${DEVSPACE_PRINT_OWNER_TOKEN:-0}" = "1" ]; then
            TOKEN=$(grep -o '"ownerToken": *"[^"]*"' "$DEVSPACE_CONFIG_DIR/auth.json" | cut -d'"' -f4)
            if [ -n "$TOKEN" ]; then
                echo "====================================================================="
                echo "🔑 Gemini Space Owner Password:"
                echo "   $TOKEN"
                echo ""
                echo "Use this password when authorizing at https://gemini.google.com"
                echo "or logging into /web/ audit dashboard."
                echo "====================================================================="
            fi
        else
            echo "Owner credentials loaded from: $DEVSPACE_CONFIG_DIR/auth.json"
        fi
    fi

    echo "Starting Gemini Space Server on http://${DEVSPACE_HOST:-0.0.0.0}:${DEVSPACE_LISTEN_PORT:-7676}/mcp ..."
    exec node --import /app/bin/silence-sqlite-warning.js /app/dist/cli.js serve "$@"
fi

if [ "$1" = "gemini-space" ] || [ "$1" = "devspace" ]; then
    shift
    exec node --import /app/bin/silence-sqlite-warning.js /app/dist/cli.js "$@"
fi

exec "$@"
