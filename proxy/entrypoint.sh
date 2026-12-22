#!/bin/sh

# WS upstream defaults to the HTTP target host. Done here because envsubst
# can't do indirect defaults (${X:-${Y}}).
export WS_TARGET_HOST=${WS_TARGET_HOST:-${TARGET_HOST}}
export WS_TARGET_PORT=${WS_TARGET_PORT:-${TARGET_PORT}}
export PORTUNUS_AUDIT_GRPC_PORT=${PORTUNUS_AUDIT_GRPC_PORT:-${PORTUNUS_GRPC_PORT}}

# HTTP/2 multiplexes requests over connections; preserve separate limits.
export TARGET_MAX_REQUESTS=${TARGET_MAX_REQUESTS:-1024}
export TARGET_MAX_PENDING_REQUESTS=${TARGET_MAX_PENDING_REQUESTS:-1024}

# Lifetime cap on WebSocket connections, applied as the WS route's
# max_stream_duration. The Python relay enforced the same setting with the
# same default; it now applies on the proxy.
export WS_MAX_CONNECTION_LIFETIME=${WS_MAX_CONNECTION_LIFETIME:-3300}
case "$WS_MAX_CONNECTION_LIFETIME" in
  ""|0*|*[!0-9]*)
    echo "[entrypoint] FATAL: WS_MAX_CONNECTION_LIFETIME must be a positive integer number of seconds" >&2
    exit 1
    ;;
esac

# Trusted proxies in front of Envoy (HCM xff_num_trusted_hops): 1 for the
# ALB in production, 0 when clients reach Envoy directly.
export XFF_NUM_TRUSTED_HOPS=${XFF_NUM_TRUSTED_HOPS:-1}
case "$XFF_NUM_TRUSTED_HOPS" in
  ""|*[!0-9]*|0[0-9]*)
    echo "[entrypoint] FATAL: XFF_NUM_TRUSTED_HOPS must be a non-negative integer" >&2
    exit 1
    ;;
esac

# Host CPU count can exceed the container's CPU allocation.
ENVOY_CONCURRENCY=${ENVOY_CONCURRENCY:-1}
case "$ENVOY_CONCURRENCY" in
  0*|*[!0-9]*)
    echo "[entrypoint] FATAL: ENVOY_CONCURRENCY must be a positive integer without leading zeroes" >&2
    exit 1
    ;;
esac

# Pre-shared key proving the proxy's identity to Portunus's gRPC server.
# Substituted into envoy.yaml as the x-portunus-proxy-key initial_metadata.
export PORTUNUS_API_KEY=${PORTUNUS_API_KEY:-""}
if [ -z "$PORTUNUS_API_KEY" ]; then
  if [ "${PORTUNUS_API_KEY_OPTIONAL:-false}" != "true" ]; then
    echo "[entrypoint] FATAL: PORTUNUS_API_KEY is required; PORTUNUS_API_KEY_OPTIONAL=true is for local development only" >&2
    exit 1
  fi
elif [ "$(printf '%s' "$PORTUNUS_API_KEY" | wc -c)" -lt 16 ]; then
  echo "[entrypoint] FATAL: PORTUNUS_API_KEY must contain at least 16 bytes" >&2
  exit 1
fi

# TLS settings for the connection to the target, over HTTP and WebSocket.
# Anthropic's certificates are moving to P-384 keys. Envoy's client defaults
# (TLS 1.2 only, curves X25519 and P-256) fail the handshake with a P-384 key.
# Each setting below fixes that on its own:
# - TARGET_HOST_TLS_MAX_VERSION lets Envoy negotiate TLS 1.3, which accepts a
#   P-384 key whatever the curve list says. Anthropic asked for this setting
#   and will later require TLS 1.3. It raises the maximum only, so a target
#   that speaks only TLS 1.2 still works.
# - TARGET_HOST_ECDH_CURVES adds P-384 for a target that speaks only TLS 1.2.
#   This explicit curve list replaces Envoy's default list, so it repeats
#   X25519 and P-256.
export TARGET_HOST_TLS_MAX_VERSION=${TARGET_HOST_TLS_MAX_VERSION:-TLSv1_3}
export TARGET_HOST_ECDH_CURVES=${TARGET_HOST_ECDH_CURVES:-"X25519,P-256,P-384"}

# TARGET_HOST_HTTP2_OPTIONS
if [ -z "$TARGET_HOST_HTTP2_OPTIONS" ]; then
  export TARGET_HOST_HTTP2_OPTIONS=$(yq -o json <<EOF
connection_keepalive:
  interval: "60s"
  timeout: "10s"
  connection_idle_interval: "10s"
EOF
  )
fi

# TARGET_HOST_TRANSPORT_SOCKET
if [ -z "$TARGET_HOST_TRANSPORT_SOCKET" ]; then
  export TARGET_HOST_TRANSPORT_SOCKET=$(yq -o json <<EOF
name: envoy.transport_sockets.tls
typed_config:
  "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
  sni: $TARGET_HOST
  common_tls_context:
    tls_params:
      tls_maximum_protocol_version: $TARGET_HOST_TLS_MAX_VERSION
      ecdh_curves: [$TARGET_HOST_ECDH_CURVES]
    validation_context:
      trusted_ca:
        filename: /etc/ssl/certs/ca-certificates.crt
EOF
  )
fi

# WS_TARGET_HOST_TRANSPORT_SOCKET — TLS by default (HTTPS upstream in prod);
# tests override to "null" because ws-echo is plaintext.
if [ -z "$WS_TARGET_HOST_TRANSPORT_SOCKET" ]; then
  export WS_TARGET_HOST_TRANSPORT_SOCKET=$(yq -o json <<EOF
name: envoy.transport_sockets.tls
typed_config:
  "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
  sni: $WS_TARGET_HOST
  common_tls_context:
    tls_params:
      tls_maximum_protocol_version: $TARGET_HOST_TLS_MAX_VERSION
      ecdh_curves: [$TARGET_HOST_ECDH_CURVES]
    validation_context:
      trusted_ca:
        filename: /etc/ssl/certs/ca-certificates.crt
EOF
  )
fi

# DOWNSTREAM_TLS_TRANSPORT_SOCKET
# NB: the container runs as uid 101 (envoy), so cert.crt/cert.key must be
# readable by that user when terminating TLS here — see proxy/README.md.
if [ -z "$DOWNSTREAM_TLS_TRANSPORT_SOCKET" ]; then
  export DOWNSTREAM_TLS_TRANSPORT_SOCKET=$(yq -o json <<EOF
name: envoy.transport_sockets.tls
typed_config:
  "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
  common_tls_context:
    alpn_protocols: h2
    tls_certificates:
      - certificate_chain:
          filename: /envoy/cert.crt
        private_key:
          filename: /envoy/cert.key
EOF
  )
fi

# Apply environment variable substitution to config files
envsubst < /envoy/envoy.yaml > /envoy/envoy_subst.yaml

# Separate audit listener: /healthz must also require it to be SERVING, or an
# audit process that is down or draining stays in ALB rotation. Clone
# portunus_health_cluster onto the audit port and require both. Done here
# because envsubst can't add or omit a cluster.
if [ "$PORTUNUS_AUDIT_GRPC_PORT" != "$PORTUNUS_GRPC_PORT" ]; then
  yq -i '
    (.static_resources.clusters[] | select(.name == "portunus_health_cluster")) as $main
    | .static_resources.clusters += [
        $main
        | .name = "portunus_audit_health_cluster"
        | .load_assignment.cluster_name = "portunus_audit_health_cluster"
        | .load_assignment.endpoints[0].lb_endpoints[0].endpoint.address.socket_address.port_value = (strenv(PORTUNUS_AUDIT_GRPC_PORT) | to_number)
      ]
    | (.static_resources.listeners[].filter_chains[].filters[].typed_config.http_filters[]
        | select(.name == "envoy.filters.http.health_check")
        | .typed_config.cluster_min_healthy_percentages.portunus_audit_health_cluster.value) = 100
  ' /envoy/envoy_subst.yaml
fi

# --- Graceful shutdown orchestration ---------------------------------------
#
# Envoy does NOT drain on SIGTERM: a bare SIGTERM RSTs every open connection,
# and --drain-time-s alone only applies to hot restarts and admin-triggered
# drains (https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/operations/draining).
# So this entrypoint owns the drain: on SIGTERM it
#
#   1. POSTs /healthcheck/fail — /healthz goes 503 so the ALB de-pools the
#      task; HTTP/1.1 gets "Connection: close" at the next response boundary,
#      HTTP/2 gets GOAWAY (--drain-strategy immediate: the target is already
#      deregistering, so there's no reconnect herd to pace out).
#   2. POSTs /drain_listeners?graceful&skip_exit — skip_exit leaves the exit
#      decision to this script.
#   3. Polls active work and /quitquitquit's once it hits zero or the
#      ${DRAIN_TIME_S}s budget expires.
#
# In-flight HTTP streams (SSE, slow completions) complete; WS sessions stay
# open until the client closes or the budget expires (then TCP FIN → 1006).
#
# Two platform values must bracket this drain or it silently does nothing:
#   * ALB target-group deregistration_delay must be ≥ DRAIN_TIME_S — the ALB
#     severs in-flight connections when it elapses and ECS only SIGTERMs after,
#     so a shorter delay cuts customers before the drain even starts (and it
#     then sees near-zero work and exits looking clean).
#   * ECS container stopTimeout must stay comfortably above DRAIN_TIME_S, else
#     Envoy is SIGKILL'd (137) mid-drain.
# Streams longer than the budget are still cut at the deadline; the drain
# bounds the damage, it can't hold the task open indefinitely.

# The drain rides on wget — hard-require it so an image regression fails the
# container at boot, not silently at the first SIGTERM.
command -v wget >/dev/null || { echo "[entrypoint] FATAL: wget missing — SIGTERM drain cannot work" >&2; exit 1; }
command -v timeout >/dev/null || { echo "[entrypoint] FATAL: timeout missing — SIGTERM drain cannot be bounded" >&2; exit 1; }

ADMIN="http://127.0.0.1:${ADMIN_PORT:-9901}"
DRAIN_TIME_S="${DRAIN_TIME_S:-60}"

admin_request() {
  remaining=$((deadline - $(date +%s)))
  [ "$remaining" -gt 0 ] || return 1
  timeout "$remaining" wget --timeout=2 --tries=1 -q "$@" 2>/dev/null
}

admin_post() {
  admin_request -O /dev/null --post-data='' "${ADMIN}${1}"
}

# Active work Envoy still owes someone, summed from /stats:
#   * downstream_cx_active (WS upgrades included), excluding http.admin.*
#     because each poll is itself an admin connection and would count its own
#     poller, never reaching zero;
#   * upstream_rq_active — ext_authz/ext_proc gRPC streams and trailing audit
#     work can outlive the last downstream connection, and quitting under an
#     in-flight AsyncClient stream trips an Envoy shutdown SIGSEGV and loses
#     the audit tail.
# Prints 0 if the admin endpoint is unreachable, failing toward "stop now"
# rather than hanging until SIGKILL.
active_work() {
  admin_request -O - "${ADMIN}/stats?filter=downstream_cx_active|upstream_rq_active" \
    | awk -F': ' '
        $1 ~ /^http\.admin\./ { next }
        $1 ~ /^cluster\.portunus_health_cluster\./ { next }
        $1 ~ /^http\..*\.downstream_cx_active$/ { s += $2 }
        $1 ~ /^cluster\..*\.upstream_rq_active$/ { s += $2 }
        END { printf "%d", s+0 }'
}

drain_and_quit() {
  trap '' TERM INT # one drain; from here ECS only escalates to SIGKILL
  echo "[entrypoint] SIGTERM: draining for up to ${DRAIN_TIME_S}s" >&2
  deadline=$(($(date +%s) + DRAIN_TIME_S))
  admin_post "/healthcheck/fail"
  admin_post "/drain_listeners?graceful&skip_exit"
  cx=$(active_work)
  while [ "$(date +%s)" -lt "$deadline" ] && [ "${cx:-0}" -gt 0 ]; do
    sleep 1
    cx=$(active_work)
  done
  echo "[entrypoint] drain done (active work: ${cx:-0}); stopping Envoy" >&2
  admin_post "/quitquitquit" || kill -TERM "$ENVOY_PID" 2>/dev/null
}

# Envoy version tripwire: 1.31 boots this config cleanly but SIGSEGVs on
# shutdown under an in-flight AsyncClient stream (lost audit tail), so the
# version must be pinned. proxy/Dockerfile asserts this at build; this
# runtime copy catches an image swapped at the task-definition level.
EXPECTED_ENVOY_MINOR="${EXPECTED_ENVOY_MINOR:-1.38}"
if ! envoy --version | grep -q "/${EXPECTED_ENVOY_MINOR}\."; then
  echo "[entrypoint] FATAL: running Envoy is not v${EXPECTED_ENVOY_MINOR}.x:" >&2
  envoy --version >&2
  exit 1
fi

envoy -c /envoy/envoy_subst.yaml \
  --concurrency "$ENVOY_CONCURRENCY" \
  --log-level "${ENVOY_LOG_LEVEL:-info}" \
  --drain-time-s "$DRAIN_TIME_S" \
  --drain-strategy immediate &
ENVOY_PID=$!
trap drain_and_quit TERM INT

# wait returns >128 on trap interrupt; loop until Envoy actually exits so its
# real exit code (0 after /quitquitquit) becomes the container's.
EXIT_CODE=0
while :; do
  wait "$ENVOY_PID"
  EXIT_CODE=$?
  kill -0 "$ENVOY_PID" 2>/dev/null || break
done
exit "$EXIT_CODE"
