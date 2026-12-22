# Proxy Component

Envoy-based reverse proxy that intercepts API requests, retrieves credentials from AWS Secrets Manager via Portunus, and forwards requests with proper authentication.

## Structure

```
proxy/
├── envoy.yaml           # Envoy configuration
├── lua.lua              # Main Lua filter script
├── entrypoint.sh        # Startup script (sets defaults, runs envsubst)
├── Dockerfile           # Proxy container image
├── xray.json            # AWS X-Ray tracing config
└── lib/                 # Lua library and tests
    ├── proxy_utils/     # Reusable Lua modules
    │   ├── init.lua
    │   ├── portunus.lua
    │   ├── utils.lua
    │   └── logging.lua
    ├── spec/            # Unit tests using pure busted stubs
    ├── Dockerfile.test  # Test container
    └── proxy-utils-1.0-0.rockspec
```

## Request Flow

1. **Client** sends request with special auth header containing AWS credentials + secret ARN
2. **Envoy Lua filter** (`lua.lua`) intercepts request:
   - Extracts auth payload from `Authorization: Bearer` or the provider's `API_KEY_HEADER` (both must agree if both are present)
   - Calls Portunus `/authorise` endpoint (with caching)
   - Retrieves real API key from response
   - Sets the upstream auth header (the response's `output_header`, else `API_KEY_HEADER`) to the real API key and removes the other inbound credential header; every other header passes through, except `x-aisi-tags`, which the route removes after the filter logs it
3. **Envoy** forwards modified request to target API
4. **Target API** processes request with real credentials
5. **Envoy** streams response back to client, logging request/response data to Portunus

## Configuration

Configuration is injected via environment variables using `envsubst` in `entrypoint.sh`:

```bash
# Core settings
API_KEY_HEADER=authorization
API_KEY_PREFIX="Bearer "
KNOWN_AUTH_HEADERS=authorization,x-api-key,x-goog-api-key,api-key
TARGET_HOST=api.example.com
TARGET_HOST_USE_TLS=true

# Portunus connection
PORTUNUS_HOST=portunus.internal:8080
PORTUNUS_API_KEY=secret-key
PORTUNUS_API_KEY_HEADER=x-api-key

# Rate limiting
RATE_LIMIT_PERCENT_ENABLED=0-100
RATE_LIMIT_REQUESTS_PER_INTERVAL=100
RATE_LIMIT_INTERVAL_SECONDS=60
```

See `entrypoint.sh` for full list of environment variables and defaults.

### Upstream concurrency limits

Limits per Envoy process:

| Environment variable | Default | Limit |
| --- | --- | --- |
| `TARGET_MAX_CONNECTIONS` | `10000` | Upstream TCP connections |
| `TARGET_MAX_REQUESTS` | `1024` | Active upstream HTTP requests |
| `TARGET_MAX_PENDING_REQUESTS` | `1024` | Requests waiting for a connection-pool slot |

### TLS to the target

| Environment variable | Default | Setting |
| --- | --- | --- |
| `TARGET_HOST_TLS_MAX_VERSION` | `TLSv1_3` | Highest TLS version offered to the target |
| `TARGET_HOST_ECDH_CURVES` | `X25519,P-256,P-384` | Curves offered to the target; replaces Envoy's default list |

Envoy's own client defaults (TLS 1.2 at most, no P-384) fail the handshake
with a target whose certificate has a P-384 key. Setting
`TARGET_HOST_TRANSPORT_SOCKET` yourself replaces the whole block, including
these two settings.

### Terminating TLS at the proxy

By default the proxy listener is plain HTTP and TLS is expected to terminate in
front of it (e.g. a load balancer). To terminate TLS at the proxy itself,
provide `/envoy/cert.crt` and `/envoy/cert.key` (see the `DOWNSTREAM_TLS_TRANSPORT_SOCKET`
block in `entrypoint.sh`).

The container runs as the non-root `envoy` user (uid 101), so those cert files
**must be readable by uid 101**. When mounting them at runtime, set the source
permissions/ownership accordingly — e.g. Kubernetes `securityContext.fsGroup: 101`,
or `--chown` on a bind mount. If the key is unreadable, Envoy fails to start with
a cert-load error.

## Lua Library

The `lib/` directory contains a testable Lua library that extracts complex logic from `lua.lua`:

- **`proxy_utils.portunus`** - Portunus client: extract payloads, call `/authorise` and `/log`, send error responses
- **`proxy_utils.utils`** - Utilities: body/header handling, base64 encoding
- **`proxy_utils.logging`** - Envoy log helpers that prefix the request ID

### Usage

```lua
-- In lua.lua: create config object (populated via envsubst)
local config = {
  api_key_header = "${API_KEY_HEADER}",
  portunus_host = "${PORTUNUS_HOST}",
  -- ...
}

local proxy_utils = require("proxy_utils")
local portunus = proxy_utils.portunus.new(config)

-- Use library functions
local payload, err = portunus:extract_auth_payload(request_handle)
local headers, body = portunus:authorise(request_handle, payload)
```

### Testing

Tests run in Docker using the same `envoyproxy/envoy:v1.31.0` base image as production:

```bash
cd proxy/lib

# Build and run tests
docker build -f Dockerfile.test -t proxy-utils-tests .
docker run --rm proxy-utils-tests
# ●●●●●●●●●●●●●●●●●●●●●●●
# X successes / 0 failures / 0 errors / 0 pending : 0.0Xs
# Exit code 0 on success, 1 on failure

# Show test names (TAP format)
docker run --rm proxy-utils-tests busted -o TAP

# Run specific test file
docker run --rm proxy-utils-tests busted spec/portunus_spec.lua

# List all test names
docker run --rm proxy-utils-tests busted --list
```

Unit tests use pure busted stubs to verify library behavior without running Envoy:

```lua
it("should extract auth payload", function()
  local headers_stub = {
    get = stub.new().returns("Bearer token")
  }
  local handle = {
    headers = stub.new().returns(headers_stub)
  }

  local payload, err = portunus_client:extract_auth_payload(handle)

  assert.equals("token", payload)
  assert.is_nil(err)
end)
```

See `lib/spec/README.md` for testing philosophy and guidelines.

### Extending the Library

To add a new module:

1. Create `lib/proxy_utils/new_module.lua`
2. Add to `lib/proxy-utils-1.0-0.rockspec`: `["proxy_utils.new_module"] = "proxy_utils/new_module.lua"`
3. Import in `lib/proxy_utils/init.lua`: `proxy_utils.new_module = require("proxy_utils.new_module")`
4. Rebuild Docker image

## Building

```bash
cd proxy
docker build -t portunus-proxy .
```

The library is installed during build:

```dockerfile
COPY lib /tmp/proxy-utils-lib
WORKDIR /tmp/proxy-utils-lib
RUN luarocks-5.1 make proxy-utils-1.0-0.rockspec
```
