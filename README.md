# Observability Auth Proxy (`observability-auth-proxy`)

[![CI](https://github.com/ai-workspace-infra/observability-auth-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/ai-workspace-infra/observability-auth-proxy/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/ai-workspace-infra/observability-auth-proxy)](https://goreportcard.com/report/github.com/ai-workspace-infra/observability-auth-proxy)
[![Memory Footprint](https://img.shields.io/badge/memory-%3C15MB%20RSS-brightgreen)](#performance)

An ultra-lightweight, zero-external-dependency Go reverse authentication proxy designed for **Traefik `forwardAuth`** and **Grafana `[auth.proxy]`**.

It seamlessly bridges the enterprise **PROD `accounts.svc.plus`** accounts & unified user session (`xc_session` SSO and direct `/login` credential verification via `obs_session`) with self-hosted Grafana instances (`https://observability.svc.plus/`), **without requiring any code modifications to the production account system**.

---

## 🏗 Architecture & Flow

```
                                    +-----------------------------------+
                                    | Browser / Client                  |
                                    +-----------------+-----------------+
                                                      |
                                     HTTPS Request    | (Cookie: obs_session | xc_session | grafana_session)
                                                      v
+-----------------------------------------------------+---------------------------------------------------+
| Host: 5.189.172.69 (sit-k3s-v6)                                                                         |
|                                                                                                         |
|   +-------------------------------------------------------------------------------------------------+   |
|   | Traefik Ingress (ingress-sit) — IngressRoute: observability-sso-routes                          |   |
|   |   • Route 1 (Priority 100): POST /login, GET|POST /logout  --> observability-auth-proxy:8088    |   |
|   |   • Route 2 (Priority 50):  All other paths + ForwardAuth --> Grafana (observability-sit:3000)  |   |
|   +---------------------------------------+-------------------------------+-------------------------+   |
|                                           |                               |                             |
|                                           | ForwardAuth (/verify)         | POST /login, /logout        |
|                                           v                               v                             |
|   +-------------------------------------------------------------------------------------------------+   |
|   | observability-auth-proxy (systemd / port 8088, ~1.5-6MB RAM)                                    |   |
|   |                                                                                                 |   |
|   | [POST /login] Step A: Verify against accounts.svc.plus (/api/auth/login + /api/auth/mfa/status) |   |
|   |               ├── Valid --> Set HMAC-SHA256 obs_session cookie, return 200 {"redirectUrl":"/"}  |   |
|   |               └── Fail  --> Step B: Break-glass proxy to GRAFANA_URL/login (Vault password)     |   |
|   |                                                                                                 |   |
|   | [GET /verify] ForwardAuth Priority:                                                             |   |
|   |   1. /login, /logout, /static/*, /public/*, /api/health  --> 200 OK (no headers)                |   |
|   |   2. Signed Cookie obs_session                           --> 200 OK + X-WEBAUTH-* Headers       |   |
|   |   3. Opt-in xc_session (if ENABLE_XC_SESSION_SSO=true) / Bearer --> 200 OK + X-WEBAUTH-*       |   |
|   |   4. Cookie grafana_session validated via GRAFANA_URL    --> 200 OK (Break-glass passthrough)   |   |
|   |   5. Unauthenticated Browser / API                       --> 302 to /login (or 401 JSON)        |   |
|   +---------------------------------------+---------------------------------------------------------+   |
|                                           |                                                             |
|              If 200 OK: Forward with      | X-WEBAUTH-USER: <email>                                     |
|              auth proxy headers           | X-WEBAUTH-ROLE: <Admin|Editor|Viewer>                       |
|                                           | X-WEBAUTH-EMAIL: <email>                                    |
|                                           v                                                             |
|   +-------------------------------------------------------------------------------------------------+   |
|   | Grafana (observability-sit:3000)                                                                |   |
|   | [auth.proxy] enabled = true                                                                     |   |
|   | [auth]       disable_login_form = false  <-- Native admin & login form strictly preserved!      |   |
|   +-------------------------------------------------------------------------------------------------+   |
+---------------------------------------------------------------------------------------------------------+
```

---

## ⚡ Key Highlights

1. **Zero Production Changes**:
   Reuses existing shared-root cookie `.svc.plus` (`xc_session`), `GET /api/auth/session`, and `POST /api/auth/login` (+ `GET /api/auth/mfa/status`) contracts on `https://accounts.svc.plus`.
2. **Unified Login Form + SSO**:
   - **SSO**: Team members already authenticated on `console.svc.plus` / `accounts.svc.plus` (`xc_session`) enter automatically.
   - **Direct `/login` Form**: Users can sign in directly at `https://observability.svc.plus/login` with PROD `accounts.svc.plus` credentials (issuing a 7-day HMAC-SHA256 `obs_session` cookie).
3. **Minimal Resource Usage**:
   Zero external CGO / dependencies (Go standard library only). Uses ~1.5MB to 15MB RSS memory.
4. **Dual-Track Break-Glass Guarantee**:
   - **Browser Break-Glass**: Submitting Vault native `admin` credentials to `https://observability.svc.plus/login` automatically falls back to `GRAFANA_URL/login`.
   - **Local Port-Forward**: `kubectl port-forward -n observability-sit svc/observability-observability-stack 3000:3000` connects directly to Grafana's HTTP port, completely bypassing DNS, Traefik, and ForwardAuth.
5. **Validated Session Caching & Anti-Loop**:
   - Positive/Negative SHA-256 session cache (`30s` / `10s`) for `xc_session`.
   - Stale `grafana_session` cookies are actively verified against `GRAFANA_URL/api/user` instead of blindly passing through.

---

## 🚨 Break-Glass Emergency Guide

When `accounts.svc.plus`, Vault, or edge DNS encounters an outage, on-call operators can access Grafana using the native administrator account.

### 1. Admin Password Retrieval (Vault KV Path)

The Grafana admin password is systematically synced via ExternalSecrets Operator from Vault KV v2:

| Parameter | Value |
| :--- | :--- |
| **Vault Server** | `https://vault.svc.plus` |
| **KV Engine** | `kv` (Version 2) |
| **Vault Secret Path** | `sit/observability/grafana` (API: `kv/data/sit/observability/grafana`) |
| **Property / Key** | `password` |
| **Native Admin User** | `admin` |

#### View via Vault CLI:
```bash
vault kv get -field=password kv/sit/observability/grafana
```

#### View via Kubernetes Secret (Direct Cluster Fallback):
```bash
kubectl get secret -n observability-sit grafana-admin -o jsonpath='{.data.password}' | base64 -d
```

### 2. Login Channels

1. **Browser Direct**:
   Visit `https://observability.svc.plus/login` directly. Enter username `admin` and the password retrieved above.
2. **Local Port-Forward (Isolated Bypass)**:
   ```bash
   kubectl port-forward -n observability-sit svc/observability-observability-stack 3000:3000
   ```
   Open `http://localhost:3000/login` in your browser. This bypasses Traefik, ForwardAuth, and DNS entirely.

---

## ⚙️ Configuration

Environment variables recognized by `observability-auth-proxy`:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `8088` | Port for the HTTP server to listen on |
| `ACCOUNTS_URL` | `https://accounts.svc.plus` | Upstream account login & session introspection service endpoint |
| `GRAFANA_URL` | `http://10.43.35.27:3000` | Upstream Grafana service endpoint for session validation & break-glass login |
| `LOGIN_URL` | `/login` | Default login redirect target for anonymous browser users |
| `DEFAULT_ROLE` | `Viewer` | Default Grafana role assigned when upstream role/groups are unrecognized |
| `ENABLE_XC_SESSION_SSO` | `false` | Opt-in parent-domain `.svc.plus` `xc_session` auto-login (`false` enforces explicit `/login`) |
| `SESSION_SECRET` | Machine-ID derived | HMAC-SHA256 signing secret for `obs_session` cookie (optional override) |

---

## 🚀 Deployment

### Option A: Systemd Service (Recommended for Edge Nodes)

1. Build static binary:
   ```bash
   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o observability-auth-proxy main.go
   ```
2. Copy binary to `/usr/local/bin/observability-auth-proxy`.
3. Install systemd unit:
   ```bash
   cp deploy/systemd/observability-auth-proxy.service /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now observability-auth-proxy
   ```

### Option B: Kubernetes Native

Apply manifests located in `deploy/kubernetes/`:
```bash
# 1. Traefik Middleware
kubectl apply -f deploy/kubernetes/01-middleware.yaml

# 2. IngressRoute with priority 50
kubectl apply -f deploy/kubernetes/02-ingressroute.yaml

# 3. Grafana Auth Proxy Secret
kubectl apply -f deploy/kubernetes/03-grafana-sso-secret.yaml

# 4. (Optional) In-Cluster Deployment
kubectl apply -f deploy/kubernetes/04-in-cluster-deployment.yaml
```

---

## 🧪 Testing

```bash
# Run tests with race detection
make test

# Local build
make build-local
```

---

## 📄 License

Internal infrastructure component of **ai-workspace-infra**. All rights reserved.

## License

`LicenseRef-MITNC-1.0`

- Supplemental addendum: [LICENSE-MITNC-1.0](LICENSE-MITNC-1.0) (NO CLAUDE License / `MITNC-1.0`, referencing <https://github.com/the-shop/mitnc>; applies to Cloud Neutral Infra original works and modifications only while preserving upstream/third-party notices).
