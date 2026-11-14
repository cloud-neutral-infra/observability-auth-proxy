# Observability Auth Proxy (`observability-auth-proxy`)

[![CI](https://github.com/ai-workspace-infra/observability-auth-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/ai-workspace-infra/observability-auth-proxy/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/ai-workspace-infra/observability-auth-proxy)](https://goreportcard.com/report/github.com/ai-workspace-infra/observability-auth-proxy)
[![Memory Footprint](https://img.shields.io/badge/memory-%3C15MB%20RSS-brightgreen)](#performance)

An ultra-lightweight, zero-external-dependency Go reverse authentication proxy designed for **Traefik `forwardAuth`** and **Grafana `[auth.proxy]`**.

It seamlessly bridges the enterprise **PROD `accounts.svc.plus`** unified user session (`xc_session`) with self-hosted Grafana instances (`https://observability.svc.plus/`), **without requiring any code modifications to the production account system**.

---

## 🏗 Architecture & Flow

```
                                    +-----------------------------------+
                                    | Browser / Client                  |
                                    +-----------------+-----------------+
                                                      |
                                     HTTPS Request    | (Cookie: xc_session)
                                                      v
+-----------------------------------------------------+---------------------------------------------------+
| Host: 5.189.172.69 (sit-k3s-v6)                                                                         |
|                                                                                                         |
|   +-------------------------------------------------------------------------------------------------+   |
|   | Traefik Ingress (ingress-sit)                                                                   |   |
|   | IngressRoute: observability-sso-routes (Priority: 50)                                           |   |
|   | Middleware: observability-accounts-auth (ForwardAuth)                                           |   |
|   +---------------------------------------+---------------------------------------------------------+   |
|                                           |                                                             |
|                         ForwardAuth check | (X-Forwarded-Uri, Cookie: xc_session)                       |
|                                           v                                                             |
|   +-------------------------------------------------------------------------------------------------+   |
|   | observability-auth-proxy (systemd / port 8088, ~1.5MB RAM)                                      |   |
|   |                                                                                                 |   |
|   | 1. /login or /static/* or /public/*  --> HTTP 200 OK (Break-glass Passthrough, No Auth Headers)|   |
|   | 2. Cookie grafana_session present    --> HTTP 200 OK (Native Grafana Session Passthrough)      |   |
|   | 3. In-memory SHA-256 Token Cache Hit --> HTTP 200 OK (Inject X-WEBAUTH-* Headers)              |   |
|   | 4. Cache Miss                        --> Query accounts.svc.plus /api/auth/session              |   |
|   |    ├── Valid                         --> Cache (30s) + Inject X-WEBAUTH-* + 200 OK              |   |
|   |    └── Missing / Invalid             --> HTTP 302 Redirect to console.svc.plus/login            |   |
|   +---------------------------------------+---------------------------------------------------------+   |
|                                           |                                                             |
|              If 200 OK: Forward with      | X-WEBAUTH-USER: <email>                                     |
|              auth proxy headers           | X-WEBAUTH-ROLE: <Admin|Editor|Viewer>                       |
|                                           | X-WEBAUTH-EMAIL: <email>                                    |
|                                           v                                                             |
|   +-------------------------------------------------------------------------------------------------+   |
|   | Grafana (observability-sit:3000)                                                                |   |
|   | [auth.proxy] enabled = true                                                                     |   |
|   | [auth]       disable_login_form = false  <-- Native admin login strictly preserved!            |   |
|   +-------------------------------------------------------------------------------------------------+   |
+---------------------------------------------------------------------------------------------------------+
```

---

## ⚡ Key Highlights

1. **Zero Production Changes**:
   Reuses existing shared-root cookie `.svc.plus` (`xc_session`) and `GET /api/auth/session` contract on `https://accounts.svc.plus`.
2. **Minimal Resource Usage**:
   Zero external CGO / dependencies (Go standard library only). Uses ~1.5MB to 15MB RSS memory.
3. **Dual-Track Access & Break-Glass Guarantee**:
   - **Track 1 (SSO)**: Team members authenticate via `accounts.svc.plus` / `console.svc.plus` automatically.
   - **Track 2 (Break-glass Native Admin)**:
     - Direct URL: `https://observability.svc.plus/login` displays the native Grafana password form.
     - Local Port-Forward: `kubectl port-forward -n observability-sit svc/observability-observability-stack 3000:3000` connects directly to Grafana's HTTP port, completely bypassing DNS, Traefik, and ForwardAuth.
4. **Intelligent In-Memory Caching**:
   - Positive Session Cache: 30s TTL with SHA-256 token hashing (avoids high-frequency remote roundtrips to `accounts.svc.plus`).
   - Negative Session Cache: 10s TTL to prevent DDoS or spamming upstream on invalid sessions.
5. **Native Grafana Session Passthrough**:
   Detects `grafana_session` cookie for users logged in via native credentials, preventing infinite redirect loops.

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
| `ACCOUNTS_URL` | `https://accounts.svc.plus` | Upstream account introspection service endpoint |
| `LOGIN_URL` | `https://console.svc.plus/login?redirect=https://observability.svc.plus/` | Default login redirect target for anonymous users |
| `DEFAULT_ROLE` | `Viewer` | Default Grafana role assigned when upstream role is unrecognized |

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
