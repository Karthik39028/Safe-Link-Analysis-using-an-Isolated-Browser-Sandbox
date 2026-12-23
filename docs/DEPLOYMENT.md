# SafeScope Production Deployment Guide (Linux Cloud VPS)

SafeScope runs as a multi-container Docker Compose stack exposing **only ports `80` and `443`** via Caddy (automatic Let's Encrypt HTTPS).

## 1. Hosting Feasibility & Minimum VPS Requirements

Choose a **Linux VPS** that allows Docker Engine + custom internal Docker networks + container hardening (`--cap-drop=ALL`, `--read-only`, `no-new-privileges`):
- **Recommended minimum:** 2 vCPU, 4 GB RAM, 30 GB SSD (Ubuntu 22.04 / 24.04 LTS)
- **Avoid:** Serverless/PaaS platforms that block Docker container spawning or custom internal egress-proxy routing.
- **Required external inputs:** Domain DNS `A` record pointing to the VPS IP (for Caddy HTTPS).

## 2. Services & Network Segmentation

| Service | Network(s) | Exposed Ports | Role |
| --- | --- | --- | --- |
| `caddy` | `edge` | `80`, `443` | Automatic HTTPS reverse proxy |
| `frontend` | `edge`, `backend_internal` | None | Unprivileged Nginx SPA + `/api/` proxy |
| `backend` | `backend_internal` | None | FastAPI API (**no Docker socket**) |
| `celery-worker` | `backend_internal`, `docker_control`, `egress_public` | None | Async scan worker (DNS/TLS pre-flight + narrow `safescope-docker-gateway`) |
| `docker-socket-proxy` | `docker_control` | None | Narrow policy-enforcing `safescope-docker-gateway` (`read_only`, `cap_drop: ALL`, `no-new-privileges`, `noexec` `/tmp`) |
| `egress-proxy` | `sandbox_internal`, `egress_public` | None | DNS-pinning SSRF-blocking forward proxy |
| *(ephemeral)* `safescope-sandbox` | `sandbox_internal` (`internal: true`) | None | Disposable non-root Chromium container per scan |
| `postgres` | `backend_internal` | None | PostgreSQL 16 with persistent volume |
| `redis` | `backend_internal` | None | Redis 7 AOF broker/result backend |

## 3. Deploy Steps on VPS

```bash
# 1. Clone repo & prepare production secrets
git clone https://github.com/Karthik39028/Safe-Link-Analysis-using-an-Isolated-Browser-Sandbox.git safescope
cd safescope
cp .env.production.example .env.production
# Edit .env.production: set SAFESCOPE_DOMAIN, CORS_ALLOWED_ORIGINS, strong random passwords

# 2. Build the disposable sandbox image (used by celery-worker)
docker build -t safescope-sandbox:latest -f sandbox/docker/Dockerfile sandbox

# 3. Build & launch production stack
docker compose -f docker-compose.prod.yml --env-file .env.production up -d --build

# 4. Run database migrations
docker compose -f docker-compose.prod.yml --env-file .env.production run --rm migrate

# 5. Verify health & HTTPS
docker compose -f docker-compose.prod.yml ps
curl -fsS https://$SAFESCOPE_DOMAIN/api/v1/health/ready
```

## 4. Backup & Restore

```bash
# Backup PostgreSQL
docker exec safescope-postgres pg_dump -U safescope safescope | gzip > safescope_backup_$(date +%F).sql.gz

# Restore PostgreSQL
gunzip -c safescope_backup_YYYY-MM-DD.sql.gz | docker exec -i safescope-postgres psql -U safescope -d safescope
```

## 5. Logs & Monitoring

```bash
docker compose -f docker-compose.prod.yml logs -f backend celery-worker egress-proxy
```

Monitor `/api/v1/health` (liveness) and `/api/v1/health/ready` (PostgreSQL + Redis readiness). Never expose ports `5432`, `6379`, `2375`, or `3128` publicly in your VPS firewall.

> **Narrow Docker API Gateway (`sandbox/docker_gateway/`):** Replaces broad third-party socket proxies (`tecnativa/docker-socket-proxy`). Allows **only** `GET/HEAD /_ping`, `GET /version`, `GET /images/{ALLOWED_SANDBOX_IMAGE}/json`, hardened `POST /containers/create` (enforcing pinned image/network/user, `ReadonlyRootfs`, `CapDrop=["ALL"]`, empty `CapAdd`, `no-new-privileges`, no `Privileged`, no `Binds`/`Mounts`/`Devices`, `Memory`/`PidsLimit` caps, `noexec,nosuid,nodev` `tmpfs`, `AutoRemove=false`), and scoped `inspect`/`start`/`wait`/`logs`/`stop`/`kill`/`DELETE` for `safescope-scan-*` names or gateway-tracked container IDs. Explicitly returns `403` for `exec`, `attach`, `archive`, `/containers/json`, `/images/*` (other images/create/delete), `/networks`, `/volumes`, `/info`, `/events`, `/swarm`, `/services`, `/nodes`, `/secrets`, `/configs`, `/plugins`, `/system`, and non-scan containers. Runs `--read-only` on `docker_control` (`internal: true`), unreachable from `backend`, `frontend`, `caddy`, and sandbox containers.
