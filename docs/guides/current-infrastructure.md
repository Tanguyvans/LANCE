# Current LANCE Infrastructure

Overview of the infrastructure currently running LANCE, how to reach the
dashboards over Tailscale, and how the Ollama LLM servers are connected.
*(Verified 2026-12-01; Tailscale IPs are never hardcoded — read them with
`tailscale ip -4 <host>`.)*

![Current LANCE Infrastructure](assets/lance-current-infrastructure.png)

*(Editable vector source: [`assets/lance-current-infrastructure.svg`](assets/lance-current-infrastructure.svg).)*

---

## 1. Machine Roles

| Host | Role | Access / Ports |
| --- | --- | --- |
| **`pve-nato`** (BMAX mini-PC) | Physical **Proxmox VE** host. Runs the master LXC, scenario templates (`9000` Debian, `9010` OpenWrt), and the isolated `vmbr1` bridge (`192.168.100.0/24`). | Proxmox UI `:8006`, internal SSH from `nato-master` |
| **`nato-master`** (LXC 200 on `pve-nato`) | **LANCE** application container. Hosts the 3 instances (`main`, `dev/1`, `dev/2`), the GitHub Actions runner (`nato-master`), Ansible, and `nmap`. | `http://nato-master:8501` (`main`)<br>`http://nato-master:8502` (`dev/1`)<br>`http://nato-master:8503` (`dev/2`) |
| **`corsair`** (GPU workstation) | **Temporary SSH relay** to the UMONS cluster (`:11435`) and **local Ollama** server on RTX 4080 (`:11434`). | `http://corsair:11435/v1` (UMONS Dell)<br>`http://corsair:11434/v1` (local) |
| **UMONS Dell** (NVIDIA L40) | **Primary Ollama** server on the internal UMONS network (`192.168.10.12:11434`, e.g. Flint MoE, Qwen, Gemma). | Via `cluster.ig.umons.ac.be:22000` (SSH tunnel) |

> **`pve-nato` vs `nato-master`:** `pve-nato` is the Proxmox hypervisor on the
> mini-PC; `nato-master` is the LXC 200 container running inside it where LANCE
> lives. If the container is rebuilt, remove the stale offline node in the
> Tailscale admin console before renaming the new node to `nato-master`.

---

## 2. Connecting from a Dev Machine (Tailscale)

### Prerequisites

- Tailscale **connected** on your machine (`tailscale status` must show
  `nato-master` and `corsair` online).
- Without an active Tailscale session, these nodes are unreachable.

### Direct Access (Recommended)

Bypass any local HTTP proxy: targets live on the Tailscale tailnet (`100.64/10`).

```bash
# Read the current IP if MagicDNS is not enabled:
NATO_IP=$(tailscale ip -4 nato-master)
curl --noproxy '*' --max-time 25 "http://$NATO_IP:8501/api/pipeline/status"
```

### Special Case: Sandboxed Agent Shell

A sandboxed shell blocks direct traffic to the `utun` interface (immediate
failure even when Tailscale is connected). Run `curl` commands with approved
sandbox bypass and `--noproxy '*'`.

---

## 3. Useful Endpoints and Model Registries

### Do Not Confuse the Three `/models` Endpoints

| Target | Command | What It Returns |
| --- | --- | --- |
| **LANCE registry** (`dev/1`, `:8502`) | `curl --noproxy '*' -s http://nato-master:8502/api/models \| jq .` | Models **registered** in that LANCE instance's SQLite DB |
| **UMONS Dell Ollama** | `curl --noproxy '*' -s http://corsair:11435/v1/models \| jq .` | Models **actually served** on the UMONS L40 |
| **Local `corsair` Ollama** | `curl --noproxy '*' -s http://corsair:11434/v1/models \| jq .` | Models **actually served** on the RTX 4080 |

Register a model in LANCE from the `nato-master` shell (repeat for each port
`:8501` / `:8502` / `:8503` as needed — each instance has its own
`data/lance.db`):

```bash
TOKEN=$(grep '^LANCE_ADMIN_TOKEN=' /opt/lance-dev-1/.env | cut -d= -f2-)

curl -X POST http://127.0.0.1:8502/api/models \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "slug": "exact-model-id",
    "label": "UI Display Label",
    "provider": "ollama-umons",
    "enabled": true
  }'
```

### Pipeline and Diagnostic Endpoints

| Purpose | Request |
| --- | --- |
| Deployed environment / commit | `GET /api/environment` |
| Pipeline status | `GET /api/pipeline/status` |
| Start (or enqueue) a run | `POST /api/pipeline/start` (`model`, `provider`, `scenario_id`, `submitted_by`, `enqueue_if_busy`) |
| View local FIFO queue | `GET /api/pipeline/queue` |
| Cancel a queued run (admin) | `DELETE /api/pipeline/queue/{queue_id}` |
| Run summary | `GET /api/runs/{id}` (files, cost, status, commit) |
| Run artifact | `GET /api/runs/{id}/{filename}` (`02_recon.md`, `03_phase3_status.json`, `run_meta.json`, `score`) |

`run_meta.json` is the source of truth for diagnostics: `results` records the
status per phase (`executed_with_worker_errors` ⇒ `partial` run, see
`src/agent/results.py`), and `git_commit` identifies the exact code executed.

---

## 4. Related Guides

- **Instances `main` / `dev/1` / `dev/2`, shared `lab.lock`, and CI/CD**:
  [development-instances.md](development-instances.md)
- **UMONS LLM relay connection and troubleshooting**:
  [umons-llm.md](umons-llm.md)
- **Host recovery checklist after reinstalling `nato-master`**:
  [host-recovery-nato-master.md](host-recovery-nato-master.md)
- **Proxmox / Ansible playbooks (`00`–`99`)**:
  [benchmarks/ansible/README.md](../../benchmarks/ansible/README.md)
- **Containerized deployment (physical network / partner)**:
  [partner-deployment.md](partner-deployment.md) and
  [level2-network-test.md](level2-network-test.md)
