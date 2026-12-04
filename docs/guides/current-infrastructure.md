# Current LANCE Infrastructure

Overview of the infrastructure currently running LANCE, how to reach the
dashboards over Tailscale, and how the UMONS Ollama server is connected.
*(Verified 2026-12-02; Tailscale IPs are never hardcoded — read them with
`tailscale ip -4 <host>`.)*

![Current LANCE Infrastructure](assets/lance-current-infrastructure.png)

*(Editable vector source: [`assets/lance-current-infrastructure.svg`](assets/lance-current-infrastructure.svg).)*

---

## 1. Machine Roles

| Host | Role | Access / Ports |
| --- | --- | --- |
| **`pve-nato`** (BMAX mini-PC) | Primary **Proxmox VE** host + **UMONS SSH relay (`:11435`)**. Runs the master LXC, scenario templates (`9000` Debian, `9010` OpenWrt), and the isolated `vmbr1` bridge (`192.168.100.0/24`). | Proxmox UI `:8006`<br>UMONS Ollama relay `http://pve-nato:11435/v1` |
| **`nato-master`** (LXC 200 on `pve-nato`) | Primary **LANCE** lab container. Hosts the 3 instances (`main`, `dev/1`, `dev/2`), local FIFO run queues, the GitHub Actions runner (`nato-master`), Ansible, and `nmap`. | `http://nato-master:8501` (`main`)<br>`http://nato-master:8502` (`dev/1`)<br>`http://nato-master:8503` (`dev/2`) |
| **`lance-phys`** (Raspberry Pi 5 · ARM64) | Dedicated **physical-network audit probe**. Runs `ghcr.io/tanguyvans/lance:latest` in `LANCE_MODE=audit` (host networking) on the physical lab switch (`192.168.88.0/24`). | `http://lance-phys:8000` (bound strictly to its Tailscale IP; never exposed on the physical LAN) |
| **`pve-bravo`** & **`pve-charlie`** (Lenovo ThinkCentre M710q × 2) | Secondary **Proxmox VE 9.2** hosts (LVM-thin, 8 GB RAM, 256 GB SSD) each running an isolated **LANCE** lab LXC 200 (`lance-bravo`, `lance-charlie`) with templates `9000` (Debian 13) + `9010` (OpenWrt), VLAN-aware `vmbr1`, and local FIFO queue. | Proxmox UI `:8006`<br>`http://lance-bravo:8501`<br>`http://lance-charlie:8501` |
| **UMONS Dell** (NVIDIA L40 · 48 GB) | **Primary Ollama** server on the internal UMONS network (`192.168.10.12:11434`, serving `flint:latest`, `inkling-2-mini:latest`, `qwen3.8:27b`). | Reached autonomously via `pve-nato:11435` → `cluster.ig.umons.ac.be:22000` |

> **`pve-nato` vs `nato-master`:** `pve-nato` is the Proxmox hypervisor on the
> BMAX mini-PC (and hosts the UMONS SSH tunnel `:11435` so dev restarts of
> LANCE never drop the tunnel); `nato-master` is the LXC 200 container running
> inside it where LANCE lives.

---

## 2. Connecting from a Dev Machine (Tailscale)

### Prerequisites

- Tailscale **connected** on your machine (`tailscale status` must show
  `nato-master`, `pve-nato`, `lance-bravo`, `lance-charlie`, and `lance-phys` online).
- Bypass any local HTTP proxy (`--noproxy '*'`) when calling tailnet endpoints
  from the CLI.

```bash
curl --noproxy '*' --max-time 15 "http://nato-master:8501/api/pipeline/status"
curl --noproxy '*' --max-time 15 "http://lance-bravo:8501/api/pipeline/status"
curl --noproxy '*' --max-time 15 "http://lance-charlie:8501/api/pipeline/status"
curl --noproxy '*' --max-time 15 "http://lance-phys:8000/api/environment"
```

### Special Case: Sandboxed Agent Shell

A sandboxed shell blocks direct traffic to the `utun` interface (immediate
failure even when Tailscale is connected). Run `curl` commands with approved
sandbox bypass and `--noproxy '*'`.

---

## 3. Useful Endpoints, Model Registries & FIFO Queue

### Do Not Confuse the `/models` Endpoints

| Target | Command | What It Returns |
| --- | --- | --- |
| **LANCE registry** (`main`, `:8501`) | `curl --noproxy '*' -s http://nato-master:8501/api/models \| jq .` | Models **registered** in that LANCE instance's SQLite DB |
| **UMONS Dell Ollama** | `curl --noproxy '*' -s http://pve-nato:11435/v1/models \| jq .` | Models **actually served** on the UMONS L40 |
| **Physical probe** (`lance-phys`) | `curl --noproxy '*' -s http://lance-phys:8000/api/models \| jq .` | Models reconciled from `~/lance/.env` on the Pi 5 |

Register a model in LANCE from the `nato-master` shell (repeat for each port
`:8501` / `:8502` / `:8503` as needed — each instance has its own
`data/lance.db`):

```bash
TOKEN=$(grep '^LANCE_ADMIN_TOKEN=' /opt/lance-dev-1/.env | cut -d= -f2-)

curl -X POST http://127.0.0.1:8502/api/models \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "slug": "flint:latest",
    "label": "Flint (MoE)",
    "provider": "ollama-umons",
    "enabled": true
  }'
```

### Colleague Guide: Querying the UMONS Dell, Adding & Removing a Model

Any colleague connected to Tailscale can interact with the UMONS Dell (NVIDIA
L40 · 48 GB) directly through the `pve-nato:11435` relay — no SSH access to
the Dell or to `pve-nato` is required.

#### 1. Query the Dell directly (Python, OpenWebUI, or `curl`)

Point any OpenAI-compatible client at `base_url="http://pve-nato:11435/v1"`
with `api_key="ollama"`:

```python
from openai import OpenAI

client = OpenAI(base_url="http://pve-nato:11435/v1", api_key="ollama")
resp = client.chat.completions.create(
    model="flint:latest",
    messages=[{"role": "user", "content": "Hello"}],
)
print(resp.choices[0].message.content)
```

#### 2. List, pull, or delete models on the Dell

```bash
# Check installed Ollama version (some newer models require a minimum Ollama version)
curl --noproxy '*' -s http://pve-nato:11435/api/version

# List models currently installed on the Dell
curl --noproxy '*' -s http://pve-nato:11435/v1/models | jq .

# Pull a new model onto the Dell (coordinate with the team; check VRAM <= 48 GB & disk first)
curl --noproxy '*' http://pve-nato:11435/api/pull -d '{"name": "model-name:tag"}'

# Delete an unused model from the Dell to free disk space
curl --noproxy '*' -X DELETE http://pve-nato:11435/api/delete -d '{"name": "old-model:tag"}'
```

> If `api/pull` returns `model requires ollama version vX.Y.Z or newer`, ask
> the UMONS Dell administrator to upgrade Ollama on `192.168.10.12`.

#### 3. Make the new model selectable in LANCE

Each LANCE instance keeps its own local SQLite DB (`data/lance.db`), so after
pulling a model on the Dell:
- **Lab instances** (`http://nato-master:8501`, `http://lance-bravo:8501`,
  `http://lance-charlie:8501`): open **⚙️ Models** (admin session) and add the
  exact `slug` (`model-name:tag`) under **`ollama-umons`** — or call
  `POST /api/models` as shown above. Disable/remove any deleted model in the
  same panel.
- **Physical probe** (`http://lance-phys:8000`): update `LANCE_LLM_MODEL` in
  `~/lance/.env` on the Pi 5 and run `sudo docker compose restart`.

> **VRAM rule (48 GB L40):** avoid running two different large models
> concurrently during active LANCE runs, or Ollama will thrash unloading and
> reloading models between requests.

### Pipeline, Queue and Diagnostic Endpoints

![LANCE Local FIFO Run Queue](assets/lance-fifo-queue-flow.png)

*Editable source: [assets/lance-fifo-queue-flow.svg](assets/lance-fifo-queue-flow.svg).*

| Purpose | Request |
| --- | --- |
| Deployed environment / commit / scope | `GET /api/environment` |
| Pipeline status + live queue | `GET /api/pipeline/status` |
| Start (or enqueue) a run | `POST /api/pipeline/start` (`model`, `provider`, `scenario_id` or `target_network`, `submitted_by`, `enqueue_if_busy`) |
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
