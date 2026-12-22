# Personal MCP host

A single Hetzner VM that gives gemini.google.com code sandboxes over MCP. The sandboxes can test code and push branches and PRs to the GitHub repos you allow.

```
Gemini app "sandbox" ─OAuth─▶ https://<sandbox_domain>/mcp ─▶ gw-sandbox ─mTLS─▶ OpenShell gateway ─▶ sandboxes
                      └─ Google login, your email only                                  (Docker, Landlock, seccomp,
                                                                                         default-deny egress proxy)
Public: 80/443 only (Caddy). SSH: closed at the Hetzner firewall; opened to your current /32
only while `make deploy` runs (via the Hetzner API, no tunnel/VPN).
DNS: stays at your current provider; only A/AAAA for the MCP subdomain (e.g. mcp.example.com).
```

Reading GitHub from Gemini is covered by Gemini's own read-only GitHub connector. This box adds the writable part.

| Layer | Tool | Where |
|---|---|---|
| Provisioning | OpenTofu + hcloud | `infra/` |
| Config | Ansible | `ansible/` |
| Secrets | Environment variables on the deploying machine (e.g. `op run`), never in the repo | `deploy.env.example` |
| Runtime | Docker Compose | `services/` |
| Sandboxes | [NVIDIA OpenShell](https://github.com/NVIDIA/OpenShell) 0.1.8 (gateway, SDK and images pinned together) | `services/openshell/`, `services/sandbox-image/`, `services/gateway/sandbox_tools.py` |

## Sandboxes

**Tools** in the `sandbox` app: `sandbox_create`, `sandbox_create_web`, `sandbox_list`, `sandbox_exec` (bash), `sandbox_write_file`, `sandbox_read_file`, `sandbox_delete`.

**Workload image** (`services/sandbox-image`): Ubuntu 24.04 with git, gh, python3, venv/pip, node/npm and build-essential. Commands run as the unprivileged `ubuntu` user. Limits: 1 CPU and 1.5 GiB per sandbox, at most 2 sandboxes, each deleted automatically after 24 h. Sized for a CAX11 (4 GB): the stack itself peaks around 330 MiB. For heavy builds, raise `SANDBOX_MEMORY` and lower `SANDBOX_MAX` so their product stays under about 3 GiB, or upsize `server_type`.

**Network** is default-deny. There are two sandbox flavors:

| Sandbox | What it can reach |
|---|---|
| `sandbox_create` | GitHub read-only (`git`, `gh`), push + PRs on `sandbox_push_repos`, PyPI/npm |
| `sandbox_create_web` (takes a `purpose` and `hosts`, confirmation card) | PyPI/npm, plus read-only HTTP (`curl`, `python3`, `node`) to the hosts it listed — **no GitHub, no token** |

| What | Who (process) | Access |
|---|---|---|
| GitHub (`github.com`, `api.github.com`) | `git`, `gh` | Read-only: clone, fetch, REST/GraphQL reads (default sandbox only) |
| Repos in `sandbox_push_repos` | `git` | Push (`git-receive-pack`) (default sandbox only) |
| Repos in `sandbox_push_repos` | `gh` | Create/update PRs, comment (default sandbox only) |
| PyPI, npm registry | `python3`, `node`, `npm` | Read-only (both) |
| Hosts listed in `sandbox_create_web(hosts=[...])` | `curl`, `python3`, `node` | Read-only `GET`/`HEAD`/`OPTIONS` on 80/443 (web sandbox only) |

Everything else is blocked: other hosts, `curl` to the registries, writes to other repos or non-PR writes, and any non-read method on the web tier. There is no static host allowlist to maintain: the agent proposes 1-10 hosts per web sandbox and they appear as tool arguments on the approval card. The gateway validates them (bare DNS names only; exact host, `*.domain` or `**.domain`; two or more labels; no IP literals, wildcards elsewhere, or local/internal suffixes) and builds that sandbox's policy from the reviewed list only. Web read access is still an egress channel (a GET query string can carry data), which is why web sandboxes get no GitHub access. Keep `sandbox_create_web` on "Always ask" in Gemini: if its per-tool permission is set to "Allow", Gemini runs new host lists without showing the card.

**The GitHub PAT never enters a sandbox.** Sandboxes see an opaque placeholder in `GITHUB_TOKEN`/`GH_TOKEN`. OpenShell's proxy swaps in the real token only for the GitHub endpoints and processes above. The PAT only exists in `.env.openshell-setup`, which is read by a one-shot setup job that registers it with OpenShell. The internet-facing `gw-sandbox` never holds it.

**Fixed by config, not by Gemini.** The agent decides what runs inside a sandbox and chooses between two flavors (`create` / `create_web`). For `create_web` it also proposes the host list, which the gateway validates and shows on the approval card. Image, credentials, limits and the GitHub/registry rules come only from deploy-time config. MCP calls can't change them, and a web sandbox's hosts can't exceed the approved list.

## Deploy

Assumes `deploy.env`, `infra/terraform.tfvars`, `ansible/inventory/hosts.yml`, and `ansible/inventory/host_vars/mcp.yml` are already configured (copy from the `.example` templates if setting up a fresh checkout), along with your Google OAuth client, GitHub PAT, and DNS `A`/`AAAA` records pointing to the server.

```bash
make tools && make deps
```

1. **Provision / update infra** (if needed, with `HCLOUD_TOKEN` exported):
   ```bash
   make infra-init infra-plan infra-apply
   ```
2. **Converge the host and stack:**
   ```bash
   op run --env-file=deploy.env -- make deploy
   # or with plain values in deploy.env:
   set -a; source deploy.env; set +a; make deploy
   ```
   `make deploy` opens port 22 to your current IPv4 `/32` via the Hetzner API, runs `ansible-playbook site.yml`, and closes port 22 again (even if Ansible fails). Use `make deploy-stack` to redeploy only the Compose stack.
3. **Connect Gemini:** Go to `gemini.google.com` → Settings → Connected Apps → Custom apps → *Add a custom app*, enter `https://<sandbox_domain>/mcp` (or `https://<mail_domain>/mcp`) (leave *Advanced settings* empty—Gemini registers via DCR/PKCE), sign in with Google, and verify with `whoami` and a test PR push. If Gemini rejects the redirect URI, run `make logs` to inspect the `client registration refused` entry.

## Local testing

| Command | What it proves |
|---|---|
| `make check` | `tofu fmt`/`validate`, 3 offline plan tests (mocked provider: firewall surface, scoped just-in-time SSH, world-open SSH rejected), Ansible syntax, Python syntax |
| `make local-up` | Full stack, including a real OpenShell gateway, at `https://sandbox.localhost:8443/mcp` (Caddy internal CA, dummy Google creds, fake PAT) |
| `make local-smoke` | The OAuth discovery chain a spec-compliant client follows (14 checks): 401 + resource metadata, path-inserted AS metadata, PKCE, DCR, the redirect allowlist, authorize → consent, forged token rejected |
| `make local-test` | Gateway tests inside the hardened image: single-user enforcement, app selection, config attack inputs, a real `uvx` stdio backend, and sandbox adapter safety against a fake OpenShell (ownership, sizes, argv-only paths, TTL reap, limit, repo-scoped policy, web flavor with no GitHub) |
| `make local-sandbox-e2e` | The sandbox MCP tools against real OpenShell (26 checks): create; write, pip install and run; git clone; token is only a placeholder; egress blocked; non-PR writes denied; PR creation on an allowlisted repo passes policy; foreign/bad names rejected; create_web reads docs hosts and blocks other hosts/POST/GitHub; delete |
| `make local-ansible` | Converges `site.yml` twice against a systemd Ubuntu 24.04 container. It then asserts sshd, ufw, env-file perms, the stack and PAT scoping, and runs the sandbox e2e on the converged host |

None of this exercises a real Google login, a real PAT push, or Gemini itself; verify those directly from Gemini after deploying.

## Apps and backends

- **To add a backend to an existing app,** edit `services/gateway/apps/<app>.json`, then run `make deploy-stack`.
- **To add a new app** (a separate Gemini toggle), follow the checklist in [services/gateway/apps/README.md](services/gateway/apps/README.md).
- **To change what sandboxes may reach,** edit `build_policy` in `services/gateway/openshell_common.py` (network) or `services/sandbox-image/Dockerfile` (tools).
  - Policy rules match the executable path, so a new tool that needs network access must be named there too.

Rules for backends:

- Remote servers must use `https://`. Credentials come from `${UPSTREAM_*}` env vars that you add under the app's `env` in `mcp_apps`, which writes them only to that app's `.env.<app>`.
- stdio servers can only use allowlisted launchers (`uvx`). Pin package versions. They get only the env you list explicitly, plus an enforced policy that keeps uv on the image's Python.
- A backend that fails to start is logged and skipped; the gateway and the other backends keep running.

## Security model

- **Single identity.** The gateway rejects any token whose Google email isn't `allowed_email`. It fails closed: if the email claim is missing, the request is rejected too.
- **No token passthrough.** Gemini's token stops at the gateway, as the MCP authorization spec requires.
- **Client redirect allowlist.** OAuth clients can only register redirect URIs matching `allowed_client_redirect_uris` (https only). On top of that, every authorization goes through a consent page.
- **Gateway-signed tokens** use a per-app key derived from `gateway_jwt_signing_key`. Rotating the master revokes every session.
- **The OpenShell gateway controls the host Docker socket**, so treat it as root:
  - It's on no internet-facing network: an internal Compose network, plus host loopback for sandbox callbacks.
  - Every API call needs a client certificate from its own CA. Only `gw-sandbox` and the setup job have one, mounted read-only from the `openshell_client` volume.
  - Upstream's default is plaintext with no auth; this setup turns mTLS on.
- **Sandbox isolation** is OpenShell's: containers with Landlock and seccomp, an unprivileged user, and an L7 policy proxy for all egress. gVisor is installed on the host, but OpenShell's Docker driver doesn't use it.
- **Secrets** never touch the repo. Ansible reads them from the deploying machine's environment and writes them root-only (0600) to `/opt/mcp/`:
  - `.env`: the shared Google client and allowlists
  - `.env.sandbox`: the app's signing key and sandbox settings
  - `.env.openshell-setup`: the PAT
- **Containers** run with no-new-privileges. The gateway containers drop all capabilities and have read-only root filesystems.
- **Docker vs ufw.** Published ports bypass ufw. Only Caddy publishes publicly; the OpenShell port is bound to 127.0.0.1.
- **Admin access without a VPN.** Port 22 is closed at the Hetzner firewall at rest.
  - `make ssh-open`/`deploy` add one rule for your current IPv4 `/32` through the Hetzner API, and `make ssh-close` removes it. `deploy` closes it even if Ansible fails.
  - sshd is key-only, with no root login, and only `ops` may log in. ufw rate-limits port 22.
- **Prompt injection is the realistic threat.** A sandbox can push to your allowlisted repos, so anything the agent reads (issues, READMEs, web content) could steer what it pushes. Branch protection plus reviewing every PR is the control; the policy limits the blast radius to those repos. Web sandboxes can read untrusted pages but hold no GitHub access or token, so they can't read or push your private repos.

