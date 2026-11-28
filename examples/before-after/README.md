# Before / after examples

Seven small, reproducible cases. Each one starts a pinned container with a risky setting, scans it with
`defensive-ai`, fixes the setting, scans again, and prints what went away in plain English.

```bash
./run-all.sh                 # all seven
./ssh-config/run.sh          # or one case at a time (bash <case>/run.sh works too)
```

Needs Linux, Docker and python3. Each run rewrites `before.txt`, `after.txt` (the full `defensive-ai`
report, including each finding's `Evidence:` grade) and `summary.txt` (the difference) in the case folder. The files
committed here are from a real run on 2026-11-27.

| Case | Before | After | Caught in BEFORE, gone in AFTER |
|---|---|---|---|
| [`ssh-config/`](ssh-config/) | `PermitRootLogin yes`, `PasswordAuthentication yes`, `MaxAuthTries` unset (default 6) | `PermitRootLogin no`, `PasswordAuthentication no`, `MaxAuthTries 3` | CRITICAL root login allowed; WARNING password login allowed; WARNING too many login tries ([summary](ssh-config/summary.txt)) |
| [`docker-api/`](docker-api/) | `dockerd -H tcp://0.0.0.0:2375 --tls=false` | `dockerd -H unix:///var/run/docker.sock` | CRITICAL unencrypted Docker API reachable from the network ([summary](docker-api/summary.txt)) |
| [`redis-exposed/`](redis-exposed/) | `redis-server --bind 0.0.0.0` | `redis-server --bind 127.0.0.1` | CRITICAL Redis reachable from the network ([summary](redis-exposed/summary.txt)) |
| [`ollama-exposed/`](ollama-exposed/) | `ollama serve` with the official image's own `OLLAMA_HOST=0.0.0.0:11434` | `-e OLLAMA_HOST=127.0.0.1:11434` | ACTION NEEDED Ollama API reachable from the network ([summary](ollama-exposed/summary.txt)) |
| [`mcp-http-sse/`](mcp-http-sse/) | FastMCP env `FASTMCP_TRANSPORT=sse FASTMCP_HOST=0.0.0.0` on port 8000 | `FASTMCP_HOST=127.0.0.1` | ACTION NEEDED MCP HTTP/SSE server reachable from the network ([summary](mcp-http-sse/summary.txt)) |
| [`open-webui-auth/`](open-webui-auth/) | `WEBUI_AUTH=False` on port 8080 | `WEBUI_AUTH=True` | ACTION NEEDED Open WebUI authentication disabled ([summary](open-webui-auth/summary.txt)) |
| [`openclaw-gateway/`](openclaw-gateway/) | `~/.openclaw/openclaw.json` with `gateway.bind: lan` and `auth.mode: none` on port 18789 | `bind: loopback` and `auth.mode: token` | ACTION NEEDED unauthenticated OpenClaw gateway reachable ([summary](openclaw-gateway/summary.txt)) |

Example (`ssh-config/summary.txt`):

```
Caught in BEFORE, gone in AFTER:
  [CRITICAL] SSH setting 'permitrootlogin' is risky
      why: The administrator (root) account can log in directly over the network.
      fix: Set 'PermitRootLogin no' and log in as a normal user.
  [WARNING] SSH setting 'maxauthtries' is risky
      why: Each connection may try many passwords before being cut off.
      fix: Set 'MaxAuthTries 3'.
  [WARNING] SSH setting 'passwordauthentication' is risky
      why: Password logins are allowed, so attackers can try to guess passwords.
      fix: Use SSH keys and set 'PasswordAuthentication no'.
Unchanged (present in both, not part of this example):
  [ACTION NEEDED] No active firewall was detected
  [WARNING] SSH is reachable from the network
```

## How it works (and what that means)

`defensive-ai scan` normally inspects the machine it runs on. Here the target is a container, so each script
copies out exactly what the scanner reads on a real machine (the container's `/proc/net/tcp*` / `udp*`
socket tables, its SSH server config, and each process's `/proc/<pid>/comm`, `environ` and `cmdline`, via `docker exec cat`;
no private keys) into a temp folder and runs `defensive-ai scan --root <folder> --no-banners --no-vulnhunter`. That is the same code path as scanning a mounted disk.

- **Isolated on purpose.** Every container runs with `--network none`, so nothing can reach the exposed
  Docker API, Redis, Ollama, MCP, Open WebUI, OpenClaw or SSH, even for the few seconds they run. The scanner still sees them listening on
  every interface (`0.0.0.0` / `::`) inside the container, which on a networked machine means reachable.
- **Real configs.** The SSH case starts the image's own sshd with the copied-in config, and `sshd -t` must
  accept it first. The images are pinned by digest: `linuxserver/openssh-server` (same as `demo.sh`),
  `docker:27-dind`, `redis:7.4-alpine`, `ollama/ollama`.
- **`docker-api/` needs `--privileged`** (it runs a Docker daemon inside a container, the official
  `docker:dind` image, about 390 MB). Skip that case if you'd rather not run a privileged container.
- **`ollama-exposed/` pulls a large image:** the official `ollama/ollama` image is about 3.4 GB compressed for
  amd64 (Docker Hub, 2026-11-27), so it is not run in CI; unit tests in `tests/test_ai_infra.py` cover the same
  logic. The finding cites Ollama's docs: the server binds 127.0.0.1:11434 by default and `OLLAMA_HOST` changes it
  (https://docs.ollama.com/faq#how-can-i-expose-ollama-on-my-network), and "The local API at
  `http://localhost:11434` does not require authentication" (https://docs.ollama.com/api/authentication). The
  scanner reads `OLLAMA_HOST` from the `ollama` process's environment and from systemd units; it does not call
  the Ollama API.
- **Port-based.** defensive-ai flags port 2375 / 6379 / 11434 by listening address; it does not talk to the
  Docker, Redis or Ollama API. The Docker finding quotes Docker's docs: "If steps aren't taken to secure the
  connection, it's possible for remote non-root users to gain root access on the host."
  (https://docs.docker.com/engine/daemon/remote-access/)
- **`mcp-http-sse/`, `open-webui-auth/` and `openclaw-gateway/`** use a tiny listen stub
  ([listen-stub.c](listen-stub.c)) plus the documented environment variables or config file, on
  `ubuntu:22.04` already present on the box (no new image pull). The checks are `config_observed`
  (sockets, env, config); they do not call the MCP, Open WebUI or OpenClaw APIs. Official docs cited:
  MCP Streamable HTTP (local servers SHOULD bind only to localhost)
  https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http,
  earlier HTTP+SSE transport https://modelcontextprotocol.io/specification/2024-11-05/basic/transports,
  Open WebUI `WEBUI_AUTH` https://docs.openwebui.com/reference/env-configuration/#webui_auth,
  OpenClaw port and auth https://docs.openclaw.ai/gateway/security/network-exposure and
  https://docs.openclaw.ai/gateway/config-gateway. These three are not run in CI (the existing
  workflow has no Docker step); `tests/test_ai_infra.py` covers the same logic with fixtures. Live
  run output is also under `results/raw/ai-infra/`.
- **"No active firewall"** appears in both runs because the snapshot folder has no firewall config
  (container setups show no firewall by design). It is not part of these examples.
- **Evidence grades:** every finding in these cases is `config_observed` (a listening socket, an environment
  variable or a config line read directly).

## Dropped: missing firewall vs firewall rule

Not included, because it can't be shown honestly in a container. With `--root`, the firewall check only
reads config files (`/etc/ufw/ufw.conf` with `ENABLED=yes`, or `/etc/nftables.conf` with a `drop` policy). The
live ruleset check (`nft list ruleset` / `iptables -S`) runs only when scanning the real host as root. An
"after" folder with a config file would pass without proving any firewall is running, and changing the host's
firewall to stage a demo isn't safe. On a real machine, `sudo defensive-ai scan` checks the live rules.
