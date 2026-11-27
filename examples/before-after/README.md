# Before / after examples

Three small, reproducible cases. Each one starts a pinned container with a risky setting, scans it with
`defensive-ai`, fixes the setting, scans again, and prints what went away in plain English.

```bash
./run-all.sh                 # all three (about 15 s once the images are pulled)
./ssh-config/run.sh          # or one case at a time (bash <case>/run.sh works too)
```

Needs Linux, Docker and python3. Each run rewrites `before.txt`, `after.txt` (the full `defensive-ai`
report) and `summary.txt` (the difference) in the case folder. The files committed here are from a real run on
2026-11-27.

| Case | Before | After | Caught in BEFORE, gone in AFTER |
|---|---|---|---|
| [`ssh-config/`](ssh-config/) | `PermitRootLogin yes`, `PasswordAuthentication yes`, `MaxAuthTries` unset (default 6) | `PermitRootLogin no`, `PasswordAuthentication no`, `MaxAuthTries 3` | CRITICAL root login allowed; WARNING password login allowed; WARNING too many login tries ([summary](ssh-config/summary.txt)) |
| [`docker-api/`](docker-api/) | `dockerd -H tcp://0.0.0.0:2375 --tls=false` | `dockerd -H unix:///var/run/docker.sock` | CRITICAL unencrypted Docker API reachable from the network ([summary](docker-api/summary.txt)) |
| [`redis-exposed/`](redis-exposed/) | `redis-server --bind 0.0.0.0` | `redis-server --bind 127.0.0.1` | CRITICAL Redis reachable from the network ([summary](redis-exposed/summary.txt)) |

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
socket tables and its SSH server config, via `docker exec cat`; no private keys) into a temp folder and runs
`defensive-ai scan --root <folder> --no-banners`. That is the same code path as scanning a mounted disk.

- **Isolated on purpose.** Every container runs with `--network none`, so nothing can reach the exposed
  Docker API, Redis or SSH, even for the few seconds they run. The scanner still sees them listening on
  every interface (`0.0.0.0` / `::`) inside the container, which on a networked machine means reachable.
- **Real configs.** The SSH case starts the image's own sshd with the copied-in config, and `sshd -t` must
  accept it first. The images are pinned by digest: `linuxserver/openssh-server` (same as `demo.sh`),
  `docker:27-dind`, `redis:7.4-alpine`.
- **`docker-api/` needs `--privileged`** (it runs a Docker daemon inside a container, the official
  `docker:dind` image, about 390 MB). Skip that case if you'd rather not run a privileged container.
- **Port-based.** defensive-ai flags port 2375 / 6379 by port number and listening address; it does not
  talk to the Docker or Redis API.
- **"No active firewall"** appears in both runs because the snapshot folder has no firewall config. It is
  not part of these examples.

## Dropped: missing firewall vs firewall rule

Not included, because it can't be shown honestly in a container. With `--root`, the firewall check only
reads config files (`/etc/ufw/ufw.conf` with `ENABLED=yes`, or `/etc/nftables.conf` with a `drop` policy). The
live ruleset check (`nft list ruleset` / `iptables -S`) runs only when scanning the real host as root. An
"after" folder with a config file would pass without proving any firewall is running, and changing the host's
firewall to stage a demo isn't safe. On a real machine, `sudo defensive-ai scan` checks the live rules.
