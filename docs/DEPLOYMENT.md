# Deployment

For the person who runs the app on a server: start it, put it behind HTTPS, keep its data safe, and update it.

> [!CAUTION]
> Does this app already run on your server, with its data in the folder `instance` next to the code? Then do
> [the one-time move](#one-time-move-of-existing-data) **before** you update. Updating first can delete the database and the saved keys.

![Browsers reach a proxy, which forwards to the web container. The data is in four Docker volumes.](images/deployment.svg)

## Start it on one host

You need Docker with Compose 2.24 or later. The commands are for Linux, macOS and Git Bash.

1. Get the code and make your settings file.

   ```bash
   git clone https://github.com/alshawwaf/ai-guardrails-demo.git
   cd ai-guardrails-demo
   cp .env.example .env
   ```

2. Open `.env` and set `DEFAULT_ADMIN_EMAIL` and `DEFAULT_ADMIN_PASSWORD`. Choose a long password.
3. Start it.

   ```bash
   docker compose up -d
   ```

4. Open `http://localhost:9000`, sign in, and enter your keys on the Settings page.

Port 9000 is open to your whole network, without HTTPS. That is fine on a laptop. On a server, use one of the next
sections.

| I want to | Command | The same with make |
|---|---|---|
| see whether it is up | `docker compose ps` | `make health` |
| read the log | `docker compose logs -f web` | `make logs` |
| stop it and keep the data | `docker compose down` | `make down` |
| delete everything | | `make destroy-data CONFIRM=yes` |

`make help` lists all commands. Never add `-v` to `docker compose down`: it deletes the volumes.

## Put it behind HTTPS

The app itself speaks plain HTTP. Choose one way in, and make sure that nobody can go around it.

| Way in | Start | Proxies to trust |
|---|---|---|
| [nginx from this repository](#nginx-from-this-repository) | `make prod` | 1, set for you |
| [A Cloudflare tunnel](#a-cloudflare-tunnel) | `docker compose up -d` | 0, set for you |
| [Dokploy](#dokploy) | its Deploy button | 1, the default |
| [A proxy of your own](#a-proxy-of-your-own) | `docker compose -f docker-compose.yml up -d` | 1, or the number you have |

"Proxies to trust" is `TRUSTED_PROXY_HOPS`. It decides whose word the app takes for the address of a visitor. To check it,
sign in and look at the last line of the security log. It should show the address of your own computer or network:

```bash
docker compose exec web tail -n 1 /app/logs/security.log
```

With a Cloudflare tunnel and 0 trusted proxies it shows an address of Docker or of the tunnel. That is expected, and visitors
still do not share one sign-in limit.

### nginx from this repository

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d
```

This is `make prod`. nginx answers on port 80, and port 9000 is closed. For HTTPS:

1. Put the certificate in `nginx/ssl/server.crt` and its key in `nginx/ssl/server.key`.
2. In `nginx/nginx.conf`, remove the `#` in front of the second server.
3. In `docker-compose.prod.yml`, remove the `#` in front of the line with port 443.
4. Set `SESSION_COOKIE_SECURE=true` in `.env`.
5. Run `make prod` again.

Set `COMPOSE_FILE` as `.env.example` shows, so that plain `docker compose` commands include nginx too.

### A Cloudflare tunnel

1. Start the app with `docker compose up -d`.
2. Point the tunnel at `http://localhost:9000`.
3. Set `APP_ORIGIN` in `.env` to the public address, exactly as the browser shows it and without a path:
   `APP_ORIGIN=https://demo.example.com`.
4. Run `docker compose up -d` again, and block port 9000 in the firewall of the host.

`APP_ORIGIN` is needed because the browser says `https` while the tunnel hands the app plain `http`. Without it the app can take its
own pages for another site and refuse to save anything.

### Dokploy

1. Create a service of the type Compose from this repository, with the file `./docker-compose.yml`.
2. In its environment, enter at least `DEFAULT_ADMIN_EMAIL` and `DEFAULT_ADMIN_PASSWORD`, and `APP_ORIGIN` with the public
   address.
3. Add the domain: service `web`, port `9000`, HTTPS on.
4. Deploy, open the domain and sign in.

Dokploy deletes the code folder at every deploy. That is why all data is in volumes. Do not replace them with folders.

### A proxy of your own

`docker-compose.yml` alone publishes no port. Connect your proxy to the Docker network `guardrails-network` and forward to
`http://web:9000`. The proxy must

- write `X-Forwarded-For` itself, and pass the host and the scheme of the browser (`X-Forwarded-Host`, `X-Forwarded-Proto`);
- wait long enough for a slow model: at least as long as `OLLAMA_TIMEOUT`;
- accept requests of 2 MB.

With two proxies in a row, set `TRUSTED_PROXY_HOPS=2`. Do not trust any proxy while visitors can reach port 9000
directly: they could then choose the address that the sign-in limit counts.

## Show it inside a portal

Another site may show the app in a frame only when you allow it:

```ini
FRAME_ANCESTORS=https://portal.example.com
```

Signing in inside the frame works only when both are on the same site, for example `portal.example.com` and
`demo.example.com`. Otherwise the browser does not send the cookie. A proxy that replaces the header
`Content-Security-Policy` also replaces this setting.

## Where the data is

| Volume | In the container | Holds |
|---|---|---|
| `ai-guardrails-demo-instance` | `/app/instance` | database with Logs and saved settings, and the key files |
| `ai-guardrails-demo-logs` | `/app/logs` | `application.log`, `security.log`, run logs and rollback points of Gateway Mode |
| `ai-guardrails-demo-backups` | `/app/backups` | the backups |
| `ai-guardrails-demo-models` | `/app/models_cache` | LLM Guard models, downloaded from the Benchmarking page |

Do not change the volume entries in `docker-compose.yml` on a running system. Compose may offer to create a volume again, and
that deletes what is in it.

## Back up and restore

The service `backup` writes one backup a day into the backups volume and keeps the newest 14. A backup holds the database,
the key files and the rollback points of Gateway Mode. It does not hold the log files and the models.

> [!IMPORTANT]
> A backup contains your API keys and the key that opens them. Store it like a password. The backups are on the
> same host as the data, so copy one somewhere else from time to time.

| I want to | Command |
|---|---|
| back up now | `make backup` |
| copy the newest backup to `backups/` here | `make backup-download` |
| put a backup back | `make restore FILE=backups/NAME.tar.gz` |

A restore stops the app, checks the backup, puts it in place and starts the app again. The files it replaces stay in
a folder `before-restore-...` in the backups volume. They hold keys too: delete the folder when all is well.

If you set `SETTINGS_ENCRYPTION_KEY` in `.env`, that key is not in the backup. Keep `.env` as well.

**Without make, or with Dokploy.** These commands find the containers by their labels:

```bash
WEB=$(docker ps -q --filter label=com.aiguardrails.service=web)
BACKUP=$(docker ps -q --filter label=com.aiguardrails.service=backup)

# Back up now, and copy all backups to this folder
docker exec "$BACKUP" python scripts/backup.py
docker cp "$BACKUP:/app/backups" ./guardrails-backups

# Restore: put the name of the file in the second line
docker stop "$WEB"
docker exec -i "$BACKUP" python scripts/restore.py --yes - < guardrails-backups/NAME.tar.gz
docker start "$WEB"
```

## Update

1. Make a backup: `make backup`.
2. Get the new files and the new image:

   ```bash
   git pull
   docker compose up -d
   ```

   Behind nginx, use `make prod` instead of the second command. With Dokploy, press Deploy.
3. Sign in and run one prompt.

To stay on one version, set `APP_TAG` in `.env` to a version or to the full id of a commit. Set it to the previous one to
go back.

## One-time move of existing data

**Only for an installation that keeps its data in the code folder.** To find out, run this on the Docker host:

```bash
docker inspect -f '{{range .Mounts}}{{.Type}} {{.Destination}}{{println}}{{end}}' \
  $(docker ps -q --filter label=com.aiguardrails.service=web)
```

If it prints `volume /app/instance`, there is nothing to do. Otherwise follow all steps, **in this order**. The script copies the
data out of the running old container. Once a deploy has replaced that container, there is nothing left to copy.

1. **Stop automatic deploys.** In Dokploy, switch off Auto Deploy for this service. Do not press Deploy yet. The old container must
   keep running.

2. **Get the script**, on the Docker host. It is one file and needs only Docker.

   ```bash
   curl -fsSLO https://raw.githubusercontent.com/alshawwaf/ai-guardrails-demo/main/scripts/migrate_to_volumes.sh
   ```

3. **Try it.** This changes nothing.

   ```bash
   bash migrate_to_volumes.sh --dry-run
   ```

   Go on only when the last line is `Dry run: everything is ready, nothing was changed.`

4. **Copy the data.** The script checks the copy against the original.

   ```bash
   bash migrate_to_volumes.sh
   ```

   Go on only when it says `Done. The data is in the volumes ...`. What is logged after this moment is not copied, so do the
   next steps soon.

5. **Check the settings.** If `.env` has a line `RATE_LIMIT_STORAGE=redis...`, remove it. If you use Gateway Mode, add
   `GATEWAY_MODE_ENABLED=true`. If you gave the script `--prefix`, set `VOLUME_PREFIX` to the same value.

6. **Check that the new image is published.** On GitHub, under Actions, the latest run for `main` must be green.

7. **Deploy once.** Press Deploy in Dokploy, or run `git pull` and `docker compose up -d`.

8. **Check.** Sign in, compare the number of entries in Logs, and run one scan to see that the saved keys work.

9. **Tidy up.** Switch automatic deploys on again. Remove the old Redis containers; the script printed how to find them.

| If this happens | Do this |
|---|---|
| The script says `STOPPED` | It did not change the old container. Read the lines below the word, fix that, and start again at step 3. |
| More than one container is found | Name the right one: `--container NAME`. |
| You deployed before step 4 | If the old container still runs, go to step 3 now. If not: on Dokploy the data is gone with the folder. On a host that you update yourself the folder `instance` is still there. Keep it, start the old version again, and go to step 3. The script refuses volumes that already hold data and names the command that removes them. |
| You go back to the old version | It starts with an empty database, because it does not read the volumes. The data stays in them for the new version. |

## Redis (optional)

You do not need it. The app is one process and counts its limits in memory; a restart sets the counts to zero. To keep
them across restarts, set two values in `.env`, with a password of letters and digits:

```ini
REDIS_PASSWORD=YOUR_PASSWORD
RATE_LIMIT_STORAGE=redis://:YOUR_PASSWORD@redis:6379/0
```

Then start with `docker compose --profile redis up -d`. When Redis is away, the app counts in memory and says so in
the log. Redis is never published to the network.

Run one `web` container only. Gateway Mode and running jobs live in the memory of that process.

## A lab host behind a Check Point gateway

Gateway Mode has its own installer, which runs one container with its data in folders beside the code. See
[GATEWAY_MODE.md](GATEWAY_MODE.md). To back up that container into `backups/`:

```bash
docker exec aiguard-web python scripts/backup.py
```

## If it does not work

| What you see | What to do |
|---|---|
| "Set DEFAULT_ADMIN_PASSWORD ..." at the sign-in | Set it in `.env`, then run `docker compose up -d`. |
| A change in `.env` has no effect | Run `docker compose up -d`, not `restart`. A value saved on the Settings page wins over `.env`. |
| "Cross-origin request refused" | Set `APP_ORIGIN` to the address in the address bar. The message and the log name the exact value. |
| "Too many sign-in attempts" | Wait a minute. If it hits people who did nothing wrong, check `TRUSTED_PROXY_HOPS`. |
| Ollama cannot be reached from Docker | On Linux, Ollama listens only to its own computer at first. Let it listen on the Docker network too; its setting is `OLLAMA_HOST`. |
| `web` stays at `health: starting` | The first start can take more than a minute on a small machine. If it becomes `unhealthy`, read `docker compose logs web`. |
| `backup` is `unhealthy` | The newest backup is older than two days. Read `docker compose logs backup`. |

## Not confirmed on a real server

The files are checked by automatic tests, and the migration, backup and restore scripts are tested with stand-ins for Docker. These
parts have not been confirmed on a real host, so watch them the first time:

- a deploy and the data move on a real Dokploy host;
- the visitor address and `APP_ORIGIN` behind a real Cloudflare tunnel, and the right number of trusted proxies for a tunnel in
  front of another proxy;
- signing in inside the frame of a real portal;
- HTTPS in the nginx of this repository;
- a real Redis that fails while the app runs;
- the download of LLM Guard models into the volume.
