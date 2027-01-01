# Move existing data into volumes

For the person who updates an installation that keeps its data in the folder `instance` next to the code. Do this once, **before** the
first deploy of the new version. A new installation does not need it.

> [!CAUTION]
> Do you merge the new version into `main` yourself? Do [step 1](#the-steps) **before the merge**. With automatic deploys on, the merge
> itself starts the first deploy, and on Dokploy that deletes the data.

## Do you need this?

Run this on the Docker host:

```bash
docker inspect -f '{{range .Mounts}}{{.Type}} {{.Destination}}{{println}}{{end}}' \
  $(docker ps -q --filter label=com.aiguardrails.service=web)
```

If it prints `volume /app/instance`, there is nothing to do. If it says `requires at least 1 argument`, the app is not running: start
it with `docker start` and its name, not with a new deploy. Otherwise follow all steps below, **in this order**. The script copies the
data out of the running old container. Once a deploy has replaced that container, there is nothing left to copy.

## The steps

1. **Stop automatic deploys**, before the new version is merged into `main`. In Dokploy, switch off Auto Deploy for this service. Do not
   press Deploy yet. The old container must keep running.

2. **Get the script**, on the Docker host. It is one file and needs only Docker. Before the merge it is not on `main` yet: then put the
   name of the branch of the pull request in place of `main`.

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

5. **Check the settings**, in `.env` or in the environment in Dokploy. Go through the list "Before you update" in the
   [changelog](../CHANGELOG.md#before-you-update). These can lock people out:

   - `DEFAULT_ADMIN_PASSWORD`: the example `change_me_please` no longer signs in. Put a value that contains `$` in single quotes.
   - `APP_ORIGIN`: behind a proxy or a tunnel, set it to the address you open.
   - `APP_BIND=0.0.0.0`: needed when other computers open port 9000 of this host directly. It does nothing with Dokploy.

   Remove a line `RATE_LIMIT_STORAGE=redis...`. If you use Gateway Mode, add `GATEWAY_MODE_ENABLED=true`. If you gave the script
   `--prefix`, set `VOLUME_PREFIX` to the same value.

6. **Merge, and wait for the new image.** If the new version is not in `main` yet, merge it now. On GitHub, under Actions, the latest run
   for `main` must be green.

7. **Deploy once.** Press Deploy in Dokploy, or run `git pull` and `docker compose up -d`. Behind the nginx of
   this repository, use `make prod` instead of the second command.

   A warning that a volume already exists but was not created by Docker Compose is expected. If Compose asks whether to create a
   volume again, answer no.

8. **Check.** Sign in, compare the number of entries in Logs, and run one scan to see that the saved keys work.

9. **Tidy up.** Switch automatic deploys on again. Remove the old Redis containers; the script printed how to find them.

## If something goes wrong

| If this happens | Do this |
|---|---|
| The script says `STOPPED` | It did not change the old container. Read the lines below the word, fix that, and start again at step 3. |
| More than one container is found | Name the right one: `--container NAME`. |
| You deployed before step 4, and the old container still runs | Go to step 3 now. |
| You deployed before step 4 with Dokploy, and the old container is gone | The data went with the old folder. Only a backup of your own can bring it back. |
| You deployed before step 4 on a host that you update yourself | The data is still in the folder `instance`. Do not delete it, and follow [the next section](#you-updated-first-and-the-folder-instance-is-still-there). |
| `git pull` says that local changes would be overwritten | For `data/triggers.json`, run `git checkout -- data/triggers.json`. Your copy is in the backups volume since step 4. For another file, such as `nginx/nginx.conf`, save your copy in another folder first, then do the same. |
| The app answers on the server itself, but not from other computers | Set `APP_BIND=0.0.0.0` and run `docker compose up -d` again. For a tunnel in a container of its own, see [A Cloudflare tunnel](DEPLOYMENT.md#a-cloudflare-tunnel). |
| The deploy stops with `has active endpoints`, and the app is down | The old Redis containers still use the network. Remove them with `docker rm -f` and their names (`docker ps` lists them), then deploy again. Your data is safe in the volumes. |
| You want to go back to the old version | Get the old code. In its `docker-compose.yml`, replace `latest` in the line `image:` of `web` with the full id of that commit; otherwise it fetches the new image, which does not run with the old code. The old version does not read the volumes: with Dokploy it starts empty, elsewhere it uses the folder `instance` again. |

## You updated first, and the folder instance is still there

This puts the old data into the volumes. **What was saved since the update is lost**, so do it only if that does not matter. Run it in
the folder of the app.

1. Check that the old database is there, and make a copy of the folder:

   ```bash
   ls -l instance/demo_logs.db
   cp -r instance instance-copy
   ```

   Stop here if the file is not found.

2. Stop the new version, with `docker compose down`, or `make down` behind the nginx of this repository. Then delete its volumes. This
   cannot be undone:

   ```bash
   docker volume rm ai-guardrails-demo-instance ai-guardrails-demo-logs ai-guardrails-demo-backups ai-guardrails-demo-models
   ```

3. Start a container that only holds the old folders, and copy out of it:

   ```bash
   docker run -d --name old-data --user 0:0 --entrypoint sleep \
     -v "$PWD/instance:/app/instance" -v "$PWD/logs:/app/logs" \
     -v "$PWD/backups:/app/backups" -v "$PWD/models_cache:/app/models_cache" \
     ghcr.io/alshawwaf/ai-guardrails-demo:latest infinity
   bash scripts/migrate_to_volumes.sh --container old-data
   ```

4. When it says `Done.`, remove that container with `docker rm -f old-data`. Then go on with step 5 of [the steps](#the-steps). Delete
   `instance-copy` when all is well: it holds keys.

## Not confirmed on a real server

The script is tested with a stand-in for Docker. Nobody has yet confirmed on a real host: the move itself, above all with Dokploy; the
repair after an update that came first; and the way back to the old version. If you can reach the folder
`instance`, copy it to a safe place first.
