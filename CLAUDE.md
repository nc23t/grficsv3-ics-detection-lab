# CLAUDE.md

This repo is worked on from more than one machine (a desktop PC on wired macvlan, and a Framework laptop on Wi-Fi with Docker bridges). GitHub is the single source of truth for code. Read this before changing anything.

## Sync workflow

* Start of every session: run `scripts/lab.sh sync`. It refuses to pull over uncommitted work, pulls fast-forward only, reinstalls packages if `requirements.txt` changed, flags a pipeline restart if the pipeline code changed, compares `local.rules` with the copy Suricata loads, and reports unpushed commits.
* End of every session: commit and push. Never leave work on one machine and start editing on the other.
* If `sync` says the pull failed, both machines have diverged. Stop and show the user `git status` and `git log --oneline --graph --all -10`; do not force anything.
* Ask before pushing, unless the user has already said to push in the current request.

## What goes where

* Code shared by every machine (pipeline, dashboard, `scripts/`, evals, `local.rules`, docs): in git.
* Machine-specific settings: `machines/<hostname>/lab.conf`, loaded automatically by `scripts/lab.sh` (hostname from `hostname -s`). A machine with no folder uses the built-in defaults, which are the wired macvlan/eno1 setup. Never hardcode a machine's interface, path, or docker command in shared code; add a setting with a default that keeps current behaviour.
* Private per-machine overrides: `~/.config/grficsv3/lab.conf` (outside the repo, wins over the repo file).
* Secrets: never in git. The API key is in `.env` (laptop) or `~/.config/grficsv3/env` (PC). Never read or print them.
* System config outside the repo (`/etc/suricata/suricata.yaml`, the deployed `local.rules`, log ACLs, `.venv`): per machine. Document changes to them in `machines/<hostname>/README.md`.
* GRFICSv3 (the simulation) is upstream Fortiphyd and is never pushed to. Local changes to it are kept as a patch in `machines/<hostname>/`.

## Pipeline settings

`scripts/lab.sh` exports these to `ics_alert_pipeline.py`. When running the pipeline by hand, export them yourself.

* `MODBUS_READ_MODE`: `docker` (default, reads via `docker exec` into kali) or `host` (reads from the host's ICS address).
* `MODBUS_READ_SOURCE_IP`: host-mode read address; alerts from it to the PLC are dropped.
* `ALERT_GROUP_BY`: `flow` (default) or `tuple` (when Suricata sees one packet on two interfaces).
* `SURICATA_IFACES`: shown on the dashboard.

## Checks before committing pipeline changes

* `python evals/run_evals.py` (needs the API key in the environment; with host-mode reads on the laptop, set `MODBUS_READ_MODE=host`).
* Changes must keep the defaults working on the machine without a `lab.conf`.

## Writing style for docs

No "About me" or "What I Learned" sections, and no em dashes.
