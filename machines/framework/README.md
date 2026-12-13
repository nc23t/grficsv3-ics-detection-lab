# Framework laptop (Wi-Fi only, Fedora)

Reference copies of the settings that live outside this repo on the Framework laptop. See "Running the lab on a Wi-Fi-only Fedora laptop" in the main README for the reasons behind them.

## grficsv3-framework-bridge.patch

The two local commits on the `framework-bridge` branch of GRFICSv3 (upstream Fortiphyd, not pushed there): bridge networks `br-ics`/`br-dmz` with the Docker gateway on `.254`, and every published port bound to `127.0.0.1`. Made against upstream commit `586308f`.

To restore on a fresh clone:

```bash
cd ~/Projects/GRFICSv3
git switch -c framework-bridge 586308f
git am ~/Projects/grficsv3-ics-detection-lab/machines/framework/grficsv3-framework-bridge.patch
```

If upstream has moved on, `git am` on top of the newer commit usually works too, and stops with a conflict if the compose file changed in the same places.

## lab.conf

This laptop's settings. `scripts/lab.sh` loads it automatically because the hostname is `framework`, so there is nothing to restore. It holds no secrets; anything private goes in `~/.config/grficsv3/lab.conf` instead, which is loaded after it and wins.

## Not covered here

`/etc/suricata/suricata.yaml` changes (listed in the main README), the deployed `/etc/suricata/rules/local.rules`, the read ACL on `/var/log/suricata`, the `.venv`, and the API key in `.env`.
