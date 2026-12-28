"""Send serious alerts to your own Discord or Slack channel.

    python scripts/connect_alerts.py         asks for the webhook address and saves it in .env on this computer
    python scripts/connect_alerts.py --off   stops the alerts

Discord: right-click a channel, Edit Channel, Integrations, Webhooks, New Webhook, Copy Webhook URL.
The address works like a password. It stays in .env and is never shown in AegisAI.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from urllib.parse import urlsplit

from connect_ai import ENV, put

HOSTS = ("discord.com", "discordapp.com", "hooks.slack.com")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--off", action="store_true", help="stop sending alerts")
    ap.add_argument("--lab", action="store_true", help="also send alerts from the practice lab")
    args = ap.parse_args()
    if not ENV.exists():
        sys.exit("There is no .env file yet. Run this first: python scripts/setup_env.py")
    if args.off:
        put({"AEGIS_ALERT_WEBHOOK_URL": ""})
        sys.exit("Alerts are off. Now run: docker compose up -d")
    print("Paste the webhook address and press Enter. It stays hidden while you paste, which is normal.")
    address = getpass.getpass("Webhook address: ").strip()
    try:
        url = urlsplit(address)
        host = url.hostname or ""
    except ValueError:
        sys.exit("That is not a web address. Nothing was changed.")
    if url.scheme != "https" or any(c.isspace() or c in "\"'$`\\" for c in address):
        sys.exit("The address must start with https:// and have no spaces or quotes. Nothing was changed.")
    if host not in HOSTS and not host.endswith((".discord.com", ".slack.com")):
        print("Note: this is not a Discord or Slack address, so AegisAI will send it plain JSON.")
    put({"AEGIS_ALERT_WEBHOOK_URL": address, "AEGIS_ALERT_LAB": "true" if args.lab else "false"})
    print("Saved in .env. Now run: docker compose up -d\nThen sign in as admin@aegis.local, open Settings and press Send a test alert.")


if __name__ == "__main__":
    main()
