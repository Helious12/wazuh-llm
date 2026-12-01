# Grok / MCP / Wazuh

## Real Indexer connection

Edit `.env` locally (never share passwords in chat):

```dotenv
WAZUH_MODE=real
WAZUH_INDEXER_URL=https://192.168.65.3:9200
WAZUH_INDEX=wazuh-alerts-*
WAZUH_USERNAME=admin
WAZUH_PASSWORD='your-password'
WAZUH_VERIFY_TLS=1
WAZUH_CA_CERT=/app/certs/root-ca.pem
USE_REAL_GROK=0
```

Single quotes prevent Compose interpolation of dollar signs in passwords.
Prefer an account with read-only access to wazuh-alerts-* for regular use.
Copy the public CA certificate /etc/wazuh-indexer/certs/root-ca.pem from the VM
into certs/root-ca.pem. Do not copy private keys. The server certificate must
include 192.168.65.3 in its SAN, or use a resolvable hostname matching the certificate.
For a temporary lab test equivalent to curl -k, set WAZUH_VERIFY_TLS=0 and
leave WAZUH_CA_CERT empty. This disables certificate verification; do not use
this setting in production.

```powershell
docker compose build
docker compose up -d mcp-server
docker compose run --rm agent-client
```

Press Enter. With USE_REAL_GROK=0 the client calls search_recent_alerts for the
last 24 hours (10 results); the entered question is not interpreted. A real
Indexer response has demo=false. Empty results can mean no matching events.
To test directly from the container without Grok:

```powershell
docker compose exec mcp-server python -c "from mcp_server import search_recent_alerts; import json; print(json.dumps(search_recent_alerts(hours=168, limit=1), ensure_ascii=False, indent=2))"
```

After editing .env run docker compose up -d mcp-server again.
HTTP 401 means authentication failure; 403 means insufficient permissions.
Connection errors require checking Docker-to-VM routing, TLS CA/SAN and firewall.
See docker compose logs --tail=50 mcp-server for errors.

## Modes and tools

WAZUH_MODE=mock returns explicitly labeled simulated data without Indexer access.
Real mode never substitutes fake or empty results for connection errors.
search_recent_alerts(hours, limit) returns all alert types, newest first (1-50).
search_ssh_failed_logins(srcip, hours) filters SSH authentication failures (up to 20).
Both use timestamp and allow 1-168 hours. Results are bounded, not full-history exports.

USE_REAL_GROK=1 enables question interpretation with XAI_API_KEY and GROK_MODEL.
This sends questions and selected alert fields to xAI. Full log bodies are excluded,
but IP addresses and machine names may still be sensitive.
MCP port 8000 is only exposed inside Compose and has no separate HTTP authentication.

API reference: https://documentation.wazuh.com/current/user-manual/indexer-api/use-case.html

## Checks

```powershell
python -m unittest discover -s tests -v
docker compose down
```

If Vietnamese terminal input fails, run chcp 65001 before starting the client.
