"""Bounded, read-only searches against Wazuh Indexer."""
import os
import ssl
import httpx


def search(query: dict) -> dict:
    url = os.getenv("WAZUH_INDEXER_URL", "").rstrip("/")
    index = os.getenv("WAZUH_INDEX", "wazuh-alerts-*")
    username = os.getenv("WAZUH_USERNAME", "")
    password = os.getenv("WAZUH_PASSWORD", "")
    if not url.startswith("https://") or not username or not password:
        raise ValueError("Real Wazuh requires HTTPS URL, WAZUH_USERNAME and WAZUH_PASSWORD in .env")
    if any(c in index for c in "/?#"):
        raise ValueError("Invalid WAZUH_INDEX")
    verify = os.getenv("WAZUH_VERIFY_TLS", "1")
    if verify not in ("0", "1"):
        raise ValueError("WAZUH_VERIFY_TLS must be 0 or 1")
    ca = os.getenv("WAZUH_CA_CERT", "")
    context = ssl.create_default_context(cafile=ca or None) if verify == "1" else False
    try:
        with httpx.Client(verify=context, timeout=20, trust_env=False) as client:
            response = client.post(
                f"{url}/{index}/_search", json=query, auth=(username, password)
            )
            response.raise_for_status()
            data = response.json()
    except httpx.HTTPStatusError as exc:
        raise RuntimeError(f"Wazuh HTTP {exc.response.status_code}: check credentials, index permissions and query") from None
    except httpx.RequestError:
        raise RuntimeError("Cannot connect to Wazuh: check container network, TLS certificate and URL") from None
    except ValueError:
        raise RuntimeError("Wazuh returned invalid JSON") from None
    if data.get("timed_out") or data.get("_shards", {}).get("failed", 0):
        raise RuntimeError("Wazuh search incomplete: timeout or failed shards")
    hits = data["hits"]
    return {
        "demo": False, "index": index,
        "total": hits.get("total", 0),
        "returned_count": len(hits["hits"]),
        "alerts": [hit.get("_source", {}) for hit in hits["hits"]],
    }
