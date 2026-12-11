import requests


def fetch_fx_rate(base_url, currency, timeout=3.0):
    code = (currency or "").strip().upper()
    if len(code) != 3 or not code.isalpha():
        raise ValueError("currency must be a 3-letter ISO code")
    url = f"{base_url.rstrip('/')}/rates/{code}"
    resp = requests.get(url, timeout=timeout)
    if resp.status_code != 200:
        raise RuntimeError(f"Upstream FX rate feed returned HTTP {resp.status_code}")
    return resp.json()
