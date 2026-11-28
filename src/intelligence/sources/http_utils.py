import requests

USER_AGENT = "NULLYSIS/1.0 (research project)"

def get_json(url, params=None, headers=None, timeout=15):
    h = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        h.update(headers)
    response = requests.get(url, params=params, headers=h, timeout=timeout)
    response.raise_for_status()
    return response.json(), response.status_code
