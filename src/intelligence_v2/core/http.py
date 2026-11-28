import requests
SESSION = requests.Session()
SESSION.headers.update({"User-Agent":"NULLYSIS/2.0 (security research; contact: local-user)"})
def get_json(url, params=None, timeout=4, headers=None):
    try:
        r = SESSION.get(url, params=params, timeout=timeout, headers=headers)
        r.raise_for_status()
        return {"status":"ok","data":r.json(),"url":r.url}
    except Exception as e:
        return {"status":"unavailable","error":type(e).__name__ + ": " + str(e)[:180],"url":url}
