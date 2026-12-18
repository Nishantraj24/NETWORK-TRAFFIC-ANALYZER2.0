"""Shared localhost client. No remote ingest destinations."""
import json
from urllib.request import Request, urlopen
from urllib.error import HTTPError


def post(port, path, payload):
    request = Request(f"http://127.0.0.1:{port}{path}", data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json", "X-NTA-Client": "local"})
    try:
        with urlopen(request, timeout=10) as response:
            return json.load(response)
    except HTTPError as error:
        raise RuntimeError(f"Server returned {error.code}: {error.read(300).decode(errors='replace')}") from error
