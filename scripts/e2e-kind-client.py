"""Run inside the authorized kind test client. Never print issued tokens."""

import base64
import json
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

public = "http://attestation-gateway"
http = public + "/attestation/api/v1"
https = "https://attestation-gateway:8443/attestation/api/v1"
tls = ssl.create_default_context(cafile="/tmp/tls.crt")


def exchange(audience, proof):
    call = urllib.request.Request(http + "/exchange", headers={
        "Origin": "http://localhost:8080", "Content-Type": "application/json",
    }, data=json.dumps({"appId": "dev", "audience": audience, "proof": proof}).encode())
    with urllib.request.urlopen(call, timeout=5) as response:
        return json.load(response)["token"]


def introspect(token, client, bad_secret=False):
    secret = Path("/tmp/" + client).read_text()
    if bad_secret:
        secret = "incorrect"
    credentials = base64.b64encode((client + ":" + secret).encode()).decode()
    call = urllib.request.Request(https + "/introspect", headers={
        "Authorization": "Basic " + credentials,
        "Content-Type": "application/x-www-form-urlencoded",
    }, data=urllib.parse.urlencode({"token": token}).encode())
    try:
        with urllib.request.urlopen(call, timeout=5, context=tls) as response:
            assert response.headers["Cache-Control"] == "no-store"
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


def forward(token, audience):
    call = urllib.request.Request(http + "/verify/" + audience, headers={"X-Attestation-Token": token})
    try:
        with urllib.request.urlopen(call, timeout=5) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def wait_for_gateway(mode, with_tls):
    deadline = time.monotonic() + 60
    successes = 0
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(public + "/readyz", timeout=2) as response:
                assert json.load(response) == {"mode": mode, "status": "ready"}
            if with_tls:
                try:
                    with urllib.request.urlopen(https + "/introspect", context=tls, timeout=2):
                        raise AssertionError("introspection accepted GET")
                except urllib.error.HTTPError as response:
                    assert response.code == 405
            successes += 1
            if successes == 5:
                return
        except (OSError, AssertionError):
            successes = 0
        time.sleep(1)
    raise RuntimeError(f"Gateway service did not converge to {mode} mode")


def check_standby():
    wait_for_gateway("standby", with_tls=True)
    with urllib.request.urlopen(public + "/healthz", timeout=2) as response:
        assert response.status == 200
    assert introspect("unused", "backend-a") == (401, {"error": "invalid_client"})
    try:
        exchange("api-a", "standby-must-not-issue")
    except urllib.error.HTTPError as error:
        assert error.code == 403 and json.load(error) == {"error": {"code": "ORIGIN_DENIED"}}
    else:
        raise AssertionError("standby issued a token")
    assert forward("unused", "api-a") == 404
    print("Kind standby probes, TLS introspection authentication and token rejection passed.")


def check_http_only():
    wait_for_gateway("active", with_tls=False)
    token = exchange("api-a", "stage-disabled")
    assert forward(token, "api-a") == 204
    try:
        urllib.request.urlopen(http + "/introspect", timeout=2)
    except urllib.error.HTTPError as error:
        assert error.code == 404
    else:
        raise AssertionError("introspection was present on the HTTP listener")


if sys.argv[1:] == ["standby"]:
    check_standby()
    sys.exit(0)
if sys.argv[1:] == ["http-only"]:
    check_http_only()
    sys.exit(0)

wait_for_gateway("active", with_tls=True)
token = exchange("api-a", "stage-direct")
assert introspect(token, "backend-a", bad_secret=True) == (401, {"error": "invalid_client"})
assert introspect(token, "backend-b") == (200, {"active": False})
status, body = introspect(token, "backend-a")
assert status == 200 and body["active"] and body["single_use"] and body["aud"] == "api-a"
assert forward(token, "api-a") == 401
assert introspect(token, "backend-a") == (200, {"active": False})
token = exchange("api-b", "stage-reusable")
for _ in range(2):
    status, body = introspect(token, "backend-b")
    assert status == 200 and body["active"] and not body["single_use"]
    assert forward(token, "api-b") == 204
print("Kind shared verification, TLS and replay checks passed.")
