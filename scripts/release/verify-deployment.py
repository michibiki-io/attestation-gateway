#!/usr/bin/env python3
"""Validate the exact manifest and published digest before applying to a registered target."""

import argparse
from datetime import datetime
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

import yaml


CASES = {
    "valid": (200, None, True, "success"),
    "hostname": (403, "PROOF_INVALID", False, "denied"),
    "action": (403, "PROOF_INVALID", False, "denied"),
}


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def read_json(path):
    return json.loads(Path(path).read_text())


def canonical_origin(value):
    url = urlsplit(value)
    require(url.scheme == "https" and url.hostname and not (
        url.username or url.password or url.path or url.query or url.fragment
    ), "invalid HTTPS origin in deployment policy")
    host = url.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    return f"https://{host}" + (f":{url.port}" if url.port not in (None, 443) else "")


def gateway_policy(env, objects, browser=None):
    if "ATTESTATION_CONFIG_FILE" in env:
        maps = [o for o in objects if o.get("kind") == "ConfigMap"
                and "config.yaml" in o.get("data", {})]
        require(len(maps) == 1 and env["ATTESTATION_CONFIG_FILE"] == "/etc/attestation/config.yaml",
                "rendered Gateway ConfigMap cannot be identified")
        config = yaml.safe_load(maps[0]["data"]["config.yaml"])
    elif "ATTESTATION_CONFIG_YAML" in env:
        config = yaml.safe_load(env["ATTESTATION_CONFIG_YAML"])
    else:
        config = {"applications": [{
            "origins": env.get("ATTESTATION_ORIGINS", "").split(","),
            "audiences": env.get("ATTESTATION_AUDIENCES", "").split(","),
        }]}
    require(isinstance(config, dict), "invalid Gateway policy configuration")
    profiles = config.get("challengeProfiles", {})
    if profiles and browser is not None:
        server = config.get("server", {})
        require(config.get("version") == 2 and config.get("cookieConfigGeneration", 0) > 0
                and env.get("TRUSTED_PROXY_CIDRS"), "incomplete Cookie configuration")
        browser.update(profiles=profiles, generation=config["cookieConfigGeneration"],
                       audiences=config.get("audiences", {}), applications=config.get("applications", []),
                       bearer=any("bearer" in a.get("transports", []) for a in config.get("audiences", {}).values()),
                       base=env.get("ATTESTATION_SUBPATH", server.get("subpath", "/attestation")).rstrip("/"),
                       header=env.get("VERIFY_HEADER_NAME", server.get("verifyHeader", "X-Attestation-Token")))
    applications = config.get("applications", [])
    require(isinstance(applications, list), "invalid Gateway application list")
    if not applications and config.get("allowEmptyRegistrations") is True:
        introspection = config.get("introspection", {})
        require(config.get("audiences", {}) == {} and isinstance(introspection, dict)
                and introspection.get("clients", []) == [], "partial Gateway registration")
        return {}

    policy = {}
    for app in applications:
        for audience in app["audiences"]:
            require(bool(audience), "empty audience in deployment policy")
            policy.setdefault(audience, set()).update(canonical_origin(o.strip()) for o in app["origins"])
    require(bool(policy), "no Gateway policy found")
    return policy


def cookie_routes(browser):
    """Closed standard form contract. Keys include the role and fixed policy selector."""
    bindings = {}
    for profile, p in browser["profiles"].items():
        origin = canonical_origin(p["origin"])
        host = urlsplit(origin).hostname
        apps = [app for app in browser["applications"] if app["id"] == p["appId"]]
        require(len(apps) == 1 and apps[0].get("siteKey")
                and origin in {canonical_origin(o) for o in apps[0]["origins"]}
                and p["audiences"] and set(p["audiences"]).issubset(apps[0]["audiences"])
                and all("cookie" in browser["audiences"].get(a, {}).get("transports", ["cookie"])
                        for a in p["audiences"]), "invalid Cookie registration")
        base = browser["base"] + "/challenge/" + profile
        for role, method, path in [
            ("challenge", "GET", base), ("complete", "POST", base + "/complete"),
            ("bootstrap", "GET", base + "/bootstrap.js"), ("document", "GET", p["returnPath"]),
        ]:
            bindings[profile, role, None] = (host, path, method)
        for audience in p["audiences"]:
            bindings[profile, "api", audience] = (host, "/api/v1/" + audience, "POST")
    require(len(set(bindings.values())) == len(bindings), "ambiguous public bindings")
    return bindings


def check_cookie_route(obj, route, rules, browser, pending, expected):
    annotations = obj["metadata"]["annotations"]
    profile, role, audience = (annotations.get("attestation-gateway.io/" + field)
                               for field in ("profile", "role", "audience"))
    key = profile, role, audience
    require(key in pending and annotations.get("attestation-gateway.io/verification", "forward-auth") == "forward-auth",
            "unregistered Cookie binding or duplicate route")
    host, path, method = pending.pop(key)
    spec = obj["spec"]
    require(spec.get("entryPoints") == ["websecure"] and isinstance(spec.get("tls"), dict)
            and route.get("kind") == "Rule"
            and route["match"] == f"Host(`{host}`) && Path(`{path}`) && Method(`{method}`)",
            "Cookie route must match exact HTTPS host, path and method")
    if role not in {"document", "api"}:
        require(not route.get("middlewares") and not rules and route["services"] == [{"name": "attestation-gateway", "port": 80}],
                "public challenge must go directly to Gateway")
        return
    require(route["services"] == [{"name": "forms", "port": 80}] and len(rules) == 3
            and [set(rule) for rule in rules] == [{"headers"}, {"forwardAuth"}, {"headers"}],
            "protected route requires clean, auth and removal middleware")
    clean, auth, remove = rules[0]["headers"], rules[1]["forwardAuth"], rules[2]["headers"]
    verified = ["X-Attestation-Verified", "X-Attestation-App-ID"]
    header = browser["header"]
    require(clean.get("customRequestHeaders") == dict.fromkeys(verified, "")
            and clean.get("customResponseHeaders") == {"Cache-Control": "no-store"}
            and remove == {"customRequestHeaders": {header: "", "Cookie": ""}},
            "missing credential removal, verified header cleanup or no-store")
    target = "http://attestation-gateway:80" + browser["base"] + "/api/v1/"
    request = {"Origin", "Cookie", "Sec-Fetch-Site"}
    if role == "document":
        target += "authorize/" + profile
        request.update(["Sec-Fetch-Mode", "Sec-Fetch-Dest"])
        require(auth.get("preserveLocationHeader") is True, "document must preserve Location")
    else:
        target += "verify/" + audience
        request.add(header)
        require(audience in expected and {canonical_origin(o) for o in clean.get("accessControlAllowOriginList", [])}
                == expected[audience] and set(auth.get("authResponseHeaders", [])) == set(verified),
                "wrong API CORS or verified response headers")
    require(auth.get("address") == target and auth.get("trustForwardHeader") is False
            and not auth.get("forwardBody") and set(auth.get("authRequestHeaders", [])) == request
            and not set(auth).difference({"address", "trustForwardHeader", "forwardBody", "authRequestHeaders",
                                          "authResponseHeaders" if role == "api" else "preserveLocationHeader"}),
            "wrong ForwardAuth binding or forwarded headers")


def check_routes(objects, expected, direct, namespace, browser=None):
    pending = cookie_routes(browser) if browser else {}
    protected = {aud for _, _, aud in pending if aud}
    if browser:
        require(not any(o.get("kind") in {"HTTPRoute", "Ingress", "IngressRouteTCP"} for o in objects),
                "Cookie deployment verifier accepts only IngressRoute routing input")
    traefik = [o for o in objects if o.get("apiVersion", "").startswith("traefik.io/")]
    middlewares = {o["metadata"]["name"]: o["spec"] for o in traefik
                   if o.get("kind") == "Middleware"}
    require(len(middlewares) == sum(o.get("kind") == "Middleware" for o in traefik),
            "duplicate rendered Middleware")

    def attached(refs, seen):
        for ref in refs:
            name = ref["name"]
            require(ref.get("namespace", namespace) == namespace
                    and name in middlewares and name not in seen,
                    f"missing, cross-namespace or cyclic Middleware reference: {name}")
            rule = middlewares[name]
            if "chain" in rule:
                yield from attached(rule["chain"]["middlewares"], seen | {name})
            else:
                yield rule

    audiences = set()
    for obj in traefik:
        if obj.get("kind") != "IngressRoute":
            continue
        name = obj["metadata"]["name"]
        annotations = obj["metadata"].get("annotations", {})
        audience = annotations.get("attestation-gateway.io/audience")
        mode = annotations.get("attestation-gateway.io/verification", "forward-auth")
        if browser and "attestation-gateway.io/role" in annotations:
            routes = obj["spec"].get("routes", [])
            require(len(routes) == 1, "one route per Cookie role is required")
            route = routes[0]
            rules = list(attached(route.get("middlewares", []), set()))
            check_cookie_route(obj, route, rules, browser, pending, expected)
            if audience:
                audiences.add(audience)
            continue
        require(audience not in protected and audience in expected and mode in {"forward-auth", "introspection"},
                f"route {name} lacks a configured attestation audience or verification mode")
        routes = obj["spec"].get("routes", [])
        require(bool(routes), f"route {name} has no API rules")
        for route in routes:
            require(bool(route.get("match")) and bool(route.get("services")), f"route {name} is incomplete")
            rules = list(attached(route.get("middlewares", []), set()))
            auth = [(idx, r["forwardAuth"]["address"]) for idx, r in enumerate(rules) if "forwardAuth" in r]
            cors = [(idx, r["headers"]["accessControlAllowOriginList"]) for idx, r in enumerate(rules)
                    if "accessControlAllowOriginList" in r.get("headers", {})]
            require(len(cors) == 1 and {canonical_origin(o) for o in cors[0][1]} == expected[audience],
                    f"attached CORS policy differs for route {name}")
            if mode == "introspection":
                require(not auth and audience in direct, f"direct verification is not registered for route {name}")
            else:
                require(len(auth) == 1 and cors[0][0] < auth[0][0],
                        f"route {name} requires an attached ForwardAuth after CORS")
                target = urlsplit(auth[0][1]).path
                require(target.endswith(f"/api/v1/verify/{audience}"),
                        f"attached ForwardAuth audience differs for route {name}")
        audiences.add(audience)
    require(not pending, "missing Cookie route")
    return audiences


def validate_staging(path, digest, browser=None):
    record = read_json(path)
    require(record.get("digest") == digest and record.get("environment") == "staging"
            and record.get("outcome") == "passed" and bool(record.get("operator")),
            "production requires a passing staging record for this digest")
    when = datetime.fromisoformat(record["time"].replace("Z", "+00:00"))
    require(when.utcoffset() is not None and when.utcoffset().total_seconds() == 0, "staging time must be UTC")
    if browser:
        evidence = record.get("cookieProfiles", {})
        require(record.get("provider") == "turnstile" and record.get("realWidget") is True
                and set(evidence) == set(browser["profiles"]), "real Turnstile evidence required for every profile")
        for profile, policy in browser["profiles"].items():
            cases = evidence[profile]
            ttl = policy.get("tokenTTL", "60m")
            require(re.fullmatch(r"[0-9]+[smh]", ttl), "invalid profile TTL")
            seconds = int(ttl[:-1]) * {"s": 1, "m": 60, "h": 3600}[ttl[-1]]
            age = cases.get("valid", {}).get("cookie", {}).get("maxAge")
            require(type(age) is int and 0 < age <= seconds <= 3600, "invalid Cookie lifetime")
            attributes = {"maxAge": age, "name": "__Host-attestation-" + profile, "secure": True, "httpOnly": True,
                          "sameSite": "Strict", "path": "/", "hostOnly": True}
            require(cases.get("valid") == {"status": 303, "location": policy["returnPath"], "cookie": attributes},
                    "incorrect completion or Cookie attributes")
            for rejection in ("hostname", "action"):
                require(cases.get(rejection) == {"status": 403, "code": "PROOF_INVALID", "issued": False},
                        "missing provider rejection without Cookie")
        if not browser["bearer"]:
            return
    require(set(record.get("cases", {})) == set(CASES), "staging case list is incomplete")
    for name, expected in CASES.items():
        case = record["cases"][name]
        require((case["status"], case["code"], case["issued"], case["provider"]) == expected
                and case["issue"] == expected[-1], f"staging case {name} does not match the acceptance contract")


def validate(namespace, cluster, registry, release, rendered, staging):
    target = [t["environment"] for t in registry["targets"]
              if t["cluster"] == cluster and t["namespace"] == namespace]
    require(len(target) == 1 and target[0] in {"test", "staging", "production"}, "deployment target is unregistered or ambiguous")
    image, digest = release["image"], release["digest"]
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest) and image.endswith("@" + digest), "release image digest is invalid")

    policy = browser = None
    for obj in rendered:
        require(obj.get("metadata", {}).get("namespace", namespace) == namespace, "manifest crosses the deployment namespace")
        if obj.get("kind") != "Deployment":
            continue
        for container in obj["spec"]["template"]["spec"]["containers"]:
            actual = container.get("image", "")
            if "attestation-gateway" not in (container["name"] + actual):
                continue
            require(actual == image, "Gateway image differs from the published digest")
            entries = container.get("env", [])
            values = {x["name"]: x.get("value") for x in entries}
            require(len(values) == len(entries) and not container.get("envFrom"), "duplicate or indirect Gateway configuration")
            if target[0] != "test":
                require(values.get("ATTESTATION_ENV") == "production", "production environment must be set directly")
                require(all(k not in values or values[k] is not None for k in (
                    "ATTESTATION_CONFIG_FILE", "ATTESTATION_CONFIG_YAML", "ATTESTATION_ORIGINS", "ATTESTATION_AUDIENCES"
                )), "policy inputs must be directly inspectable")
                current = {}
                current_policy = gateway_policy(values, rendered, current)
                require(browser is None or browser == current, "inconsistent Cookie policies")
                browser = current
                require(policy is None or policy == current_policy, "Gateway policy differs among containers")
                policy = current_policy
            else:
                policy = {}
    require(policy is not None, "rendered manifest contains no Gateway Deployment")
    if target[0] != "test":
        direct = registry.get("directAudiences", {})
        require(isinstance(direct, dict) and all(
            o in policy and {canonical_origin(a) for a in entries} == policy[o]
            for o, entries in direct.items()), "configured backend CORS policy differs from Gateway origins")
        seen = check_routes(rendered, policy, direct, namespace, browser)
        require(seen == set(policy), "not every audience has an attached public API policy")
    if target[0] == "production":
        require(bool(staging), "staging evidence is required")
        validate_staging(staging, digest, browser)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cluster", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--registry", required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--staging")
    args = parser.parse_args()
    objects = [o for o in yaml.safe_load_all(Path(args.manifest).read_text()) if o is not None]
    validate(args.namespace, args.cluster, read_json(args.registry), read_json(args.release), objects, args.staging)


if __name__ == "__main__":
    main()
