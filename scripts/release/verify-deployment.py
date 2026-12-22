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


def gateway_policy(env, objects):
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


def check_routes(objects, expected, direct, namespace):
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
        require(audience in expected and mode in {"forward-auth", "introspection"},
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
    return audiences


def validate_staging(path, digest):
    record = read_json(path)
    require(record.get("digest") == digest and record.get("environment") == "staging"
            and record.get("outcome") == "passed" and bool(record.get("operator")),
            "production requires a passing staging record for this digest")
    when = datetime.fromisoformat(record["time"].replace("Z", "+00:00"))
    require(when.utcoffset() is not None and when.utcoffset().total_seconds() == 0, "staging time must be UTC")
    require(set(record["cases"]) == set(CASES), "staging case list is incomplete")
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

    policy = None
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
                current_policy = gateway_policy(values, rendered)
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
        seen = check_routes(rendered, policy, direct, namespace)
        require(seen == set(policy), "not every audience has an attached public API policy")
    if target[0] == "production":
        require(bool(staging), "staging evidence is required")
        validate_staging(staging, digest)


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
