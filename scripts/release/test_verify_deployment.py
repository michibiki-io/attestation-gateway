import copy
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml


MODULE_PATH = Path(__file__).with_name("verify-deployment.py")
SPEC = importlib.util.spec_from_file_location("verify_deployment", MODULE_PATH)
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


class DeploymentTest(unittest.TestCase):
    def setUp(self):
        self.digest = "sha256:" + "1" * 64
        self.image = "ghcr.io/michibiki-io/attestation-gateway@" + self.digest
        self.release = {"image": self.image, "digest": self.digest}
        self.registry = {
            "targets": [{"cluster": "cluster-id", "namespace": "test", "environment": "staging"}],
            "directAudiences": {"api-a": ["https://www.example.test"]},
        }
        self.pod = {"name": "attestation-gateway", "image": self.image, "env": [
            {"name": "ATTESTATION_ENV", "value": "production"},
            {"name": "ATTESTATION_ORIGINS", "value": "https://www.example.test"},
            {"name": "ATTESTATION_AUDIENCES", "value": "api-a"},
        ]}
        self.ingress = {
            "apiVersion": "traefik.io/v1alpha1", "kind": "IngressRoute",
            "metadata": {"name": "api", "annotations": {
                "attestation-gateway.io/audience": "api-a",
                "attestation-gateway.io/verification": "introspection",
            }},
            "spec": {"routes": [{"match": "Path(`/backend`)", "services": [{"name": "backend", "port": 80}],
                                 "middlewares": [{"name": "cors"}]}]},
        }
        self.manifest = [
            {"kind": "Deployment", "spec": {"template": {"spec": {"containers": [self.pod]}}}},
            {"apiVersion": "traefik.io/v1alpha1", "kind": "Middleware", "metadata": {"name": "cors"},
             "spec": {"headers": {"accessControlAllowOriginList": ["https://www.example.test"]}}},
            {"apiVersion": "traefik.io/v1alpha1", "kind": "Middleware", "metadata": {"name": "auth"},
             "spec": {"forwardAuth": {"address": "http://attestation-gateway:8080/attestation/api/v1/verify/api-a"}}},
            {"apiVersion": "traefik.io/v1alpha1", "kind": "Middleware", "metadata": {"name": "chain"},
             "spec": {"chain": {"middlewares": [{"name": "cors"}, {"name": "auth"}]}}},
            self.ingress,
        ]

    def validate(self, staging=None):
        VERIFY.validate("test", "cluster-id", self.registry, self.release, self.manifest, staging)

    def cookie_manifest(self):
        root = MODULE_PATH.parents[2] / "deploy/examples"
        self.registry.pop("directAudiences")
        values = yaml.safe_load((root / "cookie-values.yaml").read_text())
        self.pod["env"][1:] = [
            {"name": "TRUSTED_PROXY_CIDRS", "value": values["config"]["TRUSTED_PROXY_CIDRS"]},
            {"name": "ATTESTATION_CONFIG_YAML", "value": yaml.safe_dump(values["gatewayConfig"])},
        ]
        self.manifest = self.manifest[:1]
        for suffix in ("middlewares", "ingressroute"):
            self.manifest.extend(yaml.safe_load_all((root / f"cookie-{suffix}.yaml").read_text()))
        return root

    @unittest.skipUnless(shutil.which("helm"), "requires Helm")
    def test_rendered_cookie_chart(self):
        root = self.cookie_manifest()
        command = ["helm", "template", "attestation-gateway", str(root.parent / "chart"),
                   "-f", str(root / "cookie-values.yaml"), "--set", "image.digest=" + self.digest]
        rendered = list(yaml.safe_load_all(subprocess.check_output(command)))
        self.manifest = rendered + self.manifest[1:]
        self.validate()
        for change in [
            "gatewayConfig.audiences.sendmail.maxUses=1001",
            "gatewayConfig.audiences.sendmail.maxUses=3,gatewayConfig.audiences.sendmail.transports[0]=bearer",
            "gatewayConfig.cookieConfigGeneration=0",
            "gatewayConfig.challengeProfiles.contact.tokenTTL=61m",
            "gatewayConfig.audiences.sendmail.singleUse=false",
            "networkPolicy.enabled=false",
            "gatewayConfig.challengeProfiles.contact.origin=http://localhost",
        ]:
            with self.subTest(change=change):
                result = subprocess.run(command + ["--set", change], capture_output=True)
                self.assertNotEqual(result.returncode, 0)

    def test_cookie_roles(self):
        self.cookie_manifest()
        self.validate()
        original = self.manifest
        for i, obj in enumerate(original):
            if obj["kind"] != "IngressRoute":
                continue
            for mutation in ("missing", "path", "method", "middleware", "destination"):
                with self.subTest(role=obj["metadata"]["name"], mutation=mutation):
                    self.manifest = copy.deepcopy(original)
                    route = self.manifest[i]["spec"]["routes"][0]
                    if mutation == "missing":
                        self.manifest.pop(i)
                    elif mutation == "middleware":
                        route["middlewares"] = [{"name": "remove"}]
                    elif mutation == "destination":
                        route["services"][0]["name"] = "other"
                    else:
                        route["match"] = route["match"].replace("Path(", "PathPrefix(") if mutation == "path" else route["match"].replace("Method(", "Other(")
                    with self.assertRaises(SystemExit):
                        self.validate()
        for name, field, value in [("document", "preserveLocationHeader", False),
                                   ("sendmail", "authRequestHeaders", ["Cookie"]),
                                   ("validate", "address", "http://other/api/v1/verify/validate")]:
            self.manifest = copy.deepcopy(original)
            next(o for o in self.manifest if o.get("metadata", {}).get("name") == name)["spec"]["forwardAuth"][field] = value
            with self.assertRaises(SystemExit):
                self.validate()

    def test_gateway_api_example(self):
        root = self.cookie_manifest()
        example = yaml.safe_load((root / "cookie-httproute.yaml").read_text())["spec"]
        self.assertEqual(example["hostnames"], ["www.example.com"])
        self.assertEqual(example["parentRefs"], [{"name": "public", "sectionName": "https"}])
        compose = yaml.safe_load((root.parents[1] / "dev/cookie/routes.yml").read_text())["http"]
        expected = []
        for name in ["challenge", "bootstrap", "complete", "document", "validate", "sendmail"]:
            router = compose["routers"][name]
            _, host, _, path, _, method, _ = router["rule"].split("`")
            self.assertEqual(host, "localhost")
            expected.append({
                "matches": [{"method": method, "path": {"type": "Exact", "value": path}}],
                "filters": [{"type": "ExtensionRef", "extensionRef": {
                    "group": "traefik.io", "kind": "Middleware", "name": middleware,
                }} for middleware in router.get("middlewares", [])],
                "backendRefs": [{"name": "attestation-gateway" if router["service"] == "gateway" else "forms", "port": 80}],
            })
        self.assertCountEqual(example["rules"], expected)
        for obj in self.manifest:
            if "forwardAuth" in obj["spec"]:
                name = obj["metadata"]["name"]
                auth = copy.deepcopy(compose["middlewares"][name])
                auth["forwardAuth"]["address"] = auth["forwardAuth"]["address"].replace(":8080/", ":80/")
                self.assertEqual(obj["spec"], auth)

    def test_cookie_staging(self):
        self.cookie_manifest()
        self.registry["targets"][0]["environment"] = "production"
        rejection = {"status": 403, "code": "PROOF_INVALID", "issued": False}
        cases = {"valid": {"status": 303, "location": "/contact/", "cookie": {
            "name": "__Host-attestation-contact", "maxAge": 3599, "secure": True, "hostOnly": True,
            "httpOnly": True, "sameSite": "Strict", "path": "/"}},
            "hostname": rejection, "action": rejection}
        record = {"digest": self.digest, "environment": "staging", "operator": "fixture",
                  "time": "2026-12-20T00:00:00Z", "outcome": "passed", "realWidget": True,
                  "provider": "turnstile", "cookieProfiles": {"contact": cases}}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "staging.json"
            path.write_text(json.dumps(record))
            self.validate(path)
            for parent, key in [(record, "realWidget"), (record, "digest"), (cases["valid"], "location"),
                                (cases["valid"]["cookie"], "maxAge"), (cases["valid"]["cookie"], "hostOnly"), (cases, "hostname"), (cases, "action")]:
                old = parent.pop(key)
                path.write_text(json.dumps(record))
                with self.assertRaises(SystemExit):
                    self.validate(path)
                parent[key] = old

    def test_staging(self):
        self.validate()
        self.pod["env"][0]["value"] = "test"
        with self.assertRaises(SystemExit):
            self.validate()

    def test_standby_requires_explicit_opt_in_and_empty_registrations(self):
        self.registry.pop("directAudiences")
        self.manifest = self.manifest[:1]
        cases = [
            ({"allowEmptyRegistrations": True}, "omitted", True),
            ({
                "allowEmptyRegistrations": True, "applications": [], "audiences": {},
                "introspection": {"enabled": True, "clients": []},
            }, "explicit", True),
            ({"applications": []}, "no opt-in", False),
            ({"allowEmptyRegistrations": "true"}, "string opt-in", False),
            ({"allowEmptyRegistrations": True, "applications": None}, "null applications", False),
            ({"allowEmptyRegistrations": True, "audiences": {"api-a": {}}}, "orphan audience", False),
            ({"allowEmptyRegistrations": True, "introspection": {"clients": [{}]}}, "orphan client", False),
        ]
        for policy, name, accepted in cases:
            with self.subTest(name=name):
                self.pod["env"] = [
                    {"name": "ATTESTATION_ENV", "value": "production"},
                    {"name": "ATTESTATION_CONFIG_FILE", "value": "/etc/attestation/config.yaml"},
                ]
                self.manifest[1:] = [{
                    "kind": "ConfigMap",
                    "data": {"config.yaml": yaml.safe_dump({"version": 1, **policy})},
                }]
                if accepted:
                    self.validate()
                else:
                    with self.assertRaises(SystemExit):
                        self.validate()

    def test_unsafe_configuration(self):
        for issue in ("envFrom", "tag", "cors"):
            with self.subTest(issue=issue):
                original_pod = copy.deepcopy(self.pod)
                original_registry = copy.deepcopy(self.registry)
                if issue == "envFrom":
                    self.pod["envFrom"] = [{"secretRef": {"name": "unexpected"}}]
                elif issue == "tag":
                    self.pod["image"] = "ghcr.io/michibiki-io/attestation-gateway:latest"
                else:
                    self.registry["directAudiences"] = {"api-a": ["https://other.example.test"]}
                with self.assertRaises(SystemExit):
                    self.validate()
                self.pod.clear()
                self.pod.update(original_pod)
                self.registry = original_registry

    def test_forward_auth_coverage_requires_route_binding(self):
        self.ingress["metadata"]["annotations"]["attestation-gateway.io/verification"] = "forward-auth"
        route = self.ingress["spec"]["routes"][0]
        route["middlewares"] = [{"name": "chain"}]
        self.validate()
        route["middlewares"] = []
        with self.assertRaises(SystemExit):
            self.validate()
        route["middlewares"] = [{"name": "cors"}]
        with self.assertRaises(SystemExit):
            self.validate()

    def test_production_requires_exact_successful_staging(self):
        self.registry["targets"][0]["environment"] = "production"
        with self.assertRaises(SystemExit):
            self.validate()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "staging.json"
            record = {
                "digest": self.digest, "environment": "staging", "operator": "test",
                "time": "2026-12-20T00:00:00Z", "outcome": "passed",
                "cases": {name: dict(zip(("status", "code", "issued", "provider", "issue"),
                                        (*values, values[-1])))
                          for name, values in VERIFY.CASES.items()},
            }
            path.write_text(json.dumps(record))
            self.validate(path)
            record["digest"] = "sha256:" + "2" * 64
            path.write_text(json.dumps(record))
            with self.assertRaises(SystemExit):
                self.validate(path)


if __name__ == "__main__":
    unittest.main()
