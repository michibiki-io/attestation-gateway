import copy
import importlib.util
import json
from pathlib import Path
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
