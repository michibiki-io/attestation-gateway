import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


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
        self.manifest = [{"kind": "Deployment", "spec": {"template": {"spec": {"containers": [self.pod]}}}}]

    def validate(self, staging=None):
        VERIFY.validate("test", "cluster-id", self.registry, self.release, self.manifest, staging)

    def test_staging(self):
        self.validate()
        self.pod["env"][0]["value"] = "test"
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
