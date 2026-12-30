# /// script
# requires-python = ">=3.10"
# dependencies = ["cbor2==6.1.5", "cryptography==50.0.2", "tuf==7.0.1", "securesystemslib==1.6.0", "urllib3==2.8.0"]
# ///
"""Tests check-door.py's check 7 on the signed morse-hosts pins feed, and on every push that may or may not carry it,
against the fixtures in check_door_fixtures.py. It reads nothing from the network.

Usage: uv run test_signer_hosts.py
"""

import hashlib
import itertools
import json
import re
import sys
import unittest

sys.dont_write_bytecode = True
from check_door_fixtures import *  # noqa: E402,F403


class SignerHostsTest(SignerFixture):
    # why: the first morse_hosts_pins.json on morse-pins main, at 31c08522, and the hash that sign.yml's own jq gave it in
    # the live statement morse-hosts/1709-20261229T230238Z.
    MORSE_HOSTS = json.dumps({"schema_version": 1, "test_values": True, "min_gpus": 2,
                              "images": [{"name": "confos-gpu-b300-test-2026-12-29", "mrtd": "a" * 96, "rtmr1": "b" * 96, "rtmr2": "c" * 96}],
                              "boot_digests": ["1" * 64], "model_digests": ["2" * 64]}, indent=2) + "\n"
    MORSE_HOSTS_SIGNED = "d1c13256779d390812c8fe027470843e991876a3d16db3b89245d16c08c2d808"

    # why: the same file with "min_gpus": 1, hashed with sign.yml's own jq -jcS and sha256sum.
    MORSE_HOSTS_ONE_GPU_SIGNED = "3c4b1302f8ee61da30c26ed0736f99d4180d622b8e766ae16056852d7a0e13ce"

    def morse_hosts(self, gpus=2):
        """Commits morse_hosts_pins.json as the publisher pushes it, and returns the statement sign.yml writes for it."""
        head = self.commit("morse_hosts_pins.json", self.MORSE_HOSTS.replace('"min_gpus": 2', f'"min_gpus": {gpus}'))
        return {"type": "morse-hosts-pins-v1", "sequence": int(git(self.door.root / "pins", "rev-list", "--count", "HEAD")), "pins_commit": head,
                "time": "2026-12-29T23:02:38Z", "files": {"morse_hosts_pins.json": {1: self.MORSE_HOSTS_ONE_GPU_SIGNED, 2: self.MORSE_HOSTS_SIGNED}[gpus]}}

    def morse_hosts_statement(self, name, statement, issued_to=None):
        path = f"morse-hosts/{name}.statement.json"
        self.door.statements.append((path, json.dumps(statement).encode(), fake_bundle(issued_to or statement["pins_commit"])))
        return path

    # why: alarm #4733: the signed morse-hosts feed went live before the watcher knew its statement, and check 7 failed
    # every run.
    def test_a_morse_hosts_statement_hashes_the_jcs_bytes_of_the_hosts_pins_file(self):
        statement = self.morse_hosts()
        self.morse_hosts_statement("1", statement)
        self.assertEqual(self.check7(self.passes()), "  OK")
        path = self.morse_hosts_statement("2", {**statement, "files": {"morse_hosts_pins.json": hashlib.sha256(self.MORSE_HOSTS.encode()).hexdigest()}})
        self.fails(f"FAIL: {path} lists other files than the morse-hosts pins file at {statement['pins_commit']} give it")

    # why: alarm #4733 asks that a morse-hosts statement pass only when it says exactly what the commit it names holds.
    def test_of_every_change_to_a_morse_hosts_statement_only_what_its_commit_gives_passes(self):
        first, second = self.morse_hosts(), self.morse_hosts(gpus=1)
        file, raw = "morse_hosts_pins.json", hashlib.sha256(self.MORSE_HOSTS.encode()).hexdigest()
        files = (first["files"], second["files"], {}, {file: raw}, {"v4/near_pins.json": self.MORSE_HOSTS_SIGNED}, {**first["files"], "v4/near_pins.json": raw})
        cases = list(itertools.product((first, second), (first["type"], "morse-hosts-pins-v2", "morse-vendor-pins-v1"), (first["sequence"], second["sequence"]),
                                       files, ({}, {"environment": "prod"}), (first["pins_commit"], second["pins_commit"])))
        genuine = set()
        for n, (named, kind, sequence, listed, more, issued_to) in enumerate(cases):
            statement = {**named, "type": kind, "sequence": sequence, "files": listed, **more}
            path = self.morse_hosts_statement(n, statement, issued_to)
            if statement in (first, second) and issued_to == statement["pins_commit"]:
                genuine.add(path)
        self.assertEqual((len(cases), len(genuine)), (288, 2))
        code, out = self.door.run()
        self.assertEqual(code, 1, out)
        self.assertEqual(set(self.door.state()["verified_statements"]), genuine)
        failed = set(re.findall(r"FAIL: (morse-hosts/\d+\.statement\.json) ", out))
        self.assertEqual(failed, {path for path, _, _ in self.door.statements} - genuine)

    def test_the_publisher_pushes_the_morse_hosts_pins_and_the_code_publisher_does_not(self):
        self.morse_hosts()
        self.assertEqual(self.check7(self.passes()), "  OK")
        before = self.door.head()
        self.morse_hosts(gpus=1)
        self.last_push(actor=CODE_BOT)
        self.fails(f"FAIL: the push by morse-publisher[bot] at {PUSHED}, from {before} to {self.door.head()}, changes morse_hosts_pins.json: a file the signer signs, which only morse-pins-publisher[bot] pushes")

    # why: DOOR.md, check 7: the code publisher changes nothing outside .github, the data publisher never changes it, and
    # nobody else moves main.
    def test_of_every_push_only_the_publishers_own_files_pass(self):
        code, data = {".github/testdata/x.json"}, {"morse_hosts_pins.json", "enclave_pins.json", "README"}
        paths = sorted(code | data)
        pushes, allowed = {}, set()
        for actor, kind, size in itertools.product((CODE_BOT["login"], "morse-pins-publisher[bot]", ADMIN["login"]), ("push", "force_push", "pr_merge"), range(1, 5)):
            for changed in itertools.combinations(paths, size):
                for path in changed:
                    file = self.door.root / "pins" / path
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_text(json.dumps(self.door.pins if path == "enclave_pins.json" else {}) + "\n" * (len(pushes) + 2))
                self.door.git("add", "-A")
                self.door.git("commit", "-q", "-m", "push")
                pushes[self.door.head()] = {"activity_type": kind, "actor": {"login": actor}}
                own = {CODE_BOT["login"]: code, "morse-pins-publisher[bot]": data}.get(actor, set())
                if kind == "push" and set(changed) <= own:
                    allowed.add(self.door.head())
        self.assertEqual((len(pushes), len(allowed)), (135, 8))
        self.door.activity_edit = lambda events: [{**event, **pushes.get(event["after"], {})} for event in events]
        code, out = self.door.run()
        self.assertEqual(code, 1, out)
        self.assertEqual(set(self.door.state()["refused_pushes"]), pushes.keys() - allowed)


if __name__ == "__main__":
    unittest.main()
