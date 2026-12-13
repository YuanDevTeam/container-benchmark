import hashlib
import ipaddress
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from container_benchmark import geodata


def field(number, content):
    return bytes([number * 8 + 2, len(content)]) + content


def category(name, records):
    return field(1, field(1, name) + b"".join(field(2, record) for record in records))


class GeoDataTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        entries = [
            b"\x08\x02" + field(2, b"example.cn"),
            b"\x08\x03" + field(2, b"full.cn"),
        ]
        (self.root / "geosite.dat").write_bytes(
            category(b"cn", entries) + category(b"us", entries)
        )
        network = ipaddress.ip_network("1.0.0.0/24")
        cidr = field(1, network.network_address.packed) + b"\x10\x18"
        (self.root / "geoip.dat").write_bytes(category(b"cn", [cidr]))

    def test_only_cn_counts_and_real_witnesses(self):
        result = geodata.witnesses(self.root)
        self.assertEqual(result["counts"], {"geosite": 2, "geoip": 1})
        self.assertEqual(result["domain_positive"], "example.cn")
        self.assertTrue(geodata.contains_ip(self.root, result["ip_positive"][4]))
        self.assertFalse(geodata.contains_ip(self.root, "192.0.2.1"))
        self.assertEqual(
            geodata.selection_statistics(self.root)["geosite"]["entries"], 2
        )
        with self.assertRaises(ValueError):
            geodata.category_entries(self.root / "geosite.dat", "us")

    def _official_snapshot(self, mode="dat"):
        revision = "1" * 40
        contents = {
            name: (self.root / name).read_bytes()
            for name in ("geosite.dat", "geoip.dat")
        }
        contents["geoip.metadb"] = b"full unmodified MetaDB"
        keys, downloaded = [], []

        def download(name, destination, pinned):
            downloaded.append((name, pinned))
            if name.endswith(".sha256sum"):
                asset = name.removesuffix(".sha256sum")
                value = (
                    f"{hashlib.sha256(contents[asset]).hexdigest()}  {asset}\n".encode()
                )
            else:
                value = contents[name]
            destination.write_bytes(value)
            return {"revision": pinned, "sha256": hashlib.sha256(value).hexdigest()}

        def cached(key, prepare, *, directory=None, immutable=False):
            keys.append((key, immutable))
            directory = directory or self.root / "pointer"
            directory.mkdir(parents=True)
            return prepare(directory)

        with (
            patch.object(geodata, "_source_revision", return_value=revision),
            patch.object(geodata, "_download", side_effect=download),
            patch.object(geodata, "daily", side_effect=cached),
        ):
            record = geodata.acquire(self.root / "acquired", geoip_format=mode)
        self.assertEqual(record["revision"], revision)
        self.assertEqual({pinned for _, pinned in downloaded}, {revision})
        expected = {
            "geosite.dat",
            "geoip.dat",
            "geosite.dat.sha256sum",
            "geoip.dat.sha256sum",
        }
        if mode == "metadb":
            expected |= {"geoip.metadb", "geoip.metadb.sha256sum"}
            self.assertEqual(
                (self.root / "acquired/download-1/geoip.metadb").read_bytes(),
                contents["geoip.metadb"],
            )
        self.assertEqual({name for name, _ in downloaded}, expected)
        self.assertIn(revision, keys[1][0])
        self.assertTrue(keys[1][1])

    def test_official_full_dat_and_checksums_share_one_pinned_revision(self):
        self._official_snapshot()

    def test_metadb_and_dat_reference_share_the_same_immutable_source(self):
        self._official_snapshot("metadb")

    def test_explicit_provider_witness_preserves_full_cn_and_requires_membership(self):
        result = geodata.witnesses(self.root, positive="www.example.cn")
        self.assertEqual(result["domain_positive"], "www.example.cn")
        self.assertEqual(result["counts"], {"geosite": 2, "geoip": 1})
        with self.assertRaisesRegex(ValueError, "CN routing witnesses unavailable"):
            geodata.witnesses(self.root, positive="outside.invalid")

    def test_duplicate_and_missing_category_fail_before_load(self):
        path = self.root / "geosite.dat"
        for value in (category(b"cn", []) * 2, category(b"us", [])):
            path.write_bytes(value)
            with self.assertRaises(ValueError):
                geodata.category_entries(path)

    def test_synthetic_four_type_fixture_is_separate_from_real_asset_evidence(self):
        # This intentionally synthetic offline fixture verifies every protobuf
        # match type; it must not be reported as an upstream Plain record.
        entries = [
            field(2, b"keyword"),
            b"\x08\x01" + field(2, b"^regex[0-9]+\\.test$"),
            b"\x08\x02" + field(2, b"example.cn"),
            b"\x08\x03" + field(2, b"full.cn"),
        ]
        (self.root / "geosite.dat").write_bytes(category(b"cn", entries))
        stats = geodata.selection_statistics(self.root)
        self.assertEqual(
            stats["geosite"]["type_names"],
            {"Plain": 1, "Regex": 1, "Domain": 1, "Full": 1},
        )
