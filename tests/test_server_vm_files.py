import io
import json
import os
import tarfile
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from container_benchmark import server_vm_files as files


class ServerVMFilesTests(unittest.TestCase):
    def test_input_delta_preserves_a_remote_receipt_and_applies_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            host, vm = root / "host", root / "vm"
            host.mkdir()
            vm.mkdir()
            (host / "program").write_bytes(b"stock program")
            (host / "program").chmod(0o755)
            (host / "obsolete").write_text("old")
            (host / "empty").mkdir()
            (host / ".owned-resources.lock").touch()
            previous = files.inventory(host)
            self.assertNotIn(".owned-resources.lock", previous)
            self.assertEqual(
                files.inventory(host, projection=("program",)),
                {"program": previous["program"]},
            )
            archive = root / "payload.tar"
            self.assertTrue(files.pack(host, archive, {}, previous))
            files.unpack(vm, archive)
            self.assertEqual((vm / "program").stat().st_mode & 0o777, 0o755)
            self.assertTrue((vm / "empty").is_dir())
            (vm / "receipt.json").write_text('{"sealed":true}')
            (host / "obsolete").unlink()
            (host / "parameters").write_text("fresh")

            current = files.inventory(host)
            self.assertTrue(files.pack(host, archive, previous, current))
            self.assertEqual(files.unpack(vm, archive), {"obsolete", "parameters"})
            self.assertFalse((vm / "obsolete").exists())
            self.assertEqual((vm / "receipt.json").read_text(), '{"sealed":true}')
            self.assertFalse(files.pack(host, archive, current, current))

    def test_archive_rejects_traversal_before_installation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "unsafe.tar"
            with tarfile.open(archive, "w") as bundle:
                for name, body in (
                    (files.META, b'{"removed":[]}'),
                    ("valid", b"valid"),
                    ("../unexpected", b"escape"),
                ):
                    item = tarfile.TarInfo(name)
                    item.size = len(body)
                    bundle.addfile(item, io.BytesIO(body))
            with self.assertRaises(ValueError):
                files.unpack(root, archive)
            self.assertFalse((root / "valid").exists())

    def test_control_applies_only_declared_owned_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "start").write_text("start\n")
            message = files.control_message(root, "start")
            other = root / "vm"
            other.mkdir()
            with self.assertRaisesRegex(ValueError, "undeclared"):
                files.apply_control(other, message, ("seal",))
            files.apply_control(other, json.loads(json.dumps(message)), ("start",))
            self.assertEqual((other / "start").read_text(), "start\n")
            files.apply_control(other, {"name": "start", "data": None}, ("start",))
            self.assertFalse((other / "start").exists())

    @unittest.skipUnless(os.name == "posix", "VM archive ownership needs POSIX")
    def test_output_export_retries_the_same_archive_until_acknowledged(self):
        from container_benchmark.server_vm_runtime import transfer

        credentials = {"SUDO_UID": str(os.getuid()), "SUDO_GID": str(os.getgid())}
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.dict(os.environ, credentials),
            redirect_stdout(io.StringIO()),
        ):
            stage = Path(directory)
            work = stage / "work"
            work.mkdir()
            (stage / "synced.json").write_text("{}")
            receipt = work / "receipt"
            receipt.write_text("first window")
            transfer(stage, "export")
            before = (stage / "output.tar").read_bytes()
            receipt.write_text("sealed window")
            transfer(stage, "export")
            self.assertEqual((stage / "output.tar").read_bytes(), before)
            transfer(stage, "ack-output")
            transfer(stage, "export")
            restored = stage / "restored"
            restored.mkdir()
            files.unpack(restored, stage / "output.tar")
            self.assertEqual((restored / "receipt").read_text(), "sealed window")
