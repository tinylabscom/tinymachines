"""Exercise the guest's pipe ABI locally, without a CLI, VM, or signed package."""

import os
from pathlib import Path
from select import select
import subprocess
import tempfile
import unittest


class BusyApp(unittest.TestCase):
    def test_mailbox_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "busy-app"
            reply = Path(tmp) / "reply"
            query = Path(tmp) / "query"
            response = Path(tmp) / "response"
            response.write_bytes(b"")
            source = Path(__file__).with_name("firecracker-busy-app.c")
            subprocess.run(
                [os.getenv("CC", "cc"), "-std=c17", "-Os", "-Wall", "-Wextra", "-Werror",
                 "-DBUSY_SECONDS=1", source, "-o", app], check=True,
            )
            command = ["sh", "-c", 'exec "$1" 3>"$2" 4>"$3" 5<"$4"', "sh", app, reply, query, response]
            for invalid in (b"", b"\x02", b"\x01x"):
                result = subprocess.run(command, input=invalid, capture_output=True, timeout=5)
                self.assertEqual((result.returncode, result.stdout, reply.read_bytes()), (2, b"", b""))

            # No marker when the relay hasn't confirmed the ACK round trip.
            result = subprocess.run(command, input=b"\x01", capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout, reply.read_bytes()), (1, b"", b"\x01"))
            self.assertEqual(query.read_bytes(), b"\x0f")
            response.write_bytes(b"\x10\0\0\0\x20" + b"0" * 32)
            with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
                try:
                    proc.stdin.write(b"\x01")
                    proc.stdin.close()
                    self.assertTrue(select([proc.stdout], [], [], 5)[0], "missing live marker")
                    self.assertEqual(os.read(proc.stdout.fileno(), 256), b"busy: working\n")
                    self.assertEqual(reply.read_bytes(), b"\x01", "expected ACK without completion")
                    self.assertIsNone(proc.poll())
                    self.assertEqual(proc.wait(timeout=5), 0)
                    self.assertEqual(proc.stdout.read(), b"")
                    self.assertEqual(reply.read_bytes(), b"\x01\0\0\0\0")
                finally:
                    if proc.poll() is None:
                        proc.kill()


if __name__ == "__main__":
    unittest.main()
