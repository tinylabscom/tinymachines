"""Fail closed if the translator changes the File trait dictionaries."""

import importlib.util
from pathlib import Path
import unittest


SOURCE = Path(__file__).with_name("normalize-file-impls.py")
SPEC = importlib.util.spec_from_file_location("file_impls", SOURCE)
NORMALIZER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(NORMALIZER)

READ = """@[reducible, rust_trait_impl "alloc::io::read::Read<std::fs::File>"]
impl_def std.fs.File.Insts.AllocIoReadRead : alloc.io.read.Read std.fs.File
  := {
  read := std.fs.File.Insts.AllocIoReadRead.read
  read_to_end := std.fs.File.Insts.AllocIoReadRead.read_to_end
  read_exact := alloc.io.read.Read.read_exact.default
    std.fs.File.Insts.AllocIoReadRead
  take := alloc.io.read.Read.take.default std.fs.File.Insts.AllocIoReadRead
}
"""
WRITE = """@[reducible, rust_trait_impl "core::io::write::Write<std::fs::File>"]
impl_def std.fs.File.Insts.CoreIoWriteWrite : core.io.write.Write std.fs.File
  := {
  write := std.fs.File.Insts.CoreIoWriteWrite.write
  flush := std.fs.File.Insts.CoreIoWriteWrite.flush
  write_all := core.io.write.Write.write_all.default
    std.fs.File.Insts.CoreIoWriteWrite
}
"""


class FileImplTests(unittest.TestCase):
    def test_only_the_two_reviewed_dictionaries_become_external(self):
        result = NORMALIZER.normalize("def source_body := Unit\n" + READ + WRITE)
        self.assertIn("def source_body := Unit", result)
        self.assertIn("axiom std.fs.File.Insts.AllocIoReadRead", result)
        self.assertIn("axiom std.fs.File.Insts.CoreIoWriteWrite", result)
        self.assertNotIn("impl_def std.fs.File", result)

    def test_missing_or_changed_generated_bodies_refuse(self):
        for source in [
            WRITE,
            READ,
            READ.replace("  take :=", "  other :=") + WRITE,
            READ + WRITE.replace("flush :=", "other :="),
            READ + WRITE + WRITE,
        ]:
            with self.subTest(source=source):
                with self.assertRaises(ValueError):
                    NORMALIZER.normalize(source)


if __name__ == "__main__":
    unittest.main()
