#!/usr/bin/env python3
"""Expose generated File I/O trait dictionaries as external operations.

The pinned Aeneas release emits recursive `impl_def`s for std::fs::File whose
default methods are opaque axioms. Lean cannot resolve those dictionaries.
Only these two exact, reviewed generated shapes may be replaced; the
production `StateDir::write` and `stage_boot` bodies remain translated.
"""

import re
import sys
from pathlib import Path


FILE_IMPLS = (
    (
        "alloc::io::read::Read",
        "AllocIoReadRead",
        "read := std.fs.File.Insts.AllocIoReadRead.read "
        "read_to_end := std.fs.File.Insts.AllocIoReadRead.read_to_end "
        "read_exact := alloc.io.read.Read.read_exact.default "
        "std.fs.File.Insts.AllocIoReadRead "
        "take := alloc.io.read.Read.take.default std.fs.File.Insts.AllocIoReadRead",
    ),
    (
        "core::io::write::Write",
        "CoreIoWriteWrite",
        "write := std.fs.File.Insts.CoreIoWriteWrite.write "
        "flush := std.fs.File.Insts.CoreIoWriteWrite.flush "
        "write_all := core.io.write.Write.write_all.default "
        "std.fs.File.Insts.CoreIoWriteWrite",
    ),
)


def normalize(source: str) -> str:
    for trait, name, expected_fields in FILE_IMPLS:
        lean_trait = trait.replace("::", ".")
        prefix = f'@[reducible, rust_trait_impl "{trait}<std::fs::File>"]\n'
        declaration = f"impl_def std.fs.File.Insts.{name} : {lean_trait} std.fs.File"
        pattern = re.compile(re.escape(prefix + declaration) + r"\s*:= \{([^{}]+)\}\n")
        matches = list(pattern.finditer(source))
        if len(matches) != 1 or " ".join(matches[0].group(1).split()) != expected_fields:
            raise ValueError(f"unexpected generated {name}; leave the proof unchecked")
        match = matches[0]
        external = f"axiom std.fs.File.Insts.{name} : {lean_trait} std.fs.File\n"
        source = source[: match.start()] + external + source[match.end() :]
    if re.search(r"(?m)^impl_def std\.fs\.File\.Insts\.", source):
        raise ValueError("unexpected generated File trait dictionary")
    return source


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("Usage: normalize-file-impls.py GENERATED_FUNS")
    path = Path(sys.argv[1])
    try:
        normalized = normalize(path.read_text())
    except ValueError as error:
        raise SystemExit(str(error)) from error
    path.write_text(normalized)


if __name__ == "__main__":
    main()
