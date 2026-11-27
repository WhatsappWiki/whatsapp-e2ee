"""Regenerate the checked-in chat codecs, or verify them with --check.

Install the project's [proto] extra in a development environment first.
Runtime installations use checked-in generated files and do not need protoc.
"""

import argparse
import difflib
import subprocess
import sys
import tempfile
from importlib.metadata import version
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if version("grpcio-tools") != "1.78.0":
        parser.error("Install grpcio-tools==1.78.0 (the project's [proto] extra)")
    source = Path(__file__).resolve().parents[1] / "src"
    schemas = [source / "whatsapp_e2ee/schema" / name for name in ['message.proto']]
    with tempfile.TemporaryDirectory() as temp:
        output = Path(temp) if args.check else source
        subprocess.run([sys.executable, "-m", "grpc_tools.protoc", "-I" + str(source),
                        "--python_out=" + str(output), "--pyi_out=" + str(output),
                        *map(str, schemas)], check=True)
        stale = False
        if args.check:
            for schema in schemas:
                for suffix in ("_pb2.py", "_pb2.pyi"):
                    relative = schema.relative_to(source).with_name(schema.stem + suffix)
                    checked = source / relative
                    generated = output / relative
                    if not checked.exists() or checked.read_bytes() != generated.read_bytes():
                        stale = True
                        print("Stale generated file:", relative, file=sys.stderr)
                        if checked.exists():
                            print("".join(difflib.unified_diff(
                                checked.read_text().splitlines(True), generated.read_text().splitlines(True),
                                fromfile=str(checked), tofile="regenerated")), file=sys.stderr)
        return int(stale)


if __name__ == "__main__":
    raise SystemExit(main())
