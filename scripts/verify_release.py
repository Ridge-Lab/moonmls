#!/usr/bin/env python3
"""
Verify installing and consuming the published `Ridge-Lab/moonmls` package
from mooncakes.io inside a completely fresh isolated consumer project.
"""
import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CONSUMER_MAIN = """///|
fn main {
  let suite = @types.CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
  let alice = @moonmls.Group::create(
    suite,
    b"release-smoke",
    b"alice",
    b"release-seed-001",
  ) catch {
    @types.MlsError(m) => abort(m)
  }
  let bob_kp = @moonmls.generate_key_package(suite, b"bob", b"release-seed-002") catch {
    @types.MlsError(m) => abort(m)
  }
  let c1 = alice.commit(
    inline_proposals=[Add(bob_kp.key_package)],
    b"release-commit-1",
    b"release-hpke-001",
  ) catch {
    @types.MlsError(m) => abort(m)
  }
  let bob = @moonmls.Group::join_from_welcome(c1.welcome.unwrap(), bob_kp) catch {
    @types.MlsError(m) => abort(m)
  }
  let msg = alice.encrypt_application(b"hello-from-mooncakes") catch {
    @types.MlsError(m) => abort(m)
  }
  let dec = bob.decrypt_application(msg) catch {
    @types.MlsError(m) => abort(m)
  }
  if dec.plaintext != b"hello-from-mooncakes" {
    abort("plaintext mismatch")
  }
  println("release consumer ok: epoch=" + bob.epoch().to_string())
}
"""


def run(cmd: list[str], cwd: Path) -> None:
    print(f"$ {' '.join(cmd)}")
    resolved = shutil.which(cmd[0])
    exec_cmd = [resolved, *cmd[1:]] if resolved else cmd
    proc = subprocess.run(exec_cmd, cwd=str(cwd), shell=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify published Ridge-Lab/moonmls package from mooncakes.io")
    parser.add_argument("--version", required=True, help="Published package version, e.g. 0.1.0")
    parser.add_argument("--targets", nargs="+", default=["js", "wasm-gc"], help="Backends to execute")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    work_dir = repo_root / "work"
    base_dir = str(work_dir) if work_dir.parent.exists() else None
    if base_dir:
        work_dir.mkdir(parents=True, exist_ok=True)

    tmp_root = Path(tempfile.mkdtemp(prefix="release-check-", dir=base_dir))
    try:
        (tmp_root / "moon.mod").write_text(
            'name = "consumer/smoke"\n'
            'version = "0.1.0"\n',
            encoding="utf-8",
        )
        (tmp_root / "moon.pkg").write_text(
            'import {\n'
            '  "Ridge-Lab/moonmls",\n'
            '  "Ridge-Lab/moonmls/types",\n'
            '}\n\n'
            'options(\n'
            '  "is-main": true,\n'
            ')\n',
            encoding="utf-8",
        )
        (tmp_root / "main.mbt").write_text(CONSUMER_MAIN, encoding="utf-8")

        run(["moon", "update"], tmp_root)
        run(["moon", "add", f"Ridge-Lab/moonmls@{args.version}"], tmp_root)
        for target in args.targets:
            run(["moon", "run", "--target", target, "."], tmp_root)
        print(f"SUCCESS: Ridge-Lab/moonmls@{args.version} verified across targets {args.targets}")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
