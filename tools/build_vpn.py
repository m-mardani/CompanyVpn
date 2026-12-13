"""Build the same pinned HEV packet engine for each desktop, outside source."""
import shutil
import subprocess
import sys
from pathlib import Path

from build_android_native import COMMIT, ROOT


def build():
    source = ROOT / "build" / "desktop-native" / "hev-socks5-tunnel"
    source.parent.mkdir(parents=True, exist_ok=True)
    output = ROOT / "build" / "vpn"
    output.mkdir(exist_ok=True)

    def run(*args):
        subprocess.run(args, cwd=source, check=True)

    if not (source / ".git").exists():
        subprocess.run(["git", "clone", "--no-checkout", "https://github.com/heiher/hev-socks5-tunnel.git",
                        str(source)], check=True)
    run("git", "checkout", "--detach", COMMIT)
    run("git", "submodule", "update", "--init", "--recursive")
    run("git", "diff", "--exit-code", "HEAD", "--")
    run("make", "-j4")
    name = "hev-socks5-tunnel" + (".exe" if sys.platform == "win32" else "")
    shutil.copy2(source / "bin" / name, output / name)
    components = [".", "src/core", "third-part/hev-task-system", "third-part/lwip", "third-part/yaml"]
    if sys.platform == "win32":
        components.append("third-part/wintun")
        shutil.copy2(source / "third-part/wintun/bin/amd64/wintun.dll", output / "wintun.dll")
        subprocess.run(["cl", "/nologo", "/LD", "/O2", "/MT", "/EHsc",
                        str(ROOT / "packaging/windows_filter.cpp"), "/link", "/OUT:cc-filter.dll"],
                       cwd=output, check=True)
    notices = ["HEV SOCKS5 Tunnel https://github.com/heiher/hev-socks5-tunnel/tree/" + COMMIT]
    for component in components:
        for file in sorted((source / component).iterdir()):
            if file.is_file() and file.name.lower().startswith(("license", "copying")):
                notices.extend([str(file.relative_to(source)), file.read_text(encoding="utf8", errors="replace")])
    (output / "VPN-NOTICES.txt").write_text("\n\n".join(notices), encoding="utf8")


if __name__ == "__main__":
    build()
