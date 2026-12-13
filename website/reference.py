"""Extract the technical examples from the published alpha.8 Git tree."""

import json
import re
from pathlib import Path
from subprocess import check_output


COMMIT = "aab4935b9d50444da5661736a4a97a86b116c6d0"
HERE = Path(__file__).resolve().parent


def source(path):
    return check_output(["git", "show", f"{COMMIT}:{path}"], cwd=HERE, text=True, encoding="utf-8")


def section(text, heading):
    _, content = text.split(f"\n## {heading}\n", 1)
    return content.split("\n## ", 1)[0]


def commands(text, count):
    blocks = re.findall(r"^```sh\n(.+?)\n```$", text, flags=re.MULTILINE | re.DOTALL)
    if len(blocks) != count:
        raise ValueError(f"Expected {count} code blocks, found {len(blocks)}")
    return ["\n".join(line for line in block.splitlines() if not line.startswith("#")).strip() for block in blocks]


def files(text, allowed=None):
    rows = []
    for line in text.splitlines():
        if not line.startswith("| `"):
            continue
        name, contents = line.strip("|").split("|", 1)
        key = re.fullmatch(r"`([^`]+)`", name.strip())
        if key is None:
            continue
        names = re.findall(r"`([^`]+)`", contents)
        if allowed is not None:
            names = [name for name in names if name in allowed]
        if not names:
            raise ValueError(f"No files listed for {key[1]}")
        rows.append([key[1], names])
    return rows


def extract():
    compose = source("deploy/custody-gateway/README.md")
    helm = source("deploy/helm/sinete-custody/README.md")
    lab = source("deploy/local-sso/README.md").split("\nThe last command", 1)[0]
    oidc = source("deploy/custody-gateway/oidc.toml")
    return {
        "commit": COMMIT,
        "compose_files": files(section(compose, "Compose on a VPS")),
        "compose": commands(section(compose, "Install or upgrade"), 3),
        "helm_files": files(section(helm, "Prepare certificates and Secrets"),
                            {"tls.crt", "tls.key", "ca.crt", "url", "oidc.toml", "client-secret", "key"}),
        "helm": commands(section(helm, "Install or upgrade"), 3),
        "lab": commands(lab, 1),
        "oidc": "\n".join(line for line in oidc.splitlines() if not line.startswith("#")).strip(),
    }


if __name__ == "__main__":
    (HERE / "reference-alpha8.json").write_text(json.dumps(extract(), indent=2) + "\n", encoding="utf-8")
