"""Download the runtime and the open models listed in configs/models.json and check their hashes.

Files go to the folder in NETLAB_MODELS, or to <home>/netlab-models.

Usage: python src/fetch_models.py [model ...]      (default: the runtime and all models)
"""
import hashlib
import sys
import time
import urllib.error
import urllib.request
import zipfile

from config import LLM_HOME, load_model_config


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def download(url, path, expected):
    """Resume a partial file; keep the result only if its hash matches."""
    if path.exists() and sha256(path) == expected:
        return print(f"{path.name}: already present, hash correct")
    part = path.with_name(path.name + ".part")
    for attempt in range(1, 21):
        have = part.stat().st_size if part.exists() else 0
        request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0", "Range": f"bytes={have}-"})
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                with open(part, "ab" if response.status == 206 else "wb") as f:
                    while block := response.read(1 << 20):
                        f.write(block)
            break
        except urllib.error.HTTPError as error:
            if error.code == 416:  # nothing left to fetch
                break
            problem = error
        except OSError as error:
            problem = error
        print(f"{path.name}: attempt {attempt} stopped ({problem}); resuming", flush=True)
        time.sleep(5)
    actual = sha256(part)
    if actual != expected:
        part.unlink()
        raise SystemExit(f"{path.name}: hash {actual} does not match {expected}; file removed")
    part.replace(path)
    print(f"{path.name}: {path.stat().st_size / 1e9:.2f} GB, hash correct", flush=True)


def main(names):
    config = load_model_config()
    LLM_HOME.mkdir(parents=True, exist_ok=True)
    runtime = config["runtime"]
    archive = LLM_HOME / runtime["url"].rsplit("/", 1)[1]
    download(runtime["url"], archive, runtime["sha256"])
    folder = LLM_HOME / f"llama.cpp-{runtime['version']}"
    if not folder.exists():
        with zipfile.ZipFile(archive) as z:
            z.extractall(folder)
    for name in names or config["models"]:
        m = config["models"][name]
        download(f"https://huggingface.co/{m['repo']}/resolve/{m['revision']}/{m['file']}", LLM_HOME / m["file"], m["sha256"])


if __name__ == "__main__":
    main(sys.argv[1:])
