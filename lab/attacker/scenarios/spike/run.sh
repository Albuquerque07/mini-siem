#!/usr/bin/env bash
# Pico de requisições: rajada curta e paralela contra a raiz. -> R07.
set -u
python3 - <<'PY'
import os, threading, time, urllib.request
url = os.environ["TARGET"] + "/"
deadline = time.time() + 3
def worker():
    while time.time() < deadline:
        try:
            urllib.request.urlopen(url, timeout=2).read()
        except Exception:
            pass
threads = [threading.Thread(target=worker) for _ in range(40)]
for t in threads: t.start()
for t in threads: t.join()
print("rajada concluída")
PY
