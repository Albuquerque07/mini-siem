#!/usr/bin/env bash
# Scanner web Nikto: requisições com User-Agent reconhecível e muitos 404. -> R06 (e R05).
set -u
nikto -host "${TARGET}" -maxtime 60s -nointeractive -ask no
