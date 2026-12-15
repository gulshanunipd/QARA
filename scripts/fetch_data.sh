#!/usr/bin/env bash
# Download every external input used by AI-SEMES from public sources and verify it.
#
#   scripts/fetch_data.sh            # all inputs (~9.5 GB on disk)
#   scripts/fetch_data.sh alpine     # only the measured software baseline (needed by the tests)
#
# Sources
#   Alpine Linux 3.21.10 minirootfs  https://dl-cdn.alpinelinux.org (official mirror, SHA-256 published)
#   N-BaIoT (UCI id 442)             https://archive.ics.uci.edu (official, CC BY 4.0)
#   TON_IoT Train_Test datasets      Hugging Face mirrors of the UNSW release (two independent
#                                    mirrors; the files are byte-identical, checked below)
#   CICIoT2023 CSV                   Hugging Face mirror bencorn/CIC-IoT-2023 (the official UNB
#                                    download sits behind a personal-data form, so it is not
#                                    scripted). Integrity: Git-LFS SHA-256 published by the mirror.
# Every file is checked against data/SHA256SUMS.raw / data/raw/ciciot2023/SHA256SUMS.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
RAW=$ROOT/data/raw
ART=$ROOT/data/artefacts
what=${1:-all}

fetch() {  # url dest
  [ -s "$2" ] && return 0
  mkdir -p "$(dirname "$2")"
  curl -fL --retry 3 -o "$2.part" "$1" && mv "$2.part" "$2"
}

# ---------------------------------------------------------------- Alpine rootfs
ALP=alpine-minirootfs-3.21.10-x86_64.tar.gz
fetch "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/$ALP" "$ART/download/$ALP"
fetch "https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/$ALP.sha256" "$ART/download/$ALP.sha256"
(cd "$ART/download" && shasum -a 256 -c "$ALP.sha256")
if [ ! -x "$ART/alpine-rootfs/bin/busybox" ]; then
  mkdir -p "$ART/alpine-rootfs"
  tar -xzf "$ART/download/$ALP" -C "$ART/alpine-rootfs" --exclude='dev/*'
fi
[ "$what" = alpine ] && { echo "alpine ok"; exit 0; }

# ---------------------------------------------------------------- N-BaIoT
NB=$RAW/nbaiot
if [ ! -f "$NB/Danmini_Doorbell/benign_traffic.csv" ]; then
  fetch "https://archive.ics.uci.edu/static/public/442/detection+of+iot+botnet+attacks+n+baiot.zip" "$RAW/nbaiot.zip"
  mkdir -p "$NB" && (cd "$NB" && bsdtar -xf "$RAW/nbaiot.zip")
  # attack captures are shipped as per-device RAR archives; bsdtar (libarchive) extracts them
  find "$NB" -name "*.rar" | while read -r r; do
    d="${r%.rar}"; mkdir -p "$d" && bsdtar -xf "$r" -C "$d" && rm "$r"; done
fi

# ---------------------------------------------------------------- TON_IoT
fetch "https://huggingface.co/datasets/m-hesam-moradian/ToN_IoT_Train_Test_datasets/resolve/main/Train_Test_datasets.zip" \
      "$RAW/toniot_b/Train_Test_datasets.zip"
[ -d "$RAW/toniot_b/Train_Test_datasets" ] || (cd "$RAW/toniot_b" && bsdtar -xf Train_Test_datasets.zip)
for f in Train_Test_Linux_process.csv Train_test_linux_memory.csv Train_test_linux_disk.csv; do
  fetch "https://huggingface.co/datasets/SilverDragon9/UNSW_TON-IoT_Train_Test_OS_Datasets/resolve/main/$f" "$RAW/toniot_a/$f"
done

(cd "$RAW" && shasum -a 256 -c ../SHA256SUMS.raw --quiet) && echo "N-BaIoT / TON_IoT checksums ok"

# ---------------------------------------------------------------- CICIoT2023 (first CSV of each of the 34 classes)
CI=$RAW/ciciot2023
while read -r cls path size sha; do
  fetch "https://huggingface.co/datasets/bencorn/CIC-IoT-2023/resolve/main/$path" "$CI/$cls/$(basename "$path")"
done < "$CI/selected.txt"
(cd "$CI" && shasum -a 256 -c SHA256SUMS --quiet) && echo "CICIoT2023 checksums ok"
