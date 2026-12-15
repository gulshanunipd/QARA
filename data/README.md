# Data provenance

Every input comes from a public source and is fetched by `scripts/fetch_data.sh`,
which checks each file's SHA-256. The repository contains no synthetic or
placeholder data. Download dates: 14 December 2026.

| Dataset | Source | Content used | Licence / terms | Integrity |
|---|---|---|---|---|
| Alpine Linux 3.21.10 minirootfs (x86_64) | `dl-cdn.alpinelinux.org/alpine/v3.21/releases/x86_64/` | 88 regular files (BusyBox, musl, apk-tools, OpenSSL 3, zlib, CA bundle, `/etc`), 7.9 MB; the software that is measured and tampered | GPL-2.0 and others (Alpine packages) | Published `.sha256` (`d225c786…5efa`) |
| N-BaIoT (Meidan et al., 2018) | UCI Machine Learning Repository, dataset 442 (official) | 9 commercial IoT devices; benign + Mirai/BASHLITE (Gafgyt) captures; 115 features; 90 CSV files (incl. feature description), 7.7 GB | CC BY 4.0 | `data/SHA256SUMS.raw` |
| TON_IoT, Train/Test sets (Moustafa, 2021; Alsaedi et al., 2020) | Hugging Face mirrors `m-hesam-moradian/ToN_IoT_Train_Test_datasets` and `SilverDragon9/UNSW_TON-IoT_Train_Test_OS_Datasets` of the UNSW release | Network (211,043 rows), Linux process (90,112), Linux memory (70,112) | UNSW TON_IoT terms (academic use, cite the authors) | `data/SHA256SUMS.raw`; the files present in both mirrors are byte-identical |
| CICIoT2023 (Neto et al., 2023) | Hugging Face mirror `bencorn/CIC-IoT-2023` of the UNB release | First CSV of each of the 34 classes (33 attacks + benign), 829 MB | UNB CIC dataset terms (cite the authors) | Git-LFS SHA-256 and size from the mirror, `data/raw/ciciot2023/SHA256SUMS` |

Notes

* The official CICIoT2023 download asks for personal details on a web form.
  We did not fill in that form on anyone's behalf; the scripted path uses the
  public mirror and its LFS checksums instead.
* TON_IoT Linux tables contain many exact duplicate rows (process: 73,591 of
  90,112; memory: 51,949 of 70,112). The loaders drop rows whose features
  conflict across labels, deduplicate, and then split, so identical rows never
  sit on both sides of the train/test boundary. Identifier-like columns (IPs,
  ports, timestamps, PIDs) are dropped.
* N-BaIoT and CICIoT2023 use time-aware splits (first 60 % / next 20 % / last
  20 % of each capture file).
