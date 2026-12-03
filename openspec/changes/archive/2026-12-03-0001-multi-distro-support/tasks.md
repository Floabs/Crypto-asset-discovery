# Tasks

## 1. Package databases and detection

- [x] 1.1 Add pkgdb with dpkg, rpm, pacman and apk backends, usrmerge lookups and purl per type; unit tests with fixture trees (tests/unit/test_pkgdb.py)
- [x] 1.2 Detect OS id and family from os-release, record package database and architecture; CBOM metadata properties os:id, os:family, os:package-db
- [x] 1.3 Route package ownership and versions in libs, keys and secrets through pkgdb

## 2. Installer

- [x] 2.1 Rewrite install.sh as POSIX sh for apt, dnf/yum, zypper, pacman and apk with per-family package names
- [x] 2.2 Select a Python >= 3.8, install python311 on SUSE Leap when the system python3 is older
- [x] 2.3 Keep checksum-verified syft/gitleaks download (POSIX awk/sha256sum)

## 3. Fallbacks and coverage

- [x] 3.1 Library discovery without ldconfig cache (musl); unit test
- [x] 3.2 Listening sockets from /proc/net/tcp{,6} without ss; unit test
- [x] 3.3 Repository-signing keyrings of all families as trust anchors (P4); unit tests
- [x] 3.4 Fix PEM certificates never being parsed (bytes into text-mode subprocess); regression test
- [x] 3.5 Explicit scan roots win over the skip list; `DB_PASSWORD=`-style secrets; unit tests
- [x] 3.6 rpm file index with `%{=NAME}` (rpm >= 4.17 rejects scalar tags in file iterators); built-in secret rules also when gitleaks runs; unit test

## 4. Distribution tests

- [x] 4.1 tests/distro: distros.tsv (10 images), run.sh (parallel), in-container.sh (POSIX), check_scan.py (22 assertions), validate_cbom.py (strict CycloneDX 1.6)
- [x] 4.2 GitHub Actions workflow: unit tests on Python 3.9 and 3.13, one job per distribution, syft/gitleaks download jobs on Debian and Fedora, scan output uploaded as artifacts
- [x] 4.3 All distribution jobs green on the pull request (14/14 on 1719aa0, incl. syft/gitleaks download on Debian and Fedora)

## 5. Docs and roadmap

- [x] 5.1 README: supported distributions and how to run the tests; openspec/project.md platform table
- [x] 5.2 Update the ROADMAP.md row for 0001 (status + evidence)
