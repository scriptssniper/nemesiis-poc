#!/usr/bin/env bash
# Scrub audit. Uses `find` over the tree rather than a hand-built file list -- an
# untracked file was omitted from a list built with `git ls-files` once, and a client
# hostname reached a published doc as a result.
cd "$(dirname "$0")"
# detection/campaign-iocs-* publishes ATTACKER infrastructure (C2, payload hosts).
# Those IPs are meant to be public; flagging them would train the audit to ignore
# its own output. Client identifiers are still checked everywhere else.
PAT='([0-9]{1,3}\.){3}[0-9]{1,3}|killb|/home/|BMINET|CLONESRV|CHQ-|amanty|chinguitel|apweb2|tekavoul|sedadev|bnm|bpm\.mr|ige\.mr|eljawal|gendrim|chinguitel|82\.151|102\.216|41\.138|193\.146|nemesiis-cve-2026-142748-poc|INTEL-DELTA|VENDOR-DB-SWEEP|POC-DELTA'
hits=$(find . -type f \( -name '*.py' -o -name '*.md' -o -name '*.txt' -o -name '*.toml' -o -name '*.yml' -o -name '*.json' \) \
        -not -path './.git/*' -not -path '*__pycache__*' -not -path './build/*' \
        -not -path './detection/campaign-iocs-*' \
        -print0 | xargs -0 grep -InoE ".{0,24}($PAT).{0,24}" 2>/dev/null \
        | grep -vE 'CVE-2026|127\.0\.0\.1|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|6\.2\.9200|example\.invalid|iis\.example|Chrome/[0-9]|Safari/537')
if [ -n "$hits" ]; then
  echo "SCRUB FAILED:"; echo "$hits" | sed 's/^/  /'; exit 1
fi
echo "scrub clean"
