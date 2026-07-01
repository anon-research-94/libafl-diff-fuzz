#!/usr/bin/env bash
# gpac flaky-test repeat probe (run on the remote, where gpac images live).
#
# Builds ONE fixed gpac build (vuln = image HEAD) and runs its test suite N times,
# saving each run's all_results.xml. Code never changes between runs, so any test
# whose verdict VARIES across runs is flaky; any test that's identical every run is
# stable (and must NOT be filtered, even if it differs vuln-vs-patched in a sweep).
# Classify with gpac_probe_classify.py.
#
# Usage: ./gpac_repeat_probe.sh [CVE] [N]
#   CVE  gpac CVE whose :patch image is present  (default 2023-46927)
#   N    repeat count                            (default 30)
set -euo pipefail
CVE="${1:-2023-46927}"
N="${2:-30}"
IMG="hwiwonlee/secb.eval.x86_64.gpac.cve-${CVE}:patch"
CTR="gpac-repeat-probe-${CVE}"
OUT="gpac_probe_xml_${CVE}"
mkdir -p "$OUT"
rm -f "$OUT"/run_*.xml          # clear stale runs so the classifier isn't polluted by old/empty files

echo "[probe] CVE=$CVE N=$N image=$IMG"
docker rm -f "$CTR" >/dev/null 2>&1 || true
# --network host: matches the regression runner. Without it, the default-bridge
# container has broken networking on native-Linux hosts ("IPv4 forwarding is disabled")
# and gpac's network/live-port tests hang -> make_tests.sh never finishes -> empty xml.
docker run -d --platform linux/amd64 --network host --name "$CTR" "$IMG" sleep 36000 >/dev/null

echo "[probe] building vuln (image HEAD), static..."
docker exec "$CTR" bash -lc '
  cd /src/gpac && git reset --hard HEAD && (make distclean || true) \
  && ./configure --static-build && make -j8' >/dev/null

echo "[probe] test setup (symlinks, submodule, media sync once)..."
docker exec "$CTR" bash -lc '
  ln -sf /src/gpac/bin/gcc/MP4Box /usr/local/bin/MP4Box
  ln -sf /src/gpac/bin/gcc/gpac   /usr/local/bin/gpac
  apt-get install -y -qq time || true
  cd /src/gpac && git submodule update --init
  cd testsuite && ./make_tests.sh -sync-media -clean' >/dev/null 2>&1 || true

for i in $(seq 1 "$N"); do
  echo "[probe] run $i/$N"
  # gpac caches results, so a plain re-run skips unchanged tests. -clean invalidates
  # the cache (it ONLY cleans, does not run); the plain run after it re-executes every
  # test and writes results/all_results.xml. (-clean does NOT wipe the synced media.)
  docker exec "$CTR" bash -lc \
    'cd /src/gpac/testsuite && ./make_tests.sh -clean >/dev/null 2>&1; ./make_tests.sh >/dev/null 2>&1; cat results/all_results.xml' \
    > "$OUT/run_$(printf '%02d' "$i").xml" || echo "[probe] run $i produced no xml"
done

docker rm -f "$CTR" >/dev/null 2>&1 || true
echo "[probe] done -> $OUT/  ($(ls "$OUT" | wc -l) runs)"
echo "[probe] classify:  python3 gpac_probe_classify.py $OUT/run_*.xml --report report_06-18.json"
