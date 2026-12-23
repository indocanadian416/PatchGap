"""Build the site from saved, offline sample data for the browser tests: python3 -m tests.e2e.build_site"""
import shutil
import sys
from datetime import timedelta
from pathlib import Path

from tests.fake import Sandbox, World, iso, z

NOW = z("2026-12-23T01:14:52Z")  # Tue Dec 22, 8:14 p.m. Toronto
OUT = Path(__file__).resolve().parent / ".site"


def main():
    box = Sandbox()
    w = World(NOW - timedelta(hours=3))
    assert box.run(w) == 0
    day = "2026-12-22"
    w.add_kev("CVE-2026-145459", day, vendor="Apple", product="iOS and iPadOS", due="2026-12-25", published="2026-12-21T20:46:03Z")
    w.add_kev("CVE-2026-138442", day, vendor="Example Networks", product="Edge Gateway Management Console with an unusually long product name for layout testing",
              due="2027-01-12", published="2026-12-17T10:00:00Z")
    w.add_kev("CVE-2026-150001", day, vendor="Acme", product="Portal", published="2026-12-23T00:30:00Z")  # listed before disclosure
    w.add_euvd("CVE-2026-145459\n", "Dec 22, 2026, 12:00:00 AM")
    w.circl.append(w.circl_row("CVE-2026-160001", "kevintel", iso(NOW - timedelta(hours=1))))
    w.add_record("CVE-2026-157915", iso(NOW - timedelta(hours=10)), ssvc="poc", cvss=8.8, vendor="TOTOLINK", product="X6000R")
    w.add_record("CVE-2026-157001", iso(NOW - timedelta(hours=5)), ssvc="poc", cvss=None, vendor="Example", product="Router")
    w.nuclei.add("CVE-2026-157001")
    w.hunts["hunts/CD-168-example.md"] = "Hunt for CVE-2026-145459."
    assert box.run(w, NOW) == 0
    if OUT.exists():
        shutil.rmtree(OUT)
    shutil.copytree(box.out, OUT)
    box.close()
    print(f"built {OUT}")


if __name__ == "__main__":
    sys.exit(main())
