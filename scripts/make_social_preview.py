#!/usr/bin/env python3
"""Generate docs/social-preview.png (1280x640) from results/*.json. Needs Pillow (not a runtime dependency).

  python3 scripts/make_social_preview.py

Every number on the image is read from results/h5b.json and results/timing.json.
GitHub has no public API for uploading it: set it in Settings > Social preview.
"""
import json
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
W, H = 1280, 640
FONTS = "/usr/share/fonts/truetype/dejavu/"


def font(name, size):
    return ImageFont.truetype(FONTS + name, size)


def main():
    h5b = json.loads((ROOT / "results/h5b.json").read_text())
    t = json.loads((ROOT / "results/timing.json").read_text())
    s = h5b["label_sets"]["all_labels"]
    a, b, c = (s[m]["FP"] for m in ("A_version_only", "B_distro_aware", "C_trivy"))
    n_aff = s["B_distro_aware"]["FN"]["n"]
    found = n_aff - s["B_distro_aware"]["FN"]["k"]
    img = Image.new("RGB", (W, H), "#0d1117")
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 10], fill="#2ea043")
    d.text((70, 60), "defensive-ai", font=font("DejaVuSans-Bold.ttf", 76), fill="#f0f6fc")
    d.text((70, 165), "Fully offline host security for Linux.", font=font("DejaVuSans-Bold.ttf", 40), fill="#7ee787")
    for i, line in enumerate(("Evidence-graded findings (banner matches capped at WARNING)",
                              "Exposed AI infrastructure: Ollama, Docker API, MCP, Open WebUI, OpenClaw",
                              "Playbook fixes with a diff, re-scan to verify, and rollback")):
        d.text((70, 235 + 40 * i), "\u2022 " + line, font=font("DejaVuSans.ttf", 27), fill="#c9d1d9")
    d.rounded_rectangle([70, 395, W - 70, 575], radius=16, fill="#161b22", outline="#30363d", width=2)
    d.text((100, 415), f"Preregistered OpenSSH corpus: {s['n']} pairs, {b['n']} not-affected + {n_aff} affected",
           font=font("DejaVuSans-Bold.ttf", 25), fill="#f0f6fc")
    d.text((100, 465), f"False positives: {a['k']}/{a['n']} naive version-only  \u2192  {b['k']}/{b['n']} distro-aware"
                       f"   (Trivy {c['k']}/{c['n']})", font=font("DejaVuSans.ttf", 27), fill="#c9d1d9")
    d.text((100, 510), f"Detected {found}/{n_aff} affected pairs   \u00b7   scan ~{t['wall_s_median']} s, "
                       f"{t['peak_rss_mib']} MiB", font=font("DejaVuSans.ttf", 27), fill="#c9d1d9")
    d.text((70, 595), "github.com/anurag-gr/defensive-ai  \u00b7  numbers: results/h5b.json, results/timing.json",
           font=font("DejaVuSansMono.ttf", 18), fill="#8b949e")
    out = ROOT / "docs" / "social-preview.png"
    img.save(out, optimize=True)
    print(f"wrote {out.relative_to(ROOT)} {img.size}")


if __name__ == "__main__":
    main()
