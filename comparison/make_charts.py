#!/usr/bin/env python3
"""
Turn comparison/results/ into images for the report:

  * charts (matplotlib)           -> comparison/screenshots/chart_*.png
  * console screenshots, one per test, rendered in terminal colours
                                  -> comparison/screenshots/0N_*.png

    python comparison/make_charts.py      (after compare_ciphers.py)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = Path(__file__).resolve().parent
RES = HERE / "results"
SHOTS = HERE / "screenshots"
sys.path.insert(0, str(HERE.parent / "tools"))
import capture_evidence  # noqa: E402  (terminal-style renderer of the previous project)

_base_colour = capture_evidence.colour_for
NEUTRAL = {"on": False}


def colour_for(line: str):
    """Green = protection worked, red = data damaged or exposed."""
    low = line.lower()
    if NEUTRAL["on"]:                       # summary table: plain text, coloured header only
        if "=====" in line:
            return (121, 192, 255)
        return (126, 231, 135) if "criterion" in low or "summary" in low else (201, 209, 217)
    if any(w in low for w in ("attack worked", "silently", "recovers p2", "garbage", "0.00 %", "cannot decrypt")):
        return (255, 107, 107)
    if any(w in low for w in ("rejected", "blocked", "100.00 %", "| yes", "sent instantly", "stays secret")):
        return (126, 231, 135)
    return _base_colour(line)


capture_evidence.colour_for = colour_for
render = capture_evidence.render

# fixed categorical order (validated palette): blue, orange, aqua, yellow
COLORS = {"AES-256-CBC": "#257de0", "ChaCha20": "#f47230",
          "AES-256-GCM": "#00b894", "ChaCha20-Poly1305": "#f2a600"}
ORDER = list(COLORS)
TEXT, MUTED, GRID = "#1f1f1f", "#6b6b6b", "#e6e6e6"

plt.rcParams.update({
    "font.family": "Segoe UI", "font.size": 10, "axes.edgecolor": GRID,
    "axes.labelcolor": TEXT, "xtick.color": MUTED, "ytick.color": MUTED,
    "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True,
    "grid.color": GRID, "grid.linewidth": 0.8, "axes.axisbelow": True,
    "legend.frameon": False, "figure.dpi": 150,
})


def title(ax, main: str, sub: str) -> None:
    ax.set_title(main, loc="left", fontsize=12, fontweight="bold", color=TEXT, pad=22)
    ax.text(0, 1.02, sub, transform=ax.transAxes, fontsize=9, color=MUTED)


def grouped_bars(ax, groups: list[str], series: dict[str, list[float]], fmt: str) -> None:
    n = len(series)
    w = 0.8 / n
    for i, (name, vals) in enumerate(series.items()):
        xs = [g + (i - (n - 1) / 2) * w for g in range(len(groups))]
        bars = ax.bar(xs, vals, w * 0.92, color=COLORS.get(name, "#257de0"), label=name)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, b.get_height(), fmt.format(v),
                    ha="center", va="bottom", fontsize=7.5, color=TEXT)
    ax.set_xticks(range(len(groups)), groups)
    ax.grid(axis="x", visible=False)


def main() -> None:
    SHOTS.mkdir(exist_ok=True)
    r = json.loads((RES / "results.json").read_text(encoding="utf-8"))

    # 1. throughput vs data size (encryption)
    thr = r["speed"]["throughput"]
    sizes = list(thr["AES-256-CBC"].keys())
    labels = [f"{int(s) // 1048576} MiB" if int(s) >= 1048576 else
              f"{int(s) // 1024} KiB" if int(s) >= 1024 else f"{s} B" for s in sizes]
    fig, ax = plt.subplots(figsize=(9, 4.6))
    grouped_bars(ax, labels, {n: [thr[n][s]["encrypt"] for s in sizes] for n in ORDER}, "{:,.0f}")
    ax.set_ylabel("Encryption speed (MB/s)")
    ax.set_xlabel("Size of data encrypted in one call")
    title(ax, "Speed: encryption throughput on the client",
          "Higher is better. AES uses the CPU's AES-NI hardware; ChaCha20 runs in software.")
    ax.legend(ncol=4, loc="upper left", fontsize=8.5)
    ax.set_ylim(0, max(thr[n][s]["encrypt"] for n in ORDER for s in sizes) * 1.18)
    fig.tight_layout()
    fig.savefig(SHOTS / "chart_1_speed.png")
    plt.close(fig)

    # 2. no hardware acceleration
    sw = r["software"]
    fig, ax = plt.subplots(figsize=(7, 3.4))
    names = ["AES-256 (pure Python)", "ChaCha20 (pure Python)"]
    vals = [sw[n] for n in names]
    bars = ax.barh(names, vals, color=["#257de0", "#f47230"], height=0.5)
    for b, v in zip(bars, vals):
        ax.text(v, b.get_y() + b.get_height() / 2, f"  {v:,.0f} KiB/s", va="center", color=TEXT)
    ax.set_xlabel("Speed (KiB/s)")
    ax.grid(axis="y", visible=False)
    ax.invert_yaxis()
    ax.set_xlim(0, max(vals) * 1.25)
    title(ax, f"Speed without hardware help: ChaCha20 is {sw['ratio_chacha_over_aes']:.0f}x faster",
          "Same textbook algorithms written in pure Python, 64 KiB encrypted.")
    fig.tight_layout()
    fig.savefig(SHOTS / "chart_2_software.png")
    plt.close(fig)

    # 3. bytes on the wire for small messages
    wire = r["memory"]["wire_bytes"]
    msizes = ["1", "15", "16", "17", "100"]
    fig, ax = plt.subplots(figsize=(9, 4.4))
    grouped_bars(ax, [f"{m} B" for m in msizes],
                 {n: [wire[n][m] for m in msizes] for n in ORDER}, "{:.0f}")
    ax.set_ylabel("Bytes sent (IV/nonce + ciphertext + tag)")
    ax.set_xlabel("Plaintext message size")
    title(ax, "Memory / size: bytes on the wire for one short message",
          "CBC pads to a 16-byte block; a stream cipher's ciphertext equals the plaintext length.")
    ax.legend(ncol=4, loc="upper left", fontsize=8.5)
    ax.set_ylim(0, max(max(wire[n][m] for m in msizes) for n in ORDER) * 1.25)
    fig.tight_layout()
    fig.savefig(SHOTS / "chart_3_size.png")
    plt.close(fig)

    # 4. reliability: damage from 1 bit error + tamper detection
    rel = r["reliability"]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(10, 4))
    dmg = {"AES-256-CBC": rel["bit_flip"]["AES-256-CBC"]["bad_bytes"],
           "ChaCha20": rel["bit_flip"]["ChaCha20"]["bad_bytes"]}
    bars = a1.bar(list(dmg), list(dmg.values()), color=[COLORS[n] for n in dmg], width=0.5)
    for b, v in zip(bars, dmg.values()):
        a1.text(b.get_x() + b.get_width() / 2, v, f"{v} B", ha="center", va="bottom", color=TEXT)
    a1.set_ylabel("Plaintext bytes damaged")
    a1.set_ylim(0, 22)
    a1.grid(axis="x", visible=False)
    title(a1, "1 flipped bit in transit", "Error propagation (unauthenticated modes)")
    det = rel["detection"]
    trials = r["reliability"].get("trials") or 2000
    pct = {n: 100 * det[n] / trials for n in ORDER}
    bars = a2.bar(range(4), list(pct.values()), color=[COLORS[n] for n in ORDER], width=0.6)
    for b, v in zip(bars, pct.values()):
        a2.text(b.get_x() + b.get_width() / 2, v, f"{v:.1f} %", ha="center", va="bottom", color=TEXT)
    a2.set_xticks(range(4), ["AES-CBC", "ChaCha20", "AES-GCM", "ChaCha20-\nPoly1305"])
    a2.set_ylim(0, 115)
    a2.set_ylabel("Modifications detected")
    a2.grid(axis="x", visible=False)
    title(a2, f"Tampering detected ({trials} random bit flips)", "Only authenticated (AEAD) modes notice")
    fig.tight_layout()
    fig.savefig(SHOTS / "chart_4_reliability.png")
    plt.close(fig)

    # console screenshots, one per section
    lines = (RES / "console_output.txt").read_text(encoding="utf-8").splitlines()
    marks = [i for i, ln in enumerate(lines) if ln.startswith("  TEST") or ln.startswith("  SUMMARY")]
    header_end = marks[0] - 1
    parts = [("01_setup_and_speed", 0, marks[2] - 1),        # header + test 1 + 1b
             ("02_memory", marks[2] - 1, marks[3] - 1),
             ("03_reliability", marks[3] - 1, marks[4] - 1),
             ("04_client_transfer", marks[4] - 1, marks[5] - 1),
             ("05_summary", marks[5] - 1, len(lines))]
    del header_end
    tmp = RES / "_part.txt"
    for name, a, b in parts:
        tmp.write_text("\n".join(lines[a:b]) + "\n", encoding="utf-8")
        NEUTRAL["on"] = name == "05_summary"
        render(tmp, SHOTS / f"{name}.png",
               "PS> python comparison\\compare_ciphers.py    -    " + name.split("_", 1)[1].replace("_", " "))
    tmp.unlink()


if __name__ == "__main__":
    main()
