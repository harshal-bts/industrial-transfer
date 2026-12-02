"""
generate_1gb_demo_ele.py
Generates a 1.0 GiB (1,073,741,824 bytes) high-entropy `.ele` demo file outside OneDrive
(default: C:\\IST_POC\\LargeDemo\\demo_1gb_industrial.ele) for testing 1 GB encrypted SMB
transfer throughput and mid-transfer Wi-Fi disconnect / checkpoint delta resume.

High-entropy bytes ensure zlib cannot shrink the 1 GB payload to a few kilobytes,
producing ~256 encrypted 4 MiB chunks so you can pause or drop Wi-Fi mid-transfer
and observe exact chunk-level resume.
"""

from __future__ import annotations

import argparse
import os
import time
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a 1 GB high-entropy .ele demo file")
    parser.add_argument(
        "--out",
        default=r"C:\IST_POC\LargeDemo\demo_1gb_industrial.ele",
        help="Output .ele file path (outside OneDrive recommended)",
    )
    parser.add_argument("--size-mb", type=int, default=1024, help="Size in MiB (default: 1024 = 1 GiB)")
    args = parser.parse_args()

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    block_size = 16 * 1024 * 1024  # 16 MiB
    total_bytes = args.size_mb * 1024 * 1024
    written = 0
    t0 = time.monotonic()

    print(f"Generating {args.size_mb} MiB high-entropy .ele file at: {out_path}")
    with open(out_path, "wb") as fh:
        # Write realistic .ele binary header first
        header = b"ELE_INDUSTRIAL_BINARY_V1\n"
        fh.write(header)
        written += len(header)
        while written < total_bytes:
            chunk_len = min(block_size, total_bytes - written)
            fh.write(os.urandom(chunk_len))
            written += chunk_len
            pct = (written / total_bytes) * 100.0
            print(f"\r  Progress: {written / (1024 * 1024):.0f} / {args.size_mb} MiB ({pct:.0f}%)", end="", flush=True)

    # Backdate mtime by 60s so it immediately passes the 5s active-write stability window
    old_t = time.time() - 60.0
    os.utime(out_path, (old_t, old_t))
    elapsed = time.monotonic() - t0
    print(f"\nDone! Created {out_path} ({out_path.stat().st_size:,} bytes) in {elapsed:.1f}s.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
