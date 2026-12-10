#!/usr/bin/env bash
# Turns the recordings capture.mjs left in scripts/docs/.out (gifs.json + frames/<name>/) into
# docs/assets/gif-*.gif: 800 px wide, 10 fps, a per-GIF palette, duplicate frames dropped, each
# under GIF_MAX_BYTES (default 2.5 MB; steps down colours and frame rate until it fits).
# Needs ffmpeg; uses gifsicle for a final lossless squeeze when it is installed.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
assets="${DOCS_ASSETS:-$here/../../docs/assets}"
manifest="$here/.out/gifs.json"
max="${GIF_MAX_BYTES:-2500000}"
width="${GIF_WIDTH:-800}"

command -v ffmpeg >/dev/null || { echo "make-gifs: ffmpeg is required" >&2; exit 1; }
[ -f "$manifest" ] || { echo "make-gifs: $manifest not found; run capture.mjs first" >&2; exit 1; }
mkdir -p "$assets"

entries="$(node -e '
  const m = require(process.argv[1]);
  for (const g of m) console.log([g.name, g.frames, g.seconds].join("\t"));
' "$manifest")"

while IFS=$'\t' read -r name frames dur; do
  [ -n "$name" ] || continue
  src="$here/$frames"
  out="$assets/$name.gif"
  ok=0
  for attempt in "12 160" "10 128" "10 96" "8 64"; do
    set -- $attempt
    fps="$1"; colors="$2"
    ffmpeg -nostdin -v error -y -f concat -safe 0 -i "$src" -vf \
      "fps=$fps,scale=$width:-1:flags=lanczos,mpdecimate=hi=512:lo=256:frac=0.5,split[a][b];[a]palettegen=max_colors=$colors:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle" \
      -fps_mode vfr -loop 0 "$out"
    if command -v gifsicle >/dev/null; then
      gifsicle -O3 --batch "$out" 2>/dev/null || true
    fi
    size="$(stat -c %s "$out")"
    if [ "$size" -le "$max" ]; then ok=1; break; fi
    echo "make-gifs: $name is $size bytes at ${fps}fps/${colors} colours, trying smaller"
  done
  [ "$ok" = 1 ] || echo "make-gifs: WARNING $name is still over $max bytes" >&2
  printf 'make-gifs: %-22s %6s KB  (%s fps, %s colours, %ss)\n' "$name.gif" "$(( $(stat -c %s "$out") / 1024 ))" "$fps" "$colors" "$dur"
done <<< "$entries"
