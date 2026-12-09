"""Render actual asciicast output to a captioned MP4. Requires Pillow and ffmpeg."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import textwrap

from PIL import Image, ImageDraw, ImageFont


def main():
    p = argparse.ArgumentParser()
    p.add_argument("cast", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--font", default="/usr/share/fonts/dejavu/DejaVuSansMono.ttf")
    args = p.parse_args()
    lines = args.cast.read_text().splitlines()
    events = [json.loads(line) for line in lines[1:]]
    font = ImageFont.truetype(args.font, 18)
    heading = ImageFont.truetype(args.font, 26)
    frames = []
    terminal = []
    stage = "Сборка и проверки"
    # Render only captured text; insert reading pauses between actual events.
    for timestamp, kind, value in events:
        if kind != "o":
            continue
        value = value.replace("\r", "")
        terminal.extend(value.rstrip("\n").split("\n"))
        if "3. Mutate" in value:
            stage = "Поиск расхождений: два парсера, один вход"
        elif "4. Reproduce" in value:
            stage = "Находка воспроизводится отдельной командой"
        elif "5. Remove" in value:
            stage = "Минимизация: удаление несущественных байтов"
        elif "7. Repeat" in value:
            stage = "После исправления: контрольная кампания"
        elif "8. Detect" in value:
            stage = "Отдельный стенд: аварийное завершение"
        elif "9. Terminate" in value:
            stage = "Отдельный стенд: ограничение времени"
        wrapped = []
        for line in terminal:
            wrapped.extend(textwrap.wrap(line, width=118, replace_whitespace=False, drop_whitespace=False) or [""])
        frames.append((timestamp, wrapped[-23:], stage, "DEMO PASS" in value))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="dfuzz-video-") as temp:
        temp = Path(temp)
        entries = []
        # Merge events close in time, retaining commands and final results as key frames.
        selected = []
        for i, frame in enumerate(frames):
            previous_time = selected[-1][0] if selected else -100
            command = "$ " in events[i][2]
            if command or frame[0] - previous_time >= 0.6 or frame[3] or "[exit " in events[i][2]:
                selected.append(frame)
        for i, (ts, text, caption, passed) in enumerate(selected):
            img = Image.new("RGB", (1440, 900), "#0c1222")
            d = ImageDraw.Draw(img)
            d.rounded_rectangle((36, 28, 1404, 872), radius=20, fill="#131d32", outline="#304563", width=2)
            d.text((64, 48), "DFUZZ | C11 / Linux", font=heading, fill="#86e3cf")
            d.text((64, 96), caption, font=heading, fill="#e6edf7")
            d.text((64, 144), "seed 42 · ASan / UBSan · две реализации Base64", font=font, fill="#9caec9")
            y = 206
            for line in text:
                color = "#86e3cf" if line.startswith("$") or "PASS" in line else "#dde6f5"
                if "finding " in line or "finding_flags=" in line:
                    color = "#ffce7b"
                d.text((64, y), line, font=font, fill=color)
                y += 26
            d.text((64, 832), "Поиск расхождений · воспроизведение · минимизация", font=font, fill="#8296b6")
            file = temp / f"frame-{i:04d}.png"
            img.save(file)
            gap = selected[i + 1][0] - ts if i + 1 < len(selected) else 8
            duration = max(1.2, min(gap, 6))
            if any(line.startswith("$ ") for line in text[-4:]):
                duration = max(duration, 2.5)
            entries.append(f"file '{file.as_posix()}'\nduration {duration:.3f}\n")
        manifest = temp / "frames.txt"
        manifest.write_text("".join(entries) + f"file '{file.as_posix()}'\n")
        subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "concat", "-safe", "0",
                        "-i", str(manifest), "-vf", "fps=24", "-c:v", "libx264", "-crf", "24", "-pix_fmt", "yuv420p",
                        "-movflags", "+faststart", str(args.output)], check=True)
    print(args.output)


if __name__ == "__main__":
    main()
