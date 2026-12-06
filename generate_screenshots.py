"""
High-Resolution Terminal Screenshot Generator for VANGUARD
Renders ANSI-colored terminal output into dark-mode macOS terminal windows.
Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher
"""

import os
import re
import subprocess
from PIL import Image, ImageDraw, ImageFont

# ANSI to RGB Color Mapping (GitHub Dark theme terminal palette)
ANSI_COLORS = {
    '0': (201, 209, 217),    # reset / normal text
    '1': (255, 255, 255),    # bold / bright white
    '30': (72, 79, 88),      # black
    '31': (255, 123, 114),   # red
    '32': (126, 231, 135),   # green
    '33': (210, 153, 34),    # yellow
    '34': (88, 166, 255),    # blue
    '35': (210, 168, 255),   # magenta
    '36': (56, 139, 253),    # cyan
    '37': (201, 209, 217),   # white
    '90': (139, 148, 158),   # bright black (gray)
    '91': (255, 123, 114),   # bright red
    '92': (86, 211, 100),    # bright green
    '93': (227, 179, 65),    # bright yellow
    '94': (110, 186, 255),   # bright blue
    '95': (219, 179, 255),   # bright magenta
    '96': (86, 212, 221),    # bright cyan
    '97': (240, 246, 252),   # bright white
}

def parse_ansi(text):
    """Parses ANSI text into (styled_segments, plain_text) lines."""
    ansi_regex = re.compile(r'\033\[([0-9;]+)m')
    lines = text.split('\n')
    parsed_lines = []

    for line in lines:
        segments = []
        last_idx = 0
        current_color = ANSI_COLORS['0']
        is_bold = False

        for match in ansi_regex.finditer(line):
            start, end = match.span()
            if start > last_idx:
                raw_text = line[last_idx:start]
                segments.append((raw_text, current_color, is_bold))
            codes = match.group(1).split(';')
            for code in codes:
                if code == '0':
                    current_color = ANSI_COLORS['0']
                    is_bold = False
                elif code == '1':
                    is_bold = True
                elif code in ANSI_COLORS:
                    current_color = ANSI_COLORS[code]
            last_idx = end

        if last_idx < len(line):
            segments.append((line[last_idx:], current_color, is_bold))

        parsed_lines.append(segments)
    return parsed_lines

def render_terminal_window(ansi_text, output_path, title="vanguard — bash — 80x24"):
    """Renders ANSI text into a polished macOS style terminal capture."""
    parsed_lines = parse_ansi(ansi_text)

    font_path = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
    font_bold_path = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"

    font_size = 13
    font = ImageFont.truetype(font_path, font_size)
    font_bold = ImageFont.truetype(font_bold_path, font_size)

    char_w = 7.8
    line_h = 19
    padding_x = 24
    header_h = 38
    padding_bottom = 24

    max_cols = 100
    for segs in parsed_lines:
        line_len = sum(len(text) for text, _, _ in segs)
        if line_len > max_cols:
            max_cols = line_len

    img_w = max(960, int(max_cols * char_w) + (padding_x * 2))
    content_h = len(parsed_lines) * line_h
    img_h = header_h + content_h + padding_bottom

    img = Image.new("RGBA", (img_w, img_h), (13, 17, 23, 255))
    draw = ImageDraw.Draw(img)

    # Header bar
    draw.rectangle([(0, 0), (img_w, header_h)], fill=(22, 27, 34, 255))
    draw.line([(0, header_h), (img_w, header_h)], fill=(48, 54, 61, 255), width=1)

    # Window dots
    draw.ellipse([(14, 13), (26, 25)], fill=(255, 95, 86, 255))
    draw.ellipse([(34, 13), (46, 25)], fill=(255, 189, 46, 255))
    draw.ellipse([(54, 13), (66, 25)], fill=(39, 201, 63, 255))

    # Title
    title_font = ImageFont.truetype(font_path, 11)
    title_w = len(title) * 6.5
    draw.text(((img_w - title_w) / 2, 12), title, fill=(139, 148, 158, 255), font=title_font)

    # Render lines
    y = header_h + 14
    for segs in parsed_lines:
        x = padding_x
        for text, color, is_bold in segs:
            active_font = font_bold if is_bold else font
            draw.text((x, y), text, fill=(*color, 255), font=active_font)
            x += len(text) * char_w
        y += line_h

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    img.save(output_path, "PNG")
    print(f"Generated: {output_path} ({img_w}x{img_h})")

def main():
    root = os.path.dirname(os.path.abspath(__file__))
    assets_dir = os.path.join(root, "assets")
    os.makedirs(assets_dir, exist_ok=True)

    # 1. Screenshot 1: CLI Overview & Banner
    out1 = subprocess.run(
        ["python3", "vanguard/vanguard.py", "--help"],
        cwd=root, capture_output=True, text=True
    ).stdout
    # Prepend banner
    banner_out = subprocess.run(
        ["python3", "-c", "import sys; sys.path.insert(0, '.'); from vanguard.vanguard import print_banner; print_banner()"],
        cwd=root, capture_output=True, text=True
    ).stdout
    cli_text = banner_out + "\n$ python3 vanguard/vanguard.py --help\n" + out1
    render_terminal_window(cli_text, os.path.join(assets_dir, "screenshot1_cli_overview.png"), "vanguard — cli-overview — 100x28")

    # 2. Screenshot 2: Module 1 Workflow & PPE Audit
    out2 = subprocess.run(
        ["python3", "vanguard/vanguard.py", "scan-pipeline", "--workflow", "demo_env/.github/workflows/deploy.yml"],
        cwd=root, capture_output=True, text=True
    ).stdout
    render_terminal_window(out2, os.path.join(assets_dir, "screenshot2_workflow_audit.png"), "vanguard — module1-workflow-ppe — 100x32")

    # 3. Screenshot 3: Module 2 Secrets Sentinel
    out3 = subprocess.run(
        ["python3", "vanguard/vanguard.py", "scan-secrets", "--path", "demo_env/src/config.py"],
        cwd=root, capture_output=True, text=True
    ).stdout
    render_terminal_window(out3, os.path.join(assets_dir, "screenshot3_secrets_sentinel.png"), "vanguard — module2-secrets-sentinel — 100x30")

    # 4. Screenshot 4: Module 3 Dependency Shield
    out4_req = subprocess.run(
        ["python3", "vanguard/vanguard.py", "scan-deps", "--manifest", "demo_env/requirements.txt"],
        cwd=root, capture_output=True, text=True
    ).stdout
    render_terminal_window(out4_req, os.path.join(assets_dir, "screenshot4_dependency_shield.png"), "vanguard — module3-dependency-shield — 100x28")

    # 5. Screenshot 5: Executive Scorecard
    out5 = subprocess.run(
        ["python3", "vanguard/vanguard.py", "full-audit", "--target", "demo_env"],
        cwd=root, capture_output=True, text=True
    ).stdout
    # Extract only the scorecard portion for ultra-crisp display
    if "VANGUARD EXECUTIVE SUPPLY CHAIN SCORECARD" in out5:
        scorecard_part = out5[out5.find("=================================================================================="):]
    else:
        scorecard_part = out5
    render_terminal_window(scorecard_part, os.path.join(assets_dir, "scorecard.png"), "vanguard — executive-slsa-scorecard — 100x30")

if __name__ == "__main__":
    main()
