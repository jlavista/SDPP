"""Render the site's versioned IETF Markdown with kramdown-rfc and xml2rfc."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


def build(source: Path, ruby_script: Path) -> None:
    print(source.name, flush=True)
    date = re.search(r"^date: (\d{4}-\d\d-\d\d)$", source.read_text(encoding="utf-8"), re.M)
    if not date:
        sys.exit(f"Missing ISO date in {source}")
    renderer = ["xml2rfc", "--no-network", "--date", date[1]]
    intermediate = Path("build", source.stem + ".kd.xml")
    try:
        with intermediate.open("wb") as output:
            subprocess.run(["ruby", ruby_script, "-3", source], stdout=output, check=True)
        xml = source.with_suffix(".xml")
        subprocess.run([*renderer, intermediate, "--v2v3", "-o", xml], check=True)
        subprocess.run([*renderer, xml, "--text", "--html", "--no-rfc-local"], check=True)
        # Keep platform line endings and renderer padding out of the published bytes.
        for artifact in (xml, source.with_suffix(".txt"), source.with_suffix(".html")):
            data = artifact.read_bytes().replace(b"\r\n", b"\n")
            artifact.write_bytes(re.sub(rb"[ \t]+\n", b"\n", data))
    finally:
        intermediate.unlink(missing_ok=True)


if __name__ == "__main__":
    kramdown = shutil.which("kramdown-rfc")
    if not kramdown or not shutil.which("xml2rfc") or not shutil.which("ruby"):
        sys.exit("Add Ruby, kramdown-rfc and xml2rfc to PATH before building drafts.")
    # On Windows the Ruby entry point is next to the .bat wrapper.
    ruby_script = Path(kramdown)
    if ruby_script.suffix.lower() == ".bat":
        ruby_script = ruby_script.with_suffix("")
    # Older revisions are published, signed artifacts; never render them in place.
    sources = [Path("public", "drafts", f"draft-lavista-sdpp-{revision}.md")
               for revision in ("04", "evidence-03", "witness-01", "embedded-03")]
    if not all(source.is_file() for source in sources):
        sys.exit("Run the draft build from the repository root with all current sources.")
    Path("build").mkdir(exist_ok=True)
    os.environ.setdefault("KRAMDOWN_REFCACHEDIR", str(Path("build", "sdpp-rfc-cache").resolve()))
    for draft in sources:
        build(draft, ruby_script)
