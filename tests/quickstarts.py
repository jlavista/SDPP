"""Run the published examples after building the libraries, then check their output offline."""
import base64
import html
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET

import sdpp

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "libraries"
EXAMPLES = dict(re.findall(r'<details class="lib-example"[^>]*><summary>(.*?)</summary>\s*<pre><code>(.*?)</code>',
                           (ROOT / "developers.html").read_text(encoding="utf8"), re.S))
CASES = json.loads((ROOT / "fixtures" / "sdpp-embedded-vectors-00.json").read_bytes())["cases"]
PDF = base64.b64decode(next(case["unsigned_base64"] for case in CASES if case["id"] == "pdf"))


def compile_example(language, work):
    source = html.unescape(EXAMPLES[language])
    if language == "Python":
        return [sys.executable, "-c", source]
    if language == "Node.js":
        package = work / "node_modules" / "sdpp"
        shutil.copytree(LIB / "node" / "dist", package / "dist")
        shutil.copy(LIB / "node" / "package.json", package)
        (work / "main.mjs").write_text(source, encoding="utf8")
        return ["node", "main.mjs"]
    exe = work / ("example.exe" if os.name == "nt" else "example")
    if language == "Go":
        main = work / "main.go"
        main.write_text(source, encoding="utf8")
        subprocess.run(["go", "build", "-o", exe, main], cwd=LIB / "go", check=True)
        return [exe]
    if language == "Rust":
        crate = LIB / "rust"
        (work / "src").mkdir()
        (work / "src" / "main.rs").write_text(source, encoding="utf8")
        (work / "Cargo.toml").write_text(f"""[package]
name = "quickstart"
version = "0.1.0"
edition = "2021"
[dependencies]
sdpp = {{ path = '{crate}' }}
[profile.dev.package."*"]
opt-level = 3
""", encoding="utf8")
        shutil.copy(crate / "Cargo.lock", work)
        subprocess.run(["cargo", "build", "--offline", "--target-dir", crate / "target"], cwd=work, check=True)
        return [crate / "target" / "debug" / ("quickstart.exe" if os.name == "nt" else "quickstart")]
    if language == "Java":
        # Reuse the exact classpath of the Maven conformance run.
        report = LIB / "java" / "target" / "surefire-reports" / "TEST-net.sdpp.ConformanceTest.xml"
        cp = ET.parse(report).find("./properties/property[@name='java.class.path']").attrib["value"]
        (work / "QuickStart.java").write_text(source, encoding="utf8")
        return ["java", "-cp", cp, "QuickStart.java"]
    if language == "C#":
        project = LIB / "csharp" / "src" / "Sdpp" / "Sdpp.csproj"
        (work / "Program.cs").write_text(f'#:project {project}\n{source}', encoding="utf8")
        return ["dotnet", "run", "--file", "Program.cs"]
    raise ValueError(language)


for name in sys.argv[1:] or ["Python", "Node.js", "Go", "Rust", "C#", "Java"]:
    print(f"Running {name}", flush=True)
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        command = compile_example(name, directory)
        key = sdpp.generate_key()
        key_record = sdpp.dns_txt_record(sdpp.public_key(key))

        def lookup(owner):
            assert owner == "key1._sdpp.example.org", owner
            return sdpp.Answer((key_record,), "secure")

        (directory / "key1.pem").write_text(sdpp.export_private_key(key, "example.org", "key1", "passphrase"), encoding="ascii")
        for data, embedded in [(PDF, True), (b"outside the PDF profile", False)]:
            (directory / "report.pdf").write_bytes(data)
            subprocess.run(command, cwd=directory, check=True, timeout=120)
            signed = directory / "report-signed.pdf"
            detached = directory / "report.pdf.sdpp"
            assert signed.exists() == embedded and detached.exists() != embedded, name
            assert (directory / "report.pdf").read_bytes() == data, name
            if embedded:
                document = signed.read_bytes()
                assert sdpp.extract_embedded(document, "report-signed.pdf").content == data
                report = sdpp.verify(document, filename="report-signed.pdf", lookup_txt=lookup)
                signed.unlink()
            else:
                report = sdpp.verify(data, sidecar=detached.read_bytes(), lookup_txt=lookup)
            assert len(report.records) == 1 and sdpp.is_verified(report), (name, report)
            print(f"{name}: {'embedded' if embedded else 'detached'} verified with the test DNS record", flush=True)
