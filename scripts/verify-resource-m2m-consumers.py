#!/usr/bin/env python3
"""Build real Maven artifacts and run an independent Spring A-to-B consumer."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import urllib.request
import zipfile
import argparse

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "build/resource-m2m"
STAGE = WORK / "candidate-repository"
PROXY = "http://127.0.0.1:7897"
ENV = dict(os.environ)
ENV.update({key: PROXY for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")})
ENV.update(NO_PROXY="localhost,127.0.0.1,::1", no_proxy="localhost,127.0.0.1,::1")
ENV["MAVEN_OPTS"] = "-Xms64m -Xmx384m -XX:ActiveProcessorCount=2"
ENV["JAVA_TOOL_OPTIONS"] = "-Xms64m -Xmx384m -XX:ActiveProcessorCount=2"
ENV["RESOURCE_M2M_FIXTURE"] = str(Path(ENV.get("RESOURCE_M2M_FIXTURE", ROOT / "../../axis-iam/build/resource-m2m/private/fixture.json")).resolve())


def run(args, cwd=ROOT):
    subprocess.run([str(arg) for arg in args], cwd=cwd, env=ENV, check=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--consume-only", action="store_true")
    parser.add_argument("--candidate-repository", type=Path)
    options = parser.parse_args()
    global STAGE
    if options.candidate_repository is not None:
        STAGE = (ROOT / options.candidate_repository).resolve()
    if options.consume_only and (options.candidate_repository is None or not STAGE.is_dir()):
        raise ValueError("consume-only requires an existing candidate repository")
    if options.consume_only and "RESOURCE_M2M_FIXTURE" not in os.environ:
        raise ValueError("consume-only requires explicit RESOURCE_M2M_FIXTURE")
    if options.consume_only:
        manifest = ROOT / "build/opaque-remote-artifacts.sha256"
        for entry in manifest.read_text().splitlines():
            expected, relative = entry.split(maxsplit=1)
            artifact = (STAGE / relative.lstrip("*")).resolve()
            if not artifact.is_relative_to(STAGE):
                raise ValueError("Remote artifact path escapes candidate repository")
            assert hashlib.sha256(artifact.read_bytes()).hexdigest() == expected, "Remote artifact hash mismatch"
    fixture = json.loads(Path(ENV["RESOURCE_M2M_FIXTURE"]).read_text())
    local = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with local.open(fixture["issuer"] + "/actuator/health", timeout=5) as response:
        assert json.load(response)["status"] == "UP"
    STAGE.mkdir(parents=True, exist_ok=True)
    if not options.consume_only:
        run(["bash", "gradlew", ":vertex-sdk-core:test", "--tests", "com.chaosguide.iam.vertex.machine.ResourceM2mTest",
         "--tests", "com.chaosguide.iam.vertex.jwt.IamJwtAuthenticationConverterTest",
         "--tests", "com.chaosguide.iam.vertex.config.IamSecurityAutoConfigurationTest",
         ":vertex-sdk-core:publishAllPublicationsToPublicationStagingRepository",
         ":vertex-sdk-web:publishAllPublicationsToPublicationStagingRepository",
             f"-PpublicationStagingRepository={STAGE}", "--no-daemon", "--max-workers=2"])
    hashes = {}
    for module in ("vertex-sdk-core", "vertex-sdk-web"):
        for archive in (STAGE / "com/chaosguide/iam" / module / "0.1.0").iterdir():
            if archive.suffix not in {".jar", ".pom"}:
                continue
            hashes[str(archive.relative_to(STAGE))] = hashlib.sha256(archive.read_bytes()).hexdigest()
            if archive.suffix == ".jar":
                with zipfile.ZipFile(archive) as package:
                    for name in package.namelist():
                        assert not any(marker in name for marker in (".env", "docs/tasks/", "ResourceM2mTest.class", "fixture.json"))
                        content = package.read(name)
                        assert b"/home/chaos/" not in content
                        if name.endswith(".class"):
                            assert struct.unpack(">H", content[6:8])[0] <= 61
    consumer = WORK / "consumer"
    if consumer.exists():
        shutil.rmtree(consumer)
    shutil.copytree(ROOT / "examples/resource-m2m", consumer)
    maven = shutil.which("mvn")
    if not maven:
        home = WORK / "apache-maven-3.9.9"
        if not (home / "bin/mvn").exists():
            remote = urllib.request.build_opener(urllib.request.ProxyHandler({"http": PROXY, "https": PROXY}))
            address = "https://repo.maven.apache.org/maven2/org/apache/maven/apache-maven/3.9.9/apache-maven-3.9.9-bin.tar.gz"
            with remote.open(address, timeout=60) as response:
                data = response.read()
            with remote.open(address + ".sha512", timeout=60) as response:
                expected = response.read().decode().strip().split()[0]
            assert hashlib.sha512(data).hexdigest() == expected
            archive = WORK / "maven.tar.gz"
            archive.write_bytes(data)
            with tarfile.open(archive) as package:
                package.extractall(WORK, filter="data")
        maven = str(home / "bin/mvn")
    settings = WORK / "settings.xml"
    settings.write_text('<settings><proxies><proxy><id>resource-m2m</id><active>true</active><protocol>http</protocol><host>127.0.0.1</host><port>7897</port><nonProxyHosts>localhost|127.*</nonProxyHosts></proxy></proxies></settings>')
    cache = WORK / "m2/com/chaosguide/iam"
    if cache.exists():
        shutil.rmtree(cache)
    run([maven, "-B", "-q", "-s", settings, f"-Dmaven.repo.local={WORK / 'm2'}",
         f"-DcandidateRepository={STAGE.as_uri()}", "-Dtest=example.ResourceM2mConsumerTest", "test"], consumer)
    dependencies = {}
    for module in ("vertex-sdk-core", "vertex-sdk-web"):
        artifact = cache / module / "0.1.0" / (module + "-0.1.0.jar")
        expected = hashes[f"com/chaosguide/iam/{module}/0.1.0/{artifact.name}"]
        assert hashlib.sha256(artifact.read_bytes()).hexdigest() == expected
        metadata = (artifact.parent / "_remote.repositories").read_text()
        assert "resource-m2m-candidate" in metadata
        dependencies[module] = {"sha256": expected, "source": "resource-m2m-candidate local Maven repository"}
    paths = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT).split(b"\0")
    source = hashlib.sha256()
    for path in sorted(filter(None, paths)):
        source.update(path + b"\0" + (ROOT / os.fsdecode(path)).read_bytes() + b"\0")
    result = {"status": "PASS", "sourceSha256": source.hexdigest(), "artifacts": hashes, "dependencies": dependencies,
              "consumer": "standalone Maven Spring caller A and resource B over real HTTP", "bytecode": "Java17",
              "requests": "actual Server JWT/Opaque/JWT 200/401/403/503, current state, cross-App denial, no user resolver"}
    (WORK / "result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result))


if __name__ == "__main__":
    main()
