"""Offline unit tests for the Docker-as-input verification stage (``docker-verify``)."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import io
import json
import zipfile
from pathlib import Path

import pytest

from policyguard_agent.cli import main
from policyguard_agent.docker_verify import (
    DockerVerifyError,
    annotate_package,
    build_verification_plan,
    load_docker_input,
    load_policy_package,
    prepare_bundle,
    render_text,
)

RULE = (
    'SecRule REQUEST_HEADERS:Host "@rx (?i)^matrix\\-app(?::[0-9]+)?$" '
    '"id:143716600,phase:1,deny,status:403,chain,msg:\'block route\'"\n'
    'SecRule REQUEST_URI "@rx ^/search$" "t:none"\n'
)
APISIX = {
    "product": "apisix",
    "route": {"hosts": ["matrix-app"], "uri": "/*",
              "vars": [["uri", "~~", "^/search$"]], "methods": ["GET"]},
    "plugins": {"uri-blocker": {"block_rules": [r"^/search(?:\?.*)?$"], "rejected_code": 403}},
    "notes": [],
}


def _apisix_payload(*, include_apisix: bool = True) -> list[dict[str, object]]:
    rendered: dict[str, object] = {"modsecurity": ""}
    if include_apisix:
        rendered["apisix"] = APISIX
    return [{
        "finding_id": "f" * 20,
        "policy": {"target_host": "matrix-app", "target_path": "/search", "target_method": "GET"},
        "rendered": rendered,
    }]


def _dir_package_apisix(tmp_path: Path, name: str = "pkg_apisix", *,
                        include_apisix: bool = True) -> Path:
    package = tmp_path / name
    package.mkdir(parents=True, exist_ok=True)
    (package / "防护策略.json").write_text(
        json.dumps(_apisix_payload(include_apisix=include_apisix), ensure_ascii=False), encoding="utf-8")
    return package


def _apisix_input(tmp_path: Path) -> Path:
    return _docker_input(tmp_path, protection={
        "product": "apisix", "image": "docker.m.daocloud.io/apache/apisix:3.9.1-debian"})


def _docker_input(tmp_path: Path, **overrides: object) -> Path:
    build = tmp_path / "app"
    build.mkdir(exist_ok=True)
    (build / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    data: dict[str, object] = {
        "format": "policyguard-docker-input",
        "schemaVersion": "1.0",
        "app": {"build": "app", "port": 8000, "host": "matrix-app"},
        "protection": {"image": "pg-modsecurity-crs:lab"},
        "probes": [
            {"name": "attack", "path": "/search?q=%27+OR+%271%27%3D%271", "expect": "blocked"},
            {"name": "health", "path": "/health", "expect": "allowed"},
        ],
    }
    data.update(overrides)
    path = tmp_path / "docker_input.json"
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return path


def _policy_payload(modsecurity: str, *, fallback_empty: bool = False) -> list[dict[str, object]]:
    rendered: dict[str, object] = {"modsecurity": "" if fallback_empty else modsecurity}
    return [{
        "finding_id": "f" * 20,
        "policy": {"target_host": "matrix-app", "target_path": "/search", "target_method": "GET"},
        "rendered": rendered,
    }]


def _dir_package(tmp_path: Path, name: str = "pkg", *, modsecurity: str = RULE,
                 fallback_empty: bool = False, fallback_conf: str = "") -> Path:
    package = tmp_path / name
    package.mkdir(parents=True, exist_ok=True)
    (package / "防护策略.json").write_text(
        json.dumps(_policy_payload(modsecurity, fallback_empty=fallback_empty), ensure_ascii=False),
        encoding="utf-8")
    if fallback_conf:
        (package / "waf").mkdir(exist_ok=True)
        (package / "waf" / "modsecurity.conf").write_text(fallback_conf, encoding="utf-8")
    return package


def _zip_package(tmp_path: Path, name: str = "pkg.zip", *, modsecurity: str = RULE) -> Path:
    path = tmp_path / name
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("防护策略.json", json.dumps(_policy_payload(modsecurity), ensure_ascii=False))
    path.write_bytes(stream.getvalue())
    return path


def _delivery_zip(tmp_path: Path, name: str = "delivery.zip") -> Path:
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("防护策略.json", json.dumps(_policy_payload(RULE), ensure_ascii=False))
    path = tmp_path / name
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps({
            "format": "cobot-temp-protection-delivery", "schemaVersion": "1.0"}))
        archive.writestr("policies/item-0001.zip", inner.getvalue())
    return path


def test_docker_input_defaults_and_validation(tmp_path: Path) -> None:
    loader = _docker_input(tmp_path)
    loaded = load_docker_input(loader)
    assert loaded["hostHeader"] == "matrix-app:8000"
    assert loaded["app"]["build"] == str(tmp_path / "app")
    assert loaded["app"]["dockerfile"] == str(tmp_path / "app" / "Dockerfile")
    assert loaded["app"]["healthPath"] == "/health"
    assert loaded["protection"] == {
        "product": "modsecurity", "image": "pg-modsecurity-crs:lab", "port": 8080,
        "backend": "http://{host}:{port}",
    }
    assert [p["name"] for p in loaded["probes"]] == ["attack", "health"]
    assert all(p["method"] == "GET" for p in loaded["probes"])

    with pytest.raises(DockerVerifyError) as bad_expect:
        load_docker_input(_docker_input(tmp_path, probes=[{"name": "a", "path": "/", "expect": "maybe"}]))
    assert bad_expect.value.code == "INVALID_DOCKER_INPUT"
    with pytest.raises(DockerVerifyError) as no_probes:
        load_docker_input(_docker_input(tmp_path, probes=[]))
    assert no_probes.value.code == "INVALID_DOCKER_INPUT"
    with pytest.raises(DockerVerifyError) as product:
        load_docker_input(_docker_input(tmp_path, protection={"product": "openrasp", "image": "x"}))
    assert product.value.code == "UNSUPPORTED_PRODUCT"
    with pytest.raises(DockerVerifyError) as both:
        load_docker_input(_docker_input(tmp_path, app={"image": "a", "build": "app"}))
    assert both.value.code == "INVALID_DOCKER_INPUT"
    with pytest.raises(DockerVerifyError) as missing:
        load_docker_input(tmp_path / "missing.json")
    assert missing.value.code == "DOCKER_INPUT_NOT_FOUND"


def test_policy_package_loaders_support_dir_zip_and_delivery(tmp_path: Path) -> None:
    package = load_policy_package(_dir_package(tmp_path, "dir_pkg"))
    assert len(package["entries"]) == 1
    assert "SecRule REQUEST_URI" in package["entries"][0]["modsecurity"]
    assert package["entries"][0]["target_host"] == "matrix-app"

    fallback = load_policy_package(_dir_package(tmp_path, "fallback_pkg", fallback_empty=True,
                                                fallback_conf=RULE))
    assert "SecRule REQUEST_URI" in fallback["entries"][0]["modsecurity"]

    zipped = load_policy_package(_zip_package(tmp_path))
    assert "SecRule REQUEST_URI" in zipped["entries"][0]["modsecurity"]

    delivery = load_policy_package(_delivery_zip(tmp_path))
    assert len(delivery["entries"]) == 1 and delivery["entries"][0]["name"] == "item-0001#1"

    with pytest.raises(DockerVerifyError) as missing:
        load_policy_package(tmp_path / "nope.zip")
    assert missing.value.code == "PACKAGE_NOT_FOUND"
    empty_pkg = _dir_package(tmp_path, "empty_pkg", modsecurity="")
    with pytest.raises(DockerVerifyError) as no_conf:
        load_policy_package(empty_pkg)
    assert no_conf.value.code == "NO_MODSECURITY_CONFIG"


def test_prepare_bundle_generates_plan_override_and_standalone_runner(tmp_path: Path) -> None:
    package_dir = _dir_package(tmp_path)
    input_path = _docker_input(tmp_path)
    out_dir = tmp_path / "bundle"
    bundle, plan = prepare_bundle(package_dir, input_path, out_dir=out_dir)
    assert bundle == out_dir
    files = {path.name for path in out_dir.iterdir()}
    assert {"plan.json", "modsecurity_override.conf", "verify_docker.py", "README.md"} <= files
    override = (out_dir / "modsecurity_override.conf").read_text(encoding="utf-8")
    assert override.startswith("# --- entry: pkg#1 ---")
    assert 'SecRule REQUEST_URI "@rx ^/search$" "t:none"' in override
    assert plan["format"] == "policyguard-docker-verify-plan"
    assert plan["modsecurityConfSha256"] == hashlib.sha256(override.encode("utf-8")).hexdigest()
    assert plan["hostHeader"] == "matrix-app:8000"
    assert plan["entries"][0]["target_host"] == "matrix-app"
    readme = (out_dir / "README.md").read_text(encoding="utf-8")
    assert "matrix-app:8000" in readme and "attack" in readme and "blocked" in readme
    runner_source = (out_dir / "verify_docker.py").read_text(encoding="utf-8")
    ast.parse(runner_source)
    spec = importlib.util.spec_from_file_location("pg_generated_verify_docker", out_dir / "verify_docker.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.probe_passed(403, "blocked") is True
    assert module.probe_passed(200, "blocked") is False
    assert module.probe_passed(200, "allowed") is True
    assert module.probe_passed(403, "allowed") is False

    package = load_policy_package(package_dir)
    docker_input = load_docker_input(input_path)
    with pytest.raises(DockerVerifyError) as no_rules:
        empty = _dir_package(tmp_path, "norules_pkg", modsecurity="just a comment\n")
        loaded_empty = load_policy_package(empty)
        build_verification_plan(loaded_empty, docker_input, "norules_pkg")
    assert no_rules.value.code == "NO_RENDERED_RULES"
    assert package["entries"] and docker_input["probes"]


def test_cli_docker_verify_generates_bundle_offline(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    package_dir = _dir_package(tmp_path)
    input_path = _docker_input(tmp_path)
    code = main(["docker-verify", "--package", str(package_dir), "--input", str(input_path), "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    bundle_dir = Path(payload["bundleDir"])
    assert bundle_dir == package_dir / "verification" / "docker"
    assert (bundle_dir / "plan.json").is_file()
    assert payload["executed"] is None

    text = render_text({"bundleDir": str(bundle_dir), "plan": payload["plan"], "executed": {
        "passed": True,
        "probes": [{"name": "attack", "status": 403, "expect": "blocked", "pass": True}],
    }})
    assert "PASS" in text and "attack" in text and "HTTP 403" in text
    assert main(["docker-verify", "--package", str(tmp_path / "missing.zip"),
                 "--input", str(input_path)]) == 1


def test_docker_input_apisix_product_defaults(tmp_path: Path) -> None:
    loaded = load_docker_input(_apisix_input(tmp_path))
    assert loaded["protection"]["product"] == "apisix"
    assert loaded["protection"]["port"] == 9080
    assert loaded["protection"]["image"].endswith("apisix:3.9.1-debian")


def test_apisix_package_and_bundle_generation(tmp_path: Path) -> None:
    package_dir = _dir_package_apisix(tmp_path)
    loaded = load_policy_package(package_dir, product="apisix")
    assert len(loaded["entries"]) == 1 and loaded["entries"][0]["apisix"] == APISIX
    with pytest.raises(DockerVerifyError) as no_conf:
        load_policy_package(_dir_package_apisix(tmp_path, "no_apisix", include_apisix=False),
                            product="apisix")
    assert no_conf.value.code == "NO_APISIX_CONFIG"

    input_path = _apisix_input(tmp_path)
    bundle, plan = prepare_bundle(package_dir, input_path, out_dir=tmp_path / "bundle_apisix")
    files = {path.name for path in bundle.iterdir()}
    assert {"plan.json", "apisix.yaml", "verify_docker.py", "README.md"} <= files
    assert "modsecurity_override.conf" not in files
    yaml_text = (bundle / "apisix.yaml").read_text(encoding="utf-8")
    assert "upstreams:" in yaml_text and "matrix-app:8000" in yaml_text and "#END" in yaml_text
    assert "uri-blocker" in yaml_text and "block_rules" in yaml_text and "^/search" in yaml_text
    assert "priority: 10" in yaml_text and "priority: 0" in yaml_text
    assert plan["apisixConfigFile"] == "apisix.yaml"
    assert plan["apisixConfigSha256"] == hashlib.sha256(yaml_text.encode("utf-8")).hexdigest()
    assert "modsecurityConfSha256" not in plan
    readme = (bundle / "README.md").read_text(encoding="utf-8")
    assert "apisix.yaml" in readme and "APISIX" in readme and "attack" in readme
    runner = (bundle / "verify_docker.py").read_text(encoding="utf-8")
    ast.parse(runner)
    assert "APISIX_STAND_ALONE" in runner and "apisix.yaml" in runner
    assert plan["entries"][0]["target_host"] == "matrix-app"

    delivery = tmp_path / "apisix_delivery.zip"
    inner1 = io.BytesIO()
    with zipfile.ZipFile(inner1, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("防护策略.json", json.dumps(_apisix_payload(), ensure_ascii=False))
    second = json.loads(json.dumps(APISIX))
    second["route"]["vars"] = [["uri", "~~", "^/file$"]]
    inner2 = io.BytesIO()
    with zipfile.ZipFile(inner2, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("防护策略.json", json.dumps([
            {"finding_id": "g" * 20, "policy": {"target_host": "matrix-app", "target_path": "/file"},
             "rendered": {"modsecurity": "", "apisix": second}}], ensure_ascii=False))
    with zipfile.ZipFile(delivery, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps({
            "format": "cobot-temp-protection-delivery", "schemaVersion": "1.0"}))
        archive.writestr("policies/item-0001.zip", inner1.getvalue())
        archive.writestr("policies/item-0002.zip", inner2.getvalue())
    combined = load_policy_package(delivery, product="apisix")
    assert [entry["name"] for entry in combined["entries"]] == ["item-0001#1", "item-0002#1"]
    bundle2, plan2 = prepare_bundle(delivery, input_path, out_dir=tmp_path / "bundle_apisix_delivery")
    yaml2 = (bundle2 / "apisix.yaml").read_text(encoding="utf-8")
    assert "  - id: 1" in yaml2 and "  - id: 2" in yaml2 and "  - id: 3" in yaml2
    assert len(plan2["entries"]) == 2


def test_docker_input_auto_probes_and_route_isolation_derivation(tmp_path: Path) -> None:
    package = tmp_path / "pkg_auto"
    package.mkdir(parents=True)
    payload = [{
        "finding_id": "f" * 20,
        "policy": {"target_host": "matrix-app", "target_path": "/search", "target_method": "GET",
                   "rules": [{"rule_id": "r1", "type": "block_uri",
                              "products": ["waf", "api_gateway"]}]},
        "rendered": {"modsecurity": RULE},
    }]
    (package / "防护策略.json").write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    input_path = _docker_input(tmp_path, probes="auto")
    bundle, plan = prepare_bundle(package, input_path, out_dir=tmp_path / "bundle_auto")
    assert plan["autoProbes"] is True
    assert [probe["name"] for probe in plan["probes"]] == ["route:/search", "health"]
    route_probe = plan["probes"][0]
    assert route_probe["path"] == "/search" and route_probe["method"] == "GET"
    assert route_probe["expect"] == "blocked"
    assert plan["probes"][1]["path"] == "/health" and plan["probes"][1]["expect"] == "allowed"
    assert plan["entries"][0]["route_isolation"] is True
    readme = (bundle / "README.md").read_text(encoding="utf-8")
    assert "route:/search" in readme and "blocked" in readme

    raw = json.loads(input_path.read_text(encoding="utf-8"))
    raw.pop("probes")
    omitted = tmp_path / "input_auto_omitted.json"
    omitted.write_text(json.dumps(raw, ensure_ascii=False), encoding="utf-8")
    loaded = load_docker_input(omitted)
    assert loaded["autoProbes"] is True and loaded["probes"] == []
    with pytest.raises(DockerVerifyError) as empty:
        load_docker_input(_docker_input(tmp_path, probes=[]))
    assert empty.value.code == "INVALID_DOCKER_INPUT"

    bundle_plain, plan_plain = prepare_bundle(
        _dir_package(tmp_path, "pkg_plain"), _docker_input(tmp_path, probes="auto"),
        out_dir=tmp_path / "bundle_plain")
    assert plan_plain["probes"][0]["expect"] == "allowed"
    assert plan_plain["entries"][0]["route_isolation"] is False
    assert bundle_plain == tmp_path / "bundle_plain"


def test_annotate_package_writes_verified_copy_for_zip_and_dir(tmp_path: Path) -> None:
    delivery = _delivery_zip(tmp_path)
    before = delivery.read_bytes()
    bundle = tmp_path / "bundle_annot"
    bundle.mkdir()
    (bundle / "plan.json").write_text(json.dumps({
        "protection": {"product": "modsecurity"}, "probes": []}), encoding="utf-8")
    result = {
        "format": "policyguard-docker-verify-result", "passed": True,
        "generatedAt": "2026-12-31T00:00:00+00:00", "protectionProduct": "modsecurity",
        "protectionConfigSha256": "a" * 64,
        "probes": [
            {"name": "attack", "status": 403, "expect": "blocked", "pass": True},
            {"name": "health", "status": 200, "expect": "allowed", "pass": True},
        ],
    }
    (bundle / "docker_verify_result.json").write_text(json.dumps(result), encoding="utf-8")
    verified = annotate_package(delivery, bundle, dest=tmp_path / "delivery.verified.zip")
    assert delivery.read_bytes() == before
    with zipfile.ZipFile(verified) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        assert manifest["format"] == "cobot-temp-protection-delivery"
        assert manifest["verification"]["passed"] is True
        assert manifest["verification"]["protectionProduct"] == "modsecurity"
        assert len(manifest["verification"]["probes"]) == 2
        assert "policies/item-0001.zip" in archive.namelist()
        summary = json.loads(archive.read("verification/docker_verify_summary.json"))
        assert summary["format"] == "policyguard-docker-verify-summary"
        assert json.loads(archive.read("verification/docker_verify_result.json"))["passed"] is True

    package_dir = _dir_package(tmp_path, "annot_dir")
    out = annotate_package(package_dir, bundle)
    assert out == package_dir / "verification" / "docker_verify_summary.json"
    assert json.loads(out.read_text(encoding="utf-8"))["passed"] is True

    empty_bundle = tmp_path / "bundle_empty"
    empty_bundle.mkdir()
    with pytest.raises(DockerVerifyError) as nores:
        annotate_package(delivery, empty_bundle)
    assert nores.value.code == "VERIFY_NO_RESULT"


def test_cli_docker_verify_write_back_uses_existing_result(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    package_dir = _dir_package(tmp_path)
    input_path = _docker_input(tmp_path)
    out = tmp_path / "bundle"
    assert main(["docker-verify", "--package", str(package_dir), "--input", str(input_path),
                 "--out", str(out)]) == 0
    capsys.readouterr()
    (out / "docker_verify_result.json").write_text(json.dumps({
        "passed": True, "generatedAt": "2026-12-31T00:00:00+00:00",
        "protectionProduct": "modsecurity",
        "probes": [{"name": "health", "status": 200, "expect": "allowed", "pass": True}],
    }), encoding="utf-8")
    code = main(["docker-verify", "--package", str(package_dir), "--input", str(input_path),
                 "--out", str(out), "--write-back", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    annotated = Path(payload["annotatedPackage"])
    assert annotated == package_dir / "verification" / "docker_verify_summary.json"
    assert annotated.is_file()
    summary = json.loads(annotated.read_text(encoding="utf-8"))
    assert summary["format"] == "policyguard-docker-verify-summary" and summary["passed"] is True
