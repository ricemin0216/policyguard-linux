"""Docker-as-input verification stage (requirement 6, independent of generation).

Given a PolicyGuard delivery package (directory/ZIP, or v2 delivery ZIP) and a
``policyguard-docker-input`` JSON describing how to run the target application
in Docker plus the attack/benign probes, this module:

1. extracts the rendered ModSecurity rules from the package;
2. writes a self-contained verification bundle (plan.json, generated
   ``modsecurity_override.conf``, standalone ``verify_docker.py`` runner and a
   README) into the output directory (by default ``<package>/verification/docker``);
3. optionally runs the standalone runner, which builds/starts the app container
   and a ModSecurity container loading only the generated rules, sends the
   probes and writes ``docker_verify_result.json``.

The stage is deliberately separate from policy generation: it consumes an
existing package and never alters task state or the original ZIP.
"""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import cast

from .type_aliases import JsonDict

INPUT_FORMAT = "policyguard-docker-input"
PLAN_FORMAT = "policyguard-docker-verify-plan"
RESULT_FORMAT = "policyguard-docker-verify-result"
DELIVERY_FORMAT = "cobot-temp-protection-delivery"
POLICY_FILE = "防护策略.json"
WAF_CONF_FILE = "waf/modsecurity.conf"


class DockerVerifyError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _require_str(value: object, code: str, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DockerVerifyError(code, f"{field} 必须是非空字符串")
    return value.strip()


def _require_port(value: object, code: str, field: str, default: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise DockerVerifyError(code, f"{field} 必须是 1-65535 的整数")
    return value


def load_docker_input(input_path: str | Path) -> JsonDict:
    """Load and validate a ``policyguard-docker-input`` JSON file."""
    path = Path(input_path)
    if not path.is_file():
        raise DockerVerifyError("DOCKER_INPUT_NOT_FOUND", f"docker 输入文件不存在：{path}")
    try:
        raw: object = json.loads(path.read_text(encoding="utf-8-sig"))
    except (ValueError, OSError) as exc:
        raise DockerVerifyError("INVALID_DOCKER_INPUT", f"无法解析 docker 输入 JSON：{exc}") from exc
    if not isinstance(raw, dict):
        raise DockerVerifyError("INVALID_DOCKER_INPUT", "docker 输入必须是 JSON 对象")
    data = cast(JsonDict, raw)
    if "format" in data and data["format"] != INPUT_FORMAT:
        raise DockerVerifyError("INVALID_DOCKER_INPUT", f"format 必须是 {INPUT_FORMAT}")
    if "schemaVersion" in data and data["schemaVersion"] != "1.0":
        raise DockerVerifyError("INVALID_DOCKER_INPUT", "schemaVersion 必须是 1.0")

    app_raw = data.get("app")
    if not isinstance(app_raw, dict):
        raise DockerVerifyError("INVALID_DOCKER_INPUT", "缺少 app 对象")
    app: JsonDict = cast(JsonDict, app_raw)
    image = app.get("image")
    build = app.get("build")
    if image is not None and build is not None:
        raise DockerVerifyError("INVALID_DOCKER_INPUT", "app.image 与 app.build 只能二选一")
    if image is None and build is None:
        raise DockerVerifyError("INVALID_DOCKER_INPUT", "app 需要 image 或 build 之一")
    normalized_app: JsonDict = {
        "image": _require_str(image, "INVALID_DOCKER_INPUT", "app.image") if image is not None else None,
        "build": None,
        "dockerfile": None,
        "port": _require_port(app.get("port"), "INVALID_DOCKER_INPUT", "app.port", 8000),
        "healthPath": app.get("healthPath", "/health"),
        "host": _require_str(app.get("host", "verify-app"), "INVALID_DOCKER_INPUT", "app.host"),
    }
    if not isinstance(normalized_app["healthPath"], str) or not normalized_app["healthPath"].startswith("/"):
        raise DockerVerifyError("INVALID_DOCKER_INPUT", "app.healthPath 必须以 / 开头")
    if build is not None:
        build_text = _require_str(build, "INVALID_DOCKER_INPUT", "app.build")
        build_path = Path(build_text).expanduser()
        if not build_path.is_absolute():
            build_path = (path.parent / build_path).resolve()
        if not build_path.is_dir():
            raise DockerVerifyError("INVALID_DOCKER_INPUT", f"app.build 目录不存在：{build_path}")
        dockerfile = app.get("dockerfile", "Dockerfile")
        dockerfile_text = _require_str(dockerfile, "INVALID_DOCKER_INPUT", "app.dockerfile")
        dockerfile_path = Path(dockerfile_text)
        if not dockerfile_path.is_absolute():
            dockerfile_path = build_path / dockerfile_path
        if not dockerfile_path.is_file():
            raise DockerVerifyError("INVALID_DOCKER_INPUT", f"app.dockerfile 不存在：{dockerfile_path}")
        normalized_app["build"] = str(build_path)
        normalized_app["dockerfile"] = str(dockerfile_path)

    protection_raw = data.get("protection")
    if not isinstance(protection_raw, dict):
        raise DockerVerifyError("INVALID_DOCKER_INPUT", "缺少 protection 对象")
    protection: JsonDict = cast(JsonDict, protection_raw)
    product = protection.get("product", "modsecurity")
    if product not in {"modsecurity", "apisix"}:
        raise DockerVerifyError("UNSUPPORTED_PRODUCT", f"当前 Docker 复验仅支持 modsecurity/apisix，收到：{product}")
    backend = protection.get("backend", "http://{host}:{port}")
    if not isinstance(backend, str) or "{host}" not in backend or "{port}" not in backend:
        raise DockerVerifyError("INVALID_DOCKER_INPUT", "protection.backend 必须是含 {host}/{port} 的字符串")
    default_port = 9080 if product == "apisix" else 8080
    normalized_protection: JsonDict = {
        "product": product,
        "image": _require_str(protection.get("image"), "INVALID_DOCKER_INPUT", "protection.image"),
        "port": _require_port(protection.get("port"), "INVALID_DOCKER_INPUT", "protection.port", default_port),
        "backend": backend,
    }

    host_header = data.get("hostHeader")
    if host_header is None:
        host_header = f"{normalized_app['host']}:{normalized_app['port']}"
    if not isinstance(host_header, str) or not host_header.strip():
        raise DockerVerifyError("INVALID_DOCKER_INPUT", "hostHeader 必须是非空字符串")

    probes_raw = data.get("probes")
    auto_probes = False
    if probes_raw is None or probes_raw == "auto":
        auto_probes = True
        probes_raw = []
    elif not isinstance(probes_raw, list) or not probes_raw:
        raise DockerVerifyError("INVALID_DOCKER_INPUT",
                                "probes 至少需要 1 条探针（省略或 \"auto\" 时按交付包自动推导）")
    probes: list[JsonDict] = []
    seen: set[str] = set()
    for index, probe_raw in enumerate(probes_raw):
        if not isinstance(probe_raw, dict):
            raise DockerVerifyError("INVALID_DOCKER_INPUT", f"probes[{index}] 必须是对象")
        probe: JsonDict = cast(JsonDict, probe_raw)
        name = _require_str(probe.get("name"), "INVALID_DOCKER_INPUT", f"probes[{index}].name")
        if name in seen:
            raise DockerVerifyError("INVALID_DOCKER_INPUT", f"探针名称重复：{name}")
        seen.add(name)
        path_text = _require_str(probe.get("path"), "INVALID_DOCKER_INPUT", f"probes[{index}].path")
        if not path_text.startswith("/"):
            raise DockerVerifyError("INVALID_DOCKER_INPUT", f"probes[{index}].path 必须以 / 开头")
        method = probe.get("method", "GET")
        if not isinstance(method, str) or not method.strip():
            raise DockerVerifyError("INVALID_DOCKER_INPUT", f"probes[{index}].method 必须是字符串")
        expect = probe.get("expect")
        if expect not in {"blocked", "allowed"}:
            raise DockerVerifyError("INVALID_DOCKER_INPUT", f"probes[{index}].expect 必须是 blocked 或 allowed")
        headers_raw = probe.get("headers", {})
        if not isinstance(headers_raw, dict):
            raise DockerVerifyError("INVALID_DOCKER_INPUT", f"probes[{index}].headers 必须是对象")
        headers: dict[str, str] = {}
        for key, value in headers_raw.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise DockerVerifyError("INVALID_DOCKER_INPUT", f"probes[{index}].headers 必须为字符串键值")
            headers[key] = value
        probes.append({
            "name": name, "method": method.strip().upper(), "path": path_text,
            "headers": headers, "expect": expect,
        })

    return {
        "app": normalized_app,
        "protection": normalized_protection,
        "hostHeader": host_header.strip(),
        "probes": probes,
        "autoProbes": auto_probes,
    }


def _parse_policy_items(raw: object, fallback_conf: str, prefix: str,
                        product: str = "modsecurity") -> tuple[list[JsonDict], list[str]]:
    entries: list[JsonDict] = []
    warnings: list[str] = []
    if not isinstance(raw, list):
        raise DockerVerifyError("INVALID_PACKAGE", f"{POLICY_FILE} 必须是数组")
    for index, item_raw in enumerate(raw):
        if not isinstance(item_raw, dict):
            continue
        item: JsonDict = cast(JsonDict, item_raw)
        rendered = item.get("rendered")
        modsecurity = ""
        apisix: JsonDict | None = None
        if isinstance(rendered, dict):
            rendered_dict: JsonDict = cast(JsonDict, rendered)
            candidate = rendered_dict.get("modsecurity")
            if isinstance(candidate, str):
                modsecurity = candidate.strip()
            candidate_apisix = rendered_dict.get("apisix")
            if isinstance(candidate_apisix, dict) and candidate_apisix:
                apisix = cast(JsonDict, candidate_apisix)
        if not modsecurity and fallback_conf:
            modsecurity = fallback_conf
        name = f"{prefix}#{index + 1}"
        policy = item.get("policy")
        target_host = None
        target_path = None
        target_method = None
        route_isolation = False
        if isinstance(policy, dict):
            policy_dict: JsonDict = cast(JsonDict, policy)
            for key in ("target_host", "target_path", "target_method"):
                value = policy_dict.get(key)
                if isinstance(value, str):
                    if key == "target_host":
                        target_host = value
                    elif key == "target_path":
                        target_path = value
                    else:
                        target_method = value
            rules = policy_dict.get("rules")
            if isinstance(rules, list):
                for rule_raw in rules:
                    if not isinstance(rule_raw, dict):
                        continue
                    rule_dict = cast(JsonDict, rule_raw)
                    products = rule_dict.get("products")
                    if (rule_dict.get("type") == "block_uri" and isinstance(products, list)
                            and ("waf" in products or "api_gateway" in products)):
                        route_isolation = True
                        break
        if product == "apisix":
            if apisix is None:
                warnings.append(f"{name} 没有可用的 APISIX 渲染结果，已跳过")
                continue
            plugins = apisix.get("plugins")
            if isinstance(plugins, dict) and "uri-blocker" in cast(JsonDict, plugins):
                route_isolation = True
            entries.append({
                "name": name, "apisix": apisix, "route_isolation": route_isolation,
                "target_host": target_host, "target_path": target_path, "target_method": target_method,
            })
            continue
        if not modsecurity:
            warnings.append(f"{name} 没有可用的 ModSecurity 渲染结果，已跳过")
            continue
        entries.append({
            "name": name, "modsecurity": modsecurity, "route_isolation": route_isolation,
            "target_host": target_host, "target_path": target_path, "target_method": target_method,
        })
    return entries, warnings


def _load_from_zip_bytes(payload: bytes, prefix: str,
                         product: str = "modsecurity") -> tuple[list[JsonDict], list[str]]:
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            names = set(archive.namelist())
            if POLICY_FILE not in names:
                raise DockerVerifyError("INVALID_PACKAGE", f"{prefix} 中缺少 {POLICY_FILE}")
            raw: object = json.loads(archive.read(POLICY_FILE).decode("utf-8-sig"))
            fallback = ""
            if WAF_CONF_FILE in names:
                fallback = archive.read(WAF_CONF_FILE).decode("utf-8-sig").strip()
            return _parse_policy_items(raw, fallback, prefix, product)
    except zipfile.BadZipFile as exc:
        raise DockerVerifyError("INVALID_PACKAGE", f"{prefix} 不是有效 ZIP：{exc}") from exc


def load_policy_package(package_path: str | Path,
                        product: str = "modsecurity") -> JsonDict:
    """Load rendered protection configs (ModSecurity or APISIX) from a package."""
    path = Path(package_path)
    entries: list[JsonDict] = []
    warnings: list[str] = []
    if path.is_dir():
        policy_file = path / POLICY_FILE
        if not policy_file.is_file():
            raise DockerVerifyError("INVALID_PACKAGE", f"目录中缺少 {POLICY_FILE}：{path}")
        try:
            raw: object = json.loads(policy_file.read_text(encoding="utf-8-sig"))
        except (ValueError, OSError) as exc:
            raise DockerVerifyError("INVALID_PACKAGE", f"无法解析 {POLICY_FILE}：{exc}") from exc
        fallback = ""
        waf_conf = path / WAF_CONF_FILE
        if waf_conf.is_file():
            fallback = waf_conf.read_text(encoding="utf-8-sig").strip()
        entries, warnings = _parse_policy_items(raw, fallback, path.name, product)
    elif path.is_file():
        try:
            with zipfile.ZipFile(path) as archive:
                names = set(archive.namelist())
                if POLICY_FILE in names:
                    raw = json.loads(archive.read(POLICY_FILE).decode("utf-8-sig"))
                    fallback = ""
                    if WAF_CONF_FILE in names:
                        fallback = archive.read(WAF_CONF_FILE).decode("utf-8-sig").strip()
                    entries, warnings = _parse_policy_items(raw, fallback, path.stem, product)
                elif "manifest.json" in names:
                    try:
                        manifest: object = json.loads(archive.read("manifest.json").decode("utf-8-sig"))
                    except ValueError as exc:
                        raise DockerVerifyError("INVALID_PACKAGE", f"manifest.json 无法解析：{exc}") from exc
                    if not isinstance(manifest, dict) or cast(JsonDict, manifest).get("format") != DELIVERY_FORMAT:
                        raise DockerVerifyError("INVALID_PACKAGE", "ZIP 不是 PolicyGuard 交付包")
                    item_names = sorted(n for n in names if n.startswith("policies/item-") and n.endswith(".zip"))
                    if not item_names:
                        raise DockerVerifyError("INVALID_PACKAGE", "交付包中没有任何 policies/item-*.zip")
                    for item_name in item_names:
                        item_entries, item_warnings = _load_from_zip_bytes(
                            archive.read(item_name), Path(item_name).stem, product)
                        entries.extend(item_entries)
                        warnings.extend(item_warnings)
                else:
                    raise DockerVerifyError("INVALID_PACKAGE", f"ZIP 中缺少 {POLICY_FILE} 或交付包 manifest.json")
        except zipfile.BadZipFile as exc:
            raise DockerVerifyError("INVALID_PACKAGE", f"ZIP 无法读取：{exc}") from exc
    else:
        raise DockerVerifyError("PACKAGE_NOT_FOUND", f"交付包不存在：{path}")
    if not entries:
        if product == "apisix":
            raise DockerVerifyError("NO_APISIX_CONFIG", "交付包中没有可用的 APISIX 渲染配置")
        raise DockerVerifyError("NO_MODSECURITY_CONFIG", "交付包中没有可用的 ModSecurity 渲染配置")
    return {
        "package": str(path),
        "entries": entries,
        "warnings": warnings,
    }


def _yaml_scalar(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if value is None:
        return "null"
    return json.dumps(value, ensure_ascii=False)


def _yaml_lines(value: object, indent: int) -> list[str]:
    pad = " " * indent
    if isinstance(value, dict):
        lines: list[str] = []
        for key, item in cast(JsonDict, value).items():
            if isinstance(item, dict):
                lines.append(f"{pad}{key}:")
                lines.extend(_yaml_lines(item, indent + 2))
            else:
                lines.append(f"{pad}{key}: {_yaml_scalar(item)}")
        return lines
    return [f"{pad}{_yaml_scalar(value)}"]


def apisix_standalone_yaml(entries: list[JsonDict], node: str) -> str:
    """Combine generated APISIX route/plugins into a standalone YAML config."""
    lines = [
        "upstreams:",
        "  - id: 1",
        "    type: roundrobin",
        "    nodes:",
        f"      {json.dumps(node)}: 1",
        "routes:",
    ]
    route_id = 1
    for entry in entries:
        rendered = cast(JsonDict, entry["apisix"])
        route = rendered.get("route")
        if not isinstance(route, dict) or not route:
            continue
        route_dict: JsonDict = cast(JsonDict, route)
        lines += [f"  - id: {route_id}", "    priority: 10", "    upstream_id: 1"]
        for key in ("uri", "uris", "hosts", "methods", "vars", "remote_addr"):
            if key in route_dict and route_dict[key] is not None:
                lines.append(f"    {key}: {_yaml_scalar(route_dict[key])}")
        plugins = rendered.get("plugins")
        if isinstance(plugins, dict) and plugins:
            lines.append("    plugins:")
            lines.extend(_yaml_lines(plugins, 6))
        route_id += 1
    if route_id == 1:
        raise DockerVerifyError("NO_RENDERED_RULES", "交付包渲染结果中没有任何可用的 APISIX 路由配置")
    lines += [f"  - id: {route_id}", "    priority: 0", '    uri: "/*"', "    upstream_id: 1", "#END", ""]
    return "\n".join(lines)


def build_verification_plan(package: JsonDict, docker_input: JsonDict,
                            package_label: str) -> tuple[JsonDict, str]:
    """Combine package configs and docker input into a verification plan + config text."""
    entries = cast(list[JsonDict], package["entries"])
    protection = cast(JsonDict, docker_input["protection"])
    product = str(protection.get("product", "modsecurity"))
    app = cast(JsonDict, docker_input["app"])
    auto_probes = bool(docker_input.get("autoProbes"))
    probes = list(cast(list[JsonDict], docker_input.get("probes", [])))
    if auto_probes:
        derived: list[JsonDict] = []
        for entry in entries:
            path = entry.get("target_path")
            if not isinstance(path, str) or not path.startswith("/"):
                continue
            probe_name = f"route:{path}"
            if any(item["name"] == probe_name for item in derived):
                continue
            derived.append({
                "name": probe_name,
                "method": str(entry.get("target_method") or "GET").upper(),
                "path": path,
                "headers": {},
                "expect": "blocked" if entry.get("route_isolation") else "allowed",
            })
        health_path = str(app.get("healthPath") or "/health")
        if not any(item["path"] == health_path for item in derived):
            derived.append({"name": "health", "method": "GET", "path": health_path,
                            "headers": {}, "expect": "allowed"})
        if not derived:
            raise DockerVerifyError("NO_RENDERED_RULES", "probes 未提供且交付包中没有可推导的目标路由")
        probes = derived
    entry_meta = [{
        "name": entry["name"],
        "target_host": entry.get("target_host"),
        "target_path": entry.get("target_path"),
        "target_method": entry.get("target_method"),
        "route_isolation": bool(entry.get("route_isolation")),
    } for entry in entries]
    plan: JsonDict = {
        "format": PLAN_FORMAT,
        "schemaVersion": "1.0",
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "package": package_label,
        "app": docker_input["app"],
        "protection": protection,
        "hostHeader": docker_input["hostHeader"],
        "probes": probes,
        "autoProbes": auto_probes,
        "entries": entry_meta,
        "warnings": package.get("warnings", []),
    }
    if product == "apisix":
        combined = apisix_standalone_yaml(entries, f"{app['host']}:{app['port']}")
        digest = hashlib.sha256(combined.encode("utf-8")).hexdigest()
        plan["apisixConfigFile"] = "apisix.yaml"
        plan["apisixConfigSha256"] = digest
        return plan, combined
    sections: list[str] = []
    for entry in entries:
        text = cast(str, entry["modsecurity"]).rstrip()
        sections.append(f"# --- entry: {entry['name']} ---\n{text}")
    combined = "\n\n".join(sections) + "\n"
    if not any(line.startswith("SecRule ") for line in combined.splitlines()):
        raise DockerVerifyError("NO_RENDERED_RULES", "交付包渲染结果中没有任何 ModSecurity SecRule")
    digest = hashlib.sha256(combined.encode("utf-8")).hexdigest()
    plan["modsecurityConfFile"] = "modsecurity_override.conf"
    plan["modsecurityConfSha256"] = digest
    return plan, combined


def _bundle_readme(plan: JsonDict) -> str:
    app = cast(JsonDict, plan["app"])
    protection = cast(JsonDict, plan["protection"])
    probes = cast(list[JsonDict], plan["probes"])
    product = str(protection.get("product", "modsecurity"))
    if product == "apisix":
        scope_line = "APISIX 临时防护配置。"
        artifact_line = "- `apisix.yaml`：从交付包提取的 APISIX standalone 路由/插件配置（含应用上游与兜底路由）。"
        runner_line = "需要本机 Docker 可用（Linux 容器）；脚本会启动应用容器与 APISIX 容器（standalone YAML 模式），结束后自动清理。"
    else:
        scope_line = "ModSecurity 临时防护规则。"
        artifact_line = "- `modsecurity_override.conf`：从交付包提取的 ModSecurity SecRule（仅加载这些规则，不含 CRS）。"
        runner_line = "需要本机 Docker 可用（Linux 容器）；脚本会启动应用容器与 ModSecurity 容器，结束后自动清理。"
    lines = [
        "# Docker 防护策略复验包",
        "",
        "本目录由 `pg-agent docker-verify` 生成，独立于策略生成阶段，用于在 Docker 中验证交付包内的",
        scope_line,
        "",
        "## 文件",
        "",
        "- `plan.json`：复验计划（应用/防护镜像、主机头、探针与期望）。",
        artifact_line,
        "- `verify_docker.py`：自包含复验脚本（仅标准库 + docker CLI）。",
        "- `docker_verify_result.json`：`--run` 或手动执行后的结果。",
        "",
        "## 计划摘要",
        "",
        f"- 应用：`{app.get('image') or app.get('build')}`（端口 {app.get('port')}，健康检查 `{app.get('healthPath')}`）",
        f"- 防护：`{protection.get('image')}`（{protection.get('product')}）",
        f"- 请求 Host 头：`{plan.get('hostHeader')}`",
        f"- 交付包：`{plan.get('package')}`",
        "",
        "| 探针 | 方法 | 路径 | 期望 |",
        "| --- | --- | --- | --- |",
    ]
    for probe in probes:
        lines.append(f"| {probe['name']} | {probe.get('method', 'GET')} | `{probe['path']}` | {probe['expect']} |")
    lines += [
        "",
        "## 运行",
        "",
        "```bash",
        "python verify_docker.py",
        "```",
        "",
        runner_line,
        "退出码 0 表示全部探针符合期望。",
        "",
    ]
    return "\n".join(lines)


def write_bundle(plan: JsonDict, override_conf: str, out_dir: str | Path) -> Path:
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    (target / "plan.json").write_bytes(
        json.dumps(plan, ensure_ascii=False, indent=2).encode("utf-8"))
    protection = cast(JsonDict, plan["protection"])
    artifact_name = "apisix.yaml" if protection.get("product") == "apisix" else "modsecurity_override.conf"
    (target / artifact_name).write_bytes(override_conf.encode("utf-8"))
    (target / "verify_docker.py").write_bytes(STANDALONE_RUNNER.encode("utf-8"))
    (target / "README.md").write_bytes(_bundle_readme(plan).encode("utf-8"))
    return target


def default_bundle_dir(package_path: str | Path) -> Path:
    path = Path(package_path).resolve()
    if path.is_dir():
        return path / "verification" / "docker"
    return path.parent / f"{path.stem}_verification_docker"


def prepare_bundle(package_path: str | Path, input_path: str | Path,
                   out_dir: str | Path | None = None) -> tuple[Path, JsonDict]:
    """Generate the verification bundle from a package + docker input."""
    docker_input = load_docker_input(input_path)
    protection = cast(JsonDict, docker_input["protection"])
    product = str(protection.get("product", "modsecurity"))
    package = load_policy_package(package_path, product=product)
    label = Path(package_path).name
    plan, override_conf = build_verification_plan(package, docker_input, label)
    target = Path(out_dir) if out_dir is not None else default_bundle_dir(package_path)
    bundle = write_bundle(plan, override_conf, target)
    return bundle, plan


def annotate_package(package_path: str | Path, bundle_dir: str | Path,
                     dest: str | Path | None = None) -> Path:
    """Write the verification summary/result back into a copy of the package (source stays untouched)."""
    bundle = Path(bundle_dir).resolve()
    result_path = bundle / "docker_verify_result.json"
    if not result_path.is_file():
        raise DockerVerifyError("VERIFY_NO_RESULT", "验证包中缺少 docker_verify_result.json，无法回写")
    try:
        raw_result: object = json.loads(result_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise DockerVerifyError("VERIFY_NO_RESULT", f"验证结果 JSON 无法解析：{exc}") from exc
    if not isinstance(raw_result, dict):
        raise DockerVerifyError("VERIFY_NO_RESULT", "验证结果 JSON 不是对象")
    result = cast(JsonDict, raw_result)
    plan: JsonDict = {}
    plan_path = bundle / "plan.json"
    if plan_path.is_file():
        try:
            raw_plan: object = json.loads(plan_path.read_text(encoding="utf-8"))
            if isinstance(raw_plan, dict):
                plan = cast(JsonDict, raw_plan)
        except ValueError:
            plan = {}
    raw_protection = plan.get("protection")
    protection: JsonDict = cast(JsonDict, raw_protection) if isinstance(raw_protection, dict) else {}
    probes_summary: list[JsonDict] = []
    raw_probes = result.get("probes")
    if isinstance(raw_probes, list):
        for probe_raw in raw_probes:
            if isinstance(probe_raw, dict):
                probe = cast(JsonDict, probe_raw)
                probes_summary.append({
                    "name": probe.get("name"), "status": probe.get("status"),
                    "expect": probe.get("expect"), "pass": bool(probe.get("pass")),
                })
    summary: JsonDict = {
        "format": "policyguard-docker-verify-summary",
        "schemaVersion": "1.0",
        "passed": bool(result.get("passed")),
        "generatedAt": result.get("generatedAt") or datetime.now(timezone.utc).isoformat(),
        "protectionProduct": result.get("protectionProduct") or protection.get("product"),
        "protectionConfigSha256": result.get("protectionConfigSha256"),
        "probes": probes_summary,
    }
    source = Path(package_path)
    summary_bytes = json.dumps(summary, ensure_ascii=False, indent=2).encode("utf-8")
    if source.is_dir():
        target = Path(dest) if dest is not None else source / "verification" / "docker_verify_summary.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(summary_bytes)
        return target
    if not source.is_file():
        raise DockerVerifyError("PACKAGE_NOT_FOUND", f"交付包不存在：{source}")
    out = Path(dest) if dest is not None else source.parent / f"{source.stem}.verified.zip"
    out.parent.mkdir(parents=True, exist_ok=True)
    result_bytes = json.dumps(result, ensure_ascii=False, indent=2).encode("utf-8")
    with zipfile.ZipFile(source) as reader:
        names = set(reader.namelist())
        manifest: JsonDict | None = None
        if "manifest.json" in names:
            try:
                raw_manifest: object = json.loads(reader.read("manifest.json").decode("utf-8-sig"))
                if isinstance(raw_manifest, dict):
                    manifest = cast(JsonDict, raw_manifest)
            except ValueError:
                manifest = None
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as writer:
            for item in reader.infolist():
                if item.filename == "manifest.json" and manifest is not None:
                    updated = dict(manifest)
                    updated["verification"] = summary
                    writer.writestr("manifest.json", json.dumps(updated, ensure_ascii=False, indent=2))
                    continue
                writer.writestr(item, reader.read(item.filename))
            writer.writestr("verification/docker_verify_summary.json", summary_bytes)
            writer.writestr("verification/docker_verify_result.json", result_bytes)
    return out


def run_verification(bundle_dir: str | Path, timeout: int = 300) -> JsonDict:
    """Execute the generated standalone runner and return its result JSON."""
    bundle = Path(bundle_dir).resolve()
    runner = bundle / "verify_docker.py"
    if not runner.is_file():
        raise DockerVerifyError("BUNDLE_INVALID", f"验证包缺少 verify_docker.py：{bundle}")
    result_path = bundle / "docker_verify_result.json"
    result_path.unlink(missing_ok=True)
    try:
        proc = subprocess.run(
            [sys.executable, str(runner)], cwd=str(bundle), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise DockerVerifyError("VERIFY_TIMEOUT", f"Docker 复验超时（{timeout}s）") from exc
    if not result_path.is_file():
        detail = (proc.stderr or proc.stdout or "").strip()[-600:]
        raise DockerVerifyError("VERIFY_NO_RESULT", f"验证脚本未写出结果（退出码 {proc.returncode}）：{detail}")
    try:
        raw: object = json.loads(result_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise DockerVerifyError("VERIFY_NO_RESULT", f"结果 JSON 无法解析：{exc}") from exc
    if not isinstance(raw, dict):
        raise DockerVerifyError("VERIFY_NO_RESULT", "结果 JSON 不是对象")
    result = cast(JsonDict, raw)
    result["scriptExitCode"] = proc.returncode
    result["scriptStdout"] = proc.stdout[-2000:]
    result["scriptStderr"] = proc.stderr[-2000:]
    return result


def render_text(report: JsonDict) -> str:
    lines = ["Docker 防护策略复验"]
    plan = cast(JsonDict | None, report.get("plan"))
    if plan:
        lines.append(f"- 验证包目录：{report.get('bundleDir')}")
        lines.append(f"- 交付包：{plan.get('package')}")
        probes = cast(list[JsonDict], plan.get("probes", []))
        lines.append(f"- 探针（{len(probes)}）：" + "、".join(
            f"{p['name']}({p['expect']})" for p in probes))
    annotated = report.get("annotatedPackage")
    if annotated:
        lines.append(f"- 复验结果写回：{annotated}")
    executed = report.get("executed")
    if isinstance(executed, dict):
        result: JsonDict = cast(JsonDict, executed)
        verdict = "PASS" if result.get("passed") else "FAIL"
        lines.append(f"- 执行结果：{verdict}")
        if result.get("error"):
            lines.append(f"- 错误：{result['error']}")
        for probe in cast(list[JsonDict], result.get("probes", [])):
            status = probe.get("status")
            lines.append(
                f"  - {probe.get('name')}: HTTP {status}（期望 {probe.get('expect')}）"
                f" {'PASS' if probe.get('pass') else 'FAIL'}")
    else:
        lines.append("- 未执行（加 --run 自动在 Docker 中复验，或手动运行验证包内 verify_docker.py）")
    return "\n".join(lines)


STANDALONE_RUNNER = r'''#!/usr/bin/env python3
"""PolicyGuard docker verification runner (generated; stdlib + docker CLI only)."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

BUNDLE_DIR = Path(__file__).resolve().parent
SETUP_TEMPLATE = (
    "# PolicyGuard docker verification: generated rules only, OWASP CRS excluded\n"
    "Include /etc/modsecurity.d/modsecurity.conf\n"
    "Include /etc/modsecurity.d/modsecurity-override.conf\n"
)
APISIX_CONFIG = (
    "deployment:\n"
    "  role: data_plane\n"
    "  role_data_plane:\n"
    "    config_provider: yaml\n"
)


class VerifyError(RuntimeError):
    pass


def docker(*args: str, check: bool = True, timeout: int = 600) -> subprocess.CompletedProcess[str]:
    done = subprocess.run(
        ["docker", *args], capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout,
    )
    if check and done.returncode != 0:
        tail = (done.stderr or done.stdout or "").strip()[-800:]
        raise VerifyError(f"docker {' '.join(args[:3])} failed: {tail}")
    return done


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def http_request(port: int, path: str, host_header: str, method: str = "GET",
                 headers: dict[str, str] | None = None,
                 timeout: float = 10.0) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    merged = {"Host": host_header, "User-Agent": "PolicyGuard-DockerVerify/1.0",
              "Accept": "*/*", "Connection": "close"}
    if headers:
        merged.update(headers)
    try:
        conn.request(method, path, headers=merged)
        response = conn.getresponse()
        body = response.read().decode("utf-8", errors="replace")
        return response.status, body
    finally:
        conn.close()


def wait_ready(port: int, path: str, host_header: str, deadline_seconds: float,
               container: str) -> None:
    deadline = time.monotonic() + deadline_seconds
    last = "no response"
    while time.monotonic() < deadline:
        try:
            status, _ = http_request(port, path, host_header, timeout=3.0)
            if status < 600:
                return
            last = f"status {status}"
        except OSError as exc:
            last = str(exc)
        alive = docker("ps", "--filter", f"name={container}",
                       "--format", "{{.Status}}", check=False).stdout.strip()
        if not alive:
            logs = docker("logs", container, check=False)
            raise VerifyError(f"container {container} exited before ready: "
                              f"{(logs.stderr or logs.stdout or '')[-800:]}")
        time.sleep(0.4)
    raise VerifyError(f"service on port {port} not ready: {last}")


def probe_passed(status: int, expect: str) -> bool:
    blocked = status == 403
    return blocked if expect == "blocked" else 200 <= status < 300


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result", default=str(BUNDLE_DIR / "docker_verify_result.json"))
    args = parser.parse_args()
    plan = json.loads((BUNDLE_DIR / "plan.json").read_text(encoding="utf-8"))
    protection = plan.get("protection") or {}
    product = str(protection.get("product", "modsecurity"))
    if product == "apisix":
        conf_path = BUNDLE_DIR / plan.get("apisixConfigFile", "apisix.yaml")
        expected_sha = plan.get("apisixConfigSha256")
    else:
        conf_path = BUNDLE_DIR / plan.get("modsecurityConfFile", "modsecurity_override.conf")
        expected_sha = plan.get("modsecurityConfSha256")
    conf_bytes = conf_path.read_bytes()
    conf_sha = hashlib.sha256(conf_bytes).hexdigest()
    result: dict[str, object] = {
        "format": "policyguard-docker-verify-result",
        "schemaVersion": "1.0",
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "planFormat": plan.get("format"),
        "package": plan.get("package"),
        "protectionProduct": product,
        "protectionConfigSha256": conf_sha,
        "probes": [],
        "passed": False,
    }
    if product == "modsecurity":
        result["modsecurityConfSha256"] = conf_sha
    result_path = Path(args.result)
    started = time.monotonic()
    suffix = f"{os.getpid()}-{int(started)}"
    app_container = f"pgver-app-{suffix}"
    prot_container = f"pgver-prot-{suffix}"
    network = f"pgver-net-{suffix}"
    conf_dir: Path | None = None
    keep_net = False
    try:
        if isinstance(expected_sha, str) and expected_sha and expected_sha != conf_sha:
            raise VerifyError(f"{conf_path.name} 与 plan.json 记录的 sha256 不一致")
        app = plan["app"]
        protection = plan["protection"]
        host_header = plan.get("hostHeader") or f"{app['host']}:{app['port']}"
        app_image = app.get("image")
        if not app_image:
            build = Path(str(app.get("build", "")))
            dockerfile = Path(str(app.get("dockerfile") or (build / "Dockerfile")))
            if not build.is_dir() or not dockerfile.is_file():
                raise VerifyError(f"docker 输入中的 build/dockerfile 不存在：{build}")
            app_image = f"pg-docker-verify-app:{suffix}"
            docker("build", "-t", app_image, "-f", str(dockerfile), str(build))
        result["appImage"] = app_image
        result["protectionImage"] = protection["image"]
        if product == "modsecurity":
            result["modsecurityImage"] = protection["image"]
        docker("network", "create", network)
        keep_net = True
        app_port_host = free_port()
        docker("run", "-d", "--name", app_container, "--network", network,
               "--network-alias", app["host"],
               "-p", f"127.0.0.1:{app_port_host}:{int(app['port'])}", app_image)
        wait_ready(app_port_host, app.get("healthPath", "/health"), host_header,
                   60.0, app_container)
        conf_dir = Path(tempfile.mkdtemp(prefix="pgver-conf-"))
        prot_host_port = free_port()
        if product == "apisix":
            (conf_dir / "config.yaml").write_bytes(APISIX_CONFIG.encode("utf-8"))
            (conf_dir / "apisix.yaml").write_bytes(conf_bytes)
            docker("run", "-d", "--name", prot_container, "--network", network,
                   "-p", f"127.0.0.1:{prot_host_port}:{int(protection.get('port', 9080))}",
                   "-e", "APISIX_STAND_ALONE=true",
                   "-v", f"{conf_dir / 'config.yaml'}:/usr/local/apisix/conf/config.yaml",
                   "-v", f"{conf_dir / 'apisix.yaml'}:/usr/local/apisix/conf/apisix.yaml:ro",
                   protection["image"])
            wait_ready(prot_host_port, app.get("healthPath", "/health"), host_header,
                       50.0, prot_container)
        else:
            (conf_dir / "setup.conf.template").write_bytes(SETUP_TEMPLATE.encode("utf-8"))
            (conf_dir / "modsecurity-override.conf.template").write_bytes(conf_bytes)
            backend = str(protection.get("backend", "http://{host}:{port}")).format(
                host=app["host"], port=int(app["port"]))
            docker("run", "-d", "--name", prot_container, "--network", network,
                   "-p", f"127.0.0.1:{prot_host_port}:{int(protection.get('port', 8080))}",
                   "-e", f"BACKEND={backend}",
                   "-e", f"SERVER_NAME={app['host']}",
                   "-v", f"{conf_dir / 'setup.conf.template'}"
                         ":/etc/nginx/templates/modsecurity.d/setup.conf.template:ro",
                   "-v", f"{conf_dir / 'modsecurity-override.conf.template'}"
                         ":/etc/nginx/templates/modsecurity.d/modsecurity-override.conf.template:ro",
                   protection["image"])
            wait_ready(prot_host_port, app.get("healthPath", "/health"), host_header,
                       45.0, prot_container)
        probes_out: list[dict[str, object]] = []
        for probe in plan.get("probes", []):
            status, body = http_request(
                prot_host_port, probe["path"], host_header,
                method=str(probe.get("method", "GET")),
                headers=probe.get("headers") or {})
            expect = str(probe["expect"])
            probes_out.append({
                "name": probe["name"], "status": status, "blocked": status == 403,
                "expect": expect, "pass": probe_passed(status, expect),
                "bytes": len(body.encode("utf-8")),
            })
        result["probes"] = probes_out
        result["passed"] = bool(probes_out) and all(bool(item["pass"]) for item in probes_out)
    except VerifyError as exc:
        result["error"] = str(exc)
    except Exception as exc:  # noqa: BLE001 - report unexpected runner failures
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        docker("rm", "-f", prot_container, check=False)
        docker("rm", "-f", app_container, check=False)
        if keep_net:
            docker("network", "rm", network, check=False)
        if conf_dir is not None:
            shutil.rmtree(conf_dir, ignore_errors=True)
        result["durationSeconds"] = round(time.monotonic() - started, 3)
        result_path.parent.mkdir(parents=True, exist_ok=True)
        result_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    if result.get("error"):
        print(f"Docker verification error: {result['error']}", file=sys.stderr)
        return 2
    verdict = "PASS" if result.get("passed") else "FAIL"
    print(f"Docker verification {verdict}")
    for probe in result.get("probes", []):
        print(f"  {probe['name']}: HTTP {probe['status']} (expect {probe['expect']}) "
              f"{'PASS' if probe['pass'] else 'FAIL'}")
    return 0 if result.get("passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
'''
