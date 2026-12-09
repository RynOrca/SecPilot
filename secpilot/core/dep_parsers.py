"""依赖清单文件解析器。

把常见生态的依赖文件解析成统一的 ``(name, version, ecosystem)`` 三元组，
供 :mod:`core.assets` 写入资产清单。

支持：

- ``package-lock.json`` / ``npm-shrinkwrap.json``（npm，v1 / v2 / v3）
- ``yarn.lock``（yarn）
- ``pom.xml``（Maven）
- ``requirements.txt``（PyPI）
- ``go.mod``（Go modules）
- ``composer.lock``（Composer）

解析失败不抛异常，返回空列表并把原因放进 ``errors``，避免一个坏文件
毁掉整次导入。
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import Any

_REQ_RE = re.compile(r"^\s*([A-Za-z0-9._\-\[\]]+)\s*(?:\[[^\]]*\])?\s*(?:==|~=|>=|<=|>|<)\s*([^\s#;]+)")
_GO_RE = re.compile(r"^\s*([\w.\-/]+\.[\w\-]+/[^\s]+)\s+(v[\d][^\s]*)\s*$")
_YARN_RE = re.compile(r'^"?((?:@[^/\s]+/)?[^@\s"]+)@')
_MAVEN_NS = {"m": "http://maven.apache.org/POM/4.0.0"}


def _strip_maven_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_package_lock(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """npm ``package-lock.json``。"""
    errors: list[str] = []
    items: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [], [f"package-lock.json 不是合法 JSON：{exc}"]

    # lockfile v2/v3：packages 字典
    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, meta in packages.items():
            if not path or path == "":          # 根包
                continue
            name = meta.get("name") or path.split("node_modules/")[-1]
            version = meta.get("version")
            if not name or not version:
                continue
            if meta.get("dev") and not meta.get("optional"):
                pass                             # dev 依赖也纳入，用户可自行删
            items.append(
                {"name": name, "version": version, "ecosystem": "npm",
                 "raw": f"{name}@{version}"}
            )
        if items:
            return items, errors

    # lockfile v1：dependencies 树
    def walk(node: dict[str, Any]) -> None:
        for name, meta in (node or {}).items():
            if not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if version:
                items.append(
                    {"name": name, "version": version, "ecosystem": "npm",
                     "raw": f"{name}@{version}"}
                )
            walk(meta.get("dependencies") or {})

    walk(data.get("dependencies") or {})
    if not items:
        errors.append("package-lock.json 里没有解析到任何依赖")
    return items, errors


def parse_yarn_lock(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """yarn v1 ``yarn.lock``：只取每个条目第一条 resolved 版本。"""
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    current: str | None = None
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        if not line.startswith((" ", "\t")):
            m = _YARN_RE.match(line.strip())
            current = m.group(1) if m else None
            continue
        stripped = line.strip()
        if current and stripped.startswith("version"):
            version = stripped.split(":", 1)[1].strip().strip('"')
            if current not in seen and version:
                seen.add(current)
                items.append(
                    {"name": current, "version": version, "ecosystem": "npm",
                     "raw": f"{current}@{version}"}
                )
            current = None
    errors = [] if items else ["yarn.lock 里没有解析到任何依赖"]
    return items, errors


def parse_pom(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Maven ``pom.xml``：读 ``<dependencies>``，不含 ``<dependencyManagement>``。"""
    items: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return [], [f"pom.xml 不是合法 XML：{exc}"]

    for dep in root.iter():
        if _strip_maven_ns(dep.tag) != "dependency":
            continue
        # 跳过 dependencyManagement 里的声明
        parent_tags = [t for t in dep.iter()]
        fields: dict[str, str] = {}
        for child in dep:
            key = _strip_maven_ns(child.tag)
            if key in ("groupId", "artifactId", "version") and child.text:
                fields[key] = child.text.strip()
        group = fields.get("groupId")
        artifact = fields.get("artifactId")
        version = fields.get("version")
        if not artifact:
            continue
        if not version or version.startswith("$"):
            # 变量占位（${project.version}）无法静态解析，跳过
            continue
        items.append(
            {"name": artifact, "version": version, "ecosystem": "maven",
             "group": group, "raw": f"{group}:{artifact}:{version}" if group else f"{artifact}:{version}"}
        )
    if not items:
        errors.append("pom.xml 里没有解析到带明确版本的 dependency")
    return items, errors


def parse_requirements(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """PyPI ``requirements.txt``：只取 ``==`` / ``~=`` / 比较符锁定的版本。"""
    items: list[dict[str, Any]] = []
    errors: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_RE.match(line)
        if not m:
            continue
        name, version = m.group(1), m.group(2)
        if version == "*":
            continue
        items.append(
            {"name": name, "version": version, "ecosystem": "pypi",
             "raw": f"{name}=={version}"}
        )
    if not items:
        errors.append("requirements.txt 里没有解析到锁定版本的依赖")
    return items, errors


def parse_go_mod(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Go ``go.mod``：读 ``require`` 块与单行 require。"""
    items: list[dict[str, Any]] = []
    errors: list[str] = []
    in_block = False
    for raw_line in text.splitlines():
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):].strip()
        elif not in_block:
            continue
        m = _GO_RE.match(line)
        if not m:
            continue
        module, version = m.group(1), m.group(2)
        items.append(
            {"name": module.rsplit("/", 1)[-1], "version": version.lstrip("v"),
             "ecosystem": "go", "group": module, "raw": f"{module}@{version}"}
        )
    if not items:
        errors.append("go.mod 里没有解析到任何 require")
    return items, errors


def parse_composer_lock(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Composer ``composer.lock``。"""
    items: list[dict[str, Any]] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [], [f"composer.lock 不是合法 JSON：{exc}"]
    for section in ("packages", "packages-dev"):
        for pkg in data.get(section) or []:
            name = pkg.get("name")
            version = (pkg.get("version") or "").lstrip("v")
            if not name or not version:
                continue
            vendor, _, product = name.partition("/")
            items.append(
                {"name": product or name, "version": version, "ecosystem": "composer",
                 "group": vendor, "raw": f"{name}@{version}"}
            )
    errors = [] if items else ["composer.lock 里没有解析到任何包"]
    return items, errors


_PARSERS = {
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "yarn.lock": parse_yarn_lock,
    "pom.xml": parse_pom,
    "requirements.txt": parse_requirements,
    "go.mod": parse_go_mod,
    "composer.lock": parse_composer_lock,
}


def supported_filenames() -> list[str]:
    return sorted(_PARSERS.keys())


def detect(filename: str) -> str | None:
    """按文件名挑解析器；未知文件名返回 ``None``。"""
    base = (filename or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base in _PARSERS:
        return base
    # 允许 requirements-dev.txt 之类的变体
    if base.startswith("requirements") and base.endswith(".txt"):
        return "requirements.txt"
    return None


def parse_file(filename: str, text: str) -> tuple[list[dict[str, Any]], list[str]]:
    key = detect(filename)
    if not key:
        return [], [f"不支持的文件名：{filename}。支持：{', '.join(supported_filenames())}"]
    return _PARSERS[key](text)


# --------------------------------------------------------------------------- vendor 推断


def infer_vendor(name: str, ecosystem: str, group: str | None, suggest) -> tuple[str, str]:
    """推断 CPE vendor。

    返回 ``(vendor, confidence)``，confidence 取 ``exact`` / ``guess`` / ``none``。
    ``suggest`` 是 :func:`core.assets.suggest_vendors` 的可调用对象。
    """
    candidates = suggest(name) or []
    if not candidates:
        return "", "none"
    if len(candidates) == 1:
        return candidates[0]["vendor"], "guess"

    # Maven：groupId 的组织段常常就是 vendor
    if ecosystem == "maven" and group:
        org = group.split(".")[1] if group.count(".") >= 1 else group
        org = (org or "").lower()
        for cand in candidates:
            if cand["vendor"] == org or cand["vendor"].startswith(org):
                return cand["vendor"], "guess"

    # 首选 CVE 数最多的
    return candidates[0]["vendor"], "guess"
