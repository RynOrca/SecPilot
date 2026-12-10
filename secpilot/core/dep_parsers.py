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

_REQ_RE = re.compile(
    r"^\s*([A-Za-z0-9._\-]+)\s*(?:\[[^\]]*\])?\s*(===|==|~=|!=|>=|<=|>|<)\s*([^\s#;]+)"
)
# 只有 == / === 是精确锁定；其余都是范围约束，不能拿来判定中招
_EXACT_OPS = ("==", "===")
# 裸包名：foo / foo[extra] / foo ; python_version < "3.9"
_BARE_RE = re.compile(r"^\s*([A-Za-z0-9._\-]+)\s*(?:\[[^\]]*\])?\s*(?:;.*)?$")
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
    """Maven ``pom.xml``：读实际引入的 ``<dependencies>``，跳过 ``<dependencyManagement>``。

    没写 ``<version>``（继承管理块）或版本是 ``${...}`` 变量的依赖照样登记，
    只是标成 ``locked=False``、不给 version，交给用户补精确版本——
    直接丢掉会漏检。
    """
    items: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return [], [f"pom.xml 不是合法 XML：{exc}"]

    # dependencyManagement 只声明版本、不引入依赖，登记进去会凭空多出一堆
    # 根本没装进包体的组件。ElementTree 没有父指针，先把管理块里的
    # dependency 元素对象记下来（树在函数内一直存活，id() 稳定）。
    managed: set[int] = set()
    for node in root.iter():
        if _strip_maven_ns(node.tag) != "dependencyManagement":
            continue
        for dep in node.iter():
            if _strip_maven_ns(dep.tag) == "dependency":
                managed.add(id(dep))

    skipped = 0
    unlocked: list[str] = []
    for dep in root.iter():
        if _strip_maven_ns(dep.tag) != "dependency":
            continue
        if id(dep) in managed:
            skipped += 1
            continue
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
        base = f"{group}:{artifact}" if group else artifact
        if not version or version.startswith("$"):
            # 版本缺失或变量占位（${project.version}）无法静态解析：登记为待补版本
            constraint = version or "未声明版本"
            unlocked.append(f"{base}（{constraint}）")
            items.append(
                {"name": artifact, "version": "", "ecosystem": "maven", "group": group,
                 "raw": f"{base}:{version}" if version else base,
                 "constraint": constraint, "locked": False}
            )
            continue
        items.append(
            {"name": artifact, "version": version, "ecosystem": "maven",
             "group": group, "raw": f"{base}:{version}", "locked": True}
        )
    if skipped:
        errors.append(f"跳过 {skipped} 条 dependencyManagement 里的版本声明（只声明版本、不引入依赖）")
    if unlocked:
        errors.append(
            f"{len(unlocked)} 条依赖没有精确版本，已登记为「待补版本」，补上版本后再检测："
            + "、".join(unlocked[:8]) + ("…" if len(unlocked) > 8 else "")
        )
    if not items:
        errors.append("pom.xml 里没有解析到任何 dependency")
    return items, errors


def parse_requirements(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """PyPI ``requirements.txt``。

    三种写法分开处理，都**不会静默丢弃**：

    - ``foo==1.2.3``            精确版本，直接可检测
    - ``foo>=2.0`` / ``foo~=1.4``  范围约束，登记为「待补版本」
    - ``foo`` / ``foo[extra]``     裸包名，登记为「待补版本」

    返回的 ``errors`` 里带行数统计，解析不出东西时用户能立刻看出是
    「整个文件只有注释」还是「格式不认识」，不用猜。
    """
    items: list[dict[str, Any]] = []
    errors: list[str] = []
    ranged: list[str] = []
    bare: list[str] = []
    unknown: list[str] = []
    comments = 0
    blanks = 0
    options = 0

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            blanks += 1
            continue
        if stripped.startswith("#"):
            comments += 1
            continue
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            comments += 1
            continue
        if line.startswith("-"):
            # -r / -e / --index-url 等 pip 选项，不是依赖本身
            options += 1
            continue

        m = _REQ_RE.match(line)
        if m:
            name, op, version = m.group(1), m.group(2), m.group(3)
            if op in _EXACT_OPS and version != "*":
                items.append(
                    {"name": name, "version": version, "ecosystem": "pypi",
                     "raw": f"{name}=={version}", "locked": True}
                )
                continue
            ranged.append(f"{name}{op}{version}")
            items.append(
                {"name": name, "version": "", "ecosystem": "pypi",
                 "raw": f"{name}{op}{version}", "constraint": f"{op}{version}", "locked": False}
            )
            continue

        b = _BARE_RE.match(line)
        if b:
            # 裸包名：最常见，但也最容易被旧实现丢掉
            name = b.group(1)
            bare.append(name)
            items.append(
                {"name": name, "version": "", "ecosystem": "pypi",
                 "raw": name, "constraint": "未指定版本", "locked": False}
            )
            continue

        unknown.append(line[:60])

    def _preview(rows: list[str], limit: int = 8) -> str:
        return "、".join(rows[:limit]) + ("…" if len(rows) > limit else "")

    if ranged:
        errors.append(
            f"{len(ranged)} 条依赖只有范围约束、没有精确版本，已登记为「待补版本」，"
            f"补上版本后再检测：{_preview(ranged)}"
        )
    if bare:
        errors.append(
            f"{len(bare)} 条依赖没写版本，已登记为「待补版本」，补上版本后再检测：{_preview(bare)}"
        )
    if unknown:
        errors.append(
            f"{len(unknown)} 行无法识别为依赖，已忽略：{_preview(unknown, 5)}"
        )
    if not items:
        if not any(line.strip() and not line.strip().startswith("#") for line in text.splitlines()):
            errors.append(
                f"这个文件只有注释和空行（共 {comments} 行注释、{blanks} 行空行），"
                "没有任何依赖声明"
            )
        else:
            errors.append("文件里没有解析到任何依赖")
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
