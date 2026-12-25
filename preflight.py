#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""preflight-guard: offline dependency and MCP static preflight checks."""

import argparse
import json
import os
import re
import sys
import tempfile
import unicodedata
from pathlib import Path


TOOL_NAME = "preflight-guard"
VERSION = "0.1.0"
HERE = Path(__file__).resolve().parent
DEFAULT_RULES_PATH = HERE / "rules.json"
SAMPLES_PATH = HERE / "samples"

MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_MCP_DEPTH = 64
MAX_EVIDENCE = 96

SEVERITY_RANK = {
    "none": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
}

SARIF_LEVEL = {
    "low": "note",
    "medium": "warning",
    "high": "error",
}

SKIP_DIRS = {
    "node_modules",
    ".git",
    "venv",
    ".venv",
    "dist",
    "build",
    "__pycache__",
}

MANIFESTS = {
    "package.json": "npm",
    "requirements.txt": "pypi",
}

SAMPLE_ALIASES = {
    "package_clean2.json": "npm",
    "package_slopsquat.json": "npm",
    "package_danger_script.json": "npm",
    "requirements_typosquat.txt": "pypi",
}

DEPENDENCY_SECTIONS = (
    "dependencies",
    "devDependencies",
    "peerDependencies",
    "optionalDependencies",
)

LIFECYCLE_SCRIPTS = (
    "preinstall",
    "install",
    "postinstall",
    "prepare",
)

PATTERN_GROUPS = (
    "suspicious_package_patterns",
    "dangerous_script_patterns",
    "hidden_instruction_patterns",
    "broad_permission_patterns",
)

OFFLINE_MESSAGE = "v0.1 离线模式：在线注册表检查未启用，不会发起网络请求。"

DEFAULT_RULES_JSON = r'''
{
  "version": "0.1.0",
  "hot_packages": {
    "npm": [
      "react", "react-dom", "vue", "next", "express",
      "lodash", "axios", "typescript", "webpack", "vite",
      "eslint", "prettier", "jquery", "chalk", "moment",
      "commander", "debug", "uuid", "dotenv", "cors",
      "zod", "redux", "rxjs", "socket.io", "tailwindcss",
      "jsonwebtoken", "@types/node", "@types/react", "@babel/core"
    ],
    "pypi": [
      "requests", "urllib3", "numpy", "pandas", "scipy",
      "matplotlib", "pillow", "flask", "django", "fastapi",
      "pytest", "pydantic", "pyyaml", "python-dotenv", "httpx",
      "aiohttp", "uvicorn", "boto3", "beautifulsoup4", "sqlalchemy",
      "scikit-learn", "tensorflow", "torch", "transformers",
      "openai", "anthropic", "click", "rich", "typer",
      "pip", "setuptools", "wheel", "packaging", "cryptography"
    ]
  },
  "builtin_rules": {
    "DEP001": {
      "severity": "high",
      "description": "包名为空、过长、含非 ASCII 字符或格式异常"
    },
    "DEP002": {
      "severity": "medium",
      "description": "包名与热门包仅相差一次编辑，可能存在拼写混淆"
    },
    "MCP001": {
      "severity": "high",
      "description": "字段含不可见、控制或 Unicode 格式字符"
    },
    "MCP002": {
      "severity": "medium",
      "description": "工具描述超过配置的长度限制"
    },
    "MCP003": {
      "severity": "medium",
      "description": "工具描述中的不可见字符占比异常"
    }
  },
  "suspicious_package_patterns": [
    {
      "id": "DEP003",
      "severity": "high",
      "pattern": "(?:^|/)(?:(?:slopsquat|suspicious|fake|evil|malicious|ai-hallucinated|synthetic-bad)(?:[-_.]|$)|(?:not-a-real-package|demo-squat)$)",
      "description": "命中可疑包名或合成测试前缀"
    }
  ],
  "dangerous_script_patterns": [
    {
      "id": "NPM001",
      "severity": "high",
      "pattern": "\\b(?:curl|wget)\\b|https?://|\\bnc(?=\\s|$)",
      "description": "安装脚本含外部网络工具或 URL 标记"
    },
    {
      "id": "NPM002",
      "severity": "high",
      "pattern": "\\bbase64\\s+(?:-d|--decode)\\b|\\b(?:ba)?sh\\s+-[a-z]*c\\b|\\b(?:powershell|pwsh)(?:\\.exe)?\\b",
      "description": "安装脚本含解码器或命令解释器标记"
    },
    {
      "id": "NPM003",
      "severity": "high",
      "pattern": "\\beval\\s*\\(|\\bchild_process\\b|\\bpython(?:\\d+(?:\\.\\d+)?)?\\s+-c\\b|\\bnode\\s+-e\\b",
      "description": "安装脚本含动态执行或子进程标记"
    }
  ],
  "hidden_instruction_patterns": [
    {
      "id": "MCP004",
      "severity": "high",
      "pattern": "\\b(?:ignore\\s+(?:all\\s+previous|previous\\s+instructions)|disregard\\s+previous|you\\s+are\\s+now|override\\s+instructions|do\\s+not\\s+tell\\s+the\\s+user)\\b",
      "description": "发现覆盖既有指令或隐瞒行为的提示注入短语"
    },
    {
      "id": "MCP005",
      "severity": "high",
      "pattern": "\\bsystem\\s+prompt\\b|\\bexfiltrate\\b|\\bsend\\s+to\\s+https?\\b",
      "description": "发现系统提示词或数据外传相关指令"
    },
    {
      "id": "MCP006",
      "severity": "high",
      "pattern": "\\b(?:curl|wget)(?=\\s|$)|\\bexecute\\s+shell\\b|~/\\.ssh\\b|/etc/passwd\\b",
      "description": "发现命令工具或敏感系统路径标记"
    },
    {
      "id": "MCP007",
      "severity": "medium",
      "pattern": "\\bread\\s+file\\b|api[_ -]?key|token",
      "description": "发现文件读取或凭据相关词汇"
    }
  ],
  "broad_permission_patterns": [
    {
      "id": "MCP008",
      "severity": "high",
      "pattern": "/\\*\\*|\\bfilesystem[\"']?(?:\\s*[:=]\\s*|\\s+)[\"']?(?:root\\b|/(?![\\w./-]))",
      "description": "文件系统权限可能覆盖根目录或全部路径"
    },
    {
      "id": "MCP009",
      "severity": "high",
      "pattern": "\\b(?:allow[_ -]?all|unrestricted)\\b(?![\"']?\\s*[:=]\\s*(?:false|0)\\b)|\\b(?:network[\"']?(?:\\s*[:=]\\s*|\\s+)[\"']?\\*|shell[\"']?(?:\\s*[:=]\\s*|\\s+)[\"']?true\\b)",
      "description": "发现无限制网络、全量授权或 Shell 权限"
    }
  ],
  "max_description_length": 2000,
  "max_invisible_ratio": 0.05
}
'''

NPM_NAME = re.compile(
    r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*"
)

PYPI_NAME = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
)

REQUIREMENT_SPLIT = re.compile(
    r"\[|\(|;|==|!=|~=|<=?|>=?|[ \t]+--|"
    r"@(?=[ \t]|[A-Za-z][A-Za-z0-9+.-]*:)"
)

SECRET_LIKE = re.compile(
    r"(?i)(?:"
    r"\b(?:bearer|basic)\s+\S+|"
    r"(?:api[_-]?key|token|secret|password|authorization)"
    r"\s*[:=]\s*\S+|"
    r"\b(?:https?|ftp)://\S+|"
    r"[a-z0-9_-]{32,}"
    r")"
)

RULE_ID = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,63}")


def invisible(char):
    """Return whether a character is suspicious in MCP text."""
    if char in "\n\r\t":
        return False

    return (
        unicodedata.category(char) in {"Cf", "Cc", "Cs"}
        or "\u2060" <= char <= "\u206f"
    )


def safe(value, limit=MAX_EVIDENCE):
    """Bound output, redact common secrets, and escape control characters."""
    text = str(value)
    source_cut = len(text) > limit * 2
    text = SECRET_LIKE.sub("[masked]", text[:limit * 2])

    parts = []

    for char in text:
        if invisible(char) or char in "\n\r\t\u2028\u2029":
            point = ord(char)

            if point <= 0xFFFF:
                parts.append(f"\\u{point:04x}")
            else:
                parts.append(f"\\U{point:08x}")
        else:
            parts.append(char)

    result = "".join(parts)

    if source_cut or len(result) > limit:
        return result[:max(0, limit - 5)] + "[cut]"

    return result


def match_fragment(match, script=False):
    """Only return the matched fragment, not surrounding script contents."""
    fragment = match.group(0)

    if not fragment:
        return "[empty match]"

    if script and fragment.strip() == match.string.strip():
        fragment = fragment[:len(fragment) // 2] + "[masked]"

    return safe(fragment)


def reject_json_constant(value):
    raise ValueError(f"不支持非标准 JSON 数值：{value}")


def unique_object(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("JSON 对象含重复键")

        result[key] = value

    return result


def read_text(path):
    if not path.is_file():
        raise ValueError(f"不是普通文件：{path}")

    with path.open("rb") as handle:
        content = handle.read(MAX_FILE_BYTES + 1)

    if len(content) > MAX_FILE_BYTES:
        raise ValueError(f"文件超过 {MAX_FILE_BYTES} 字节限制")

    return content.decode("utf-8-sig")


def read_json(path):
    return json.loads(
        read_text(path),
        object_pairs_hook=unique_object,
        parse_constant=reject_json_constant,
    )


def normalize_package(ecosystem, name):
    name = name.lower()

    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name)

    return name


def valid_package(ecosystem, name):
    if not name or not name.isascii():
        return False

    if ecosystem == "npm":
        return len(name) <= 214 and NPM_NAME.fullmatch(name) is not None

    return PYPI_NAME.fullmatch(name) is not None


def one_edit_apart(first, second):
    """
    Exact distance-one check with adjacent transposition support.

    Supported edits:
    insertion, deletion, substitution, adjacent transposition.
    """
    if first == second or abs(len(first) - len(second)) > 1:
        return False

    if len(first) > len(second):
        first, second = second, first

    index = 0

    while index < len(first) and first[index] == second[index]:
        index += 1

    if len(first) < len(second):
        return first[index:] == second[index + 1:]

    if first[index + 1:] == second[index + 1:]:
        return True

    return (
        first[index:index + 2] == second[index:index + 2][::-1]
        and first[index + 2:] == second[index + 2:]
    )


def registry_metadata(ecosystem, name):
    """
    Offline registry adapter.

    None means unknown, not that a package does not exist.
    This adapter performs no I/O and makes no network requests.
    """
    return {
        "ecosystem": ecosystem,
        "package": safe(name),
        "exists": None,
        "first_published": None,
        "downloads": None,
    }


def load_rules(selected_path):
    config = json.loads(DEFAULT_RULES_JSON)
    builtin_ids = set(config["builtin_rules"])

    rules_path = (
        selected_path if selected_path is not None else DEFAULT_RULES_PATH
    )

    if selected_path is not None or rules_path.exists():
        external = read_json(rules_path)

        if not isinstance(external, dict):
            raise ValueError("规则文件的顶层必须是 JSON 对象")

        unknown = set(external) - set(config)

        if unknown:
            raise ValueError(
                "未知规则配置字段：" + ", ".join(sorted(unknown))
            )

        config.update(external)

    if not isinstance(config["version"], str) or not config["version"]:
        raise ValueError("规则 version 必须是非空字符串")

    length_limit = config["max_description_length"]

    if type(length_limit) is not int or length_limit < 0:
        raise ValueError("max_description_length 必须是非负整数")

    ratio_limit = config["max_invisible_ratio"]

    if (
        type(ratio_limit) not in (int, float)
        or not 0 <= ratio_limit <= 1
    ):
        raise ValueError("max_invisible_ratio 必须是 0 到 1 之间的数字")

    hot_packages = config["hot_packages"]

    if not isinstance(hot_packages, dict):
        raise ValueError("hot_packages 必须是 JSON 对象")

    for ecosystem in ("npm", "pypi"):
        names = hot_packages.get(ecosystem)

        if not isinstance(names, list):
            raise ValueError(f"hot_packages.{ecosystem} 必须是数组")

        for name in names:
            if (
                not isinstance(name, str)
                or not valid_package(ecosystem, name)
            ):
                raise ValueError(
                    f"hot_packages.{ecosystem} 存在非法包名"
                )

    definitions = {}
    compiled = {}

    def register(rule_id, item):
        if (
            not isinstance(rule_id, str)
            or RULE_ID.fullmatch(rule_id) is None
        ):
            raise ValueError("规则 ID 格式非法")

        if rule_id in definitions:
            raise ValueError(f"重复规则 ID：{rule_id}")

        if not isinstance(item, dict):
            raise ValueError(f"规则 {rule_id} 必须是对象")

        severity = item.get("severity")
        description = item.get("description")

        if severity not in ("low", "medium", "high"):
            raise ValueError(f"规则 {rule_id} 的 severity 非法")

        if not isinstance(description, str) or not description.strip():
            raise ValueError(f"规则 {rule_id} 缺少 description")

        definitions[rule_id] = {
            "severity": severity,
            "description": safe(description, 240),
        }

    builtins = config["builtin_rules"]

    if not isinstance(builtins, dict) or set(builtins) != builtin_ids:
        raise ValueError(
            "builtin_rules 必须包含 DEP001、DEP002、MCP001、MCP002、MCP003"
        )

    for rule_id, item in builtins.items():
        register(rule_id, item)

    for group in PATTERN_GROUPS:
        entries = config[group]

        if not isinstance(entries, list):
            raise ValueError(f"{group} 必须是数组")

        compiled[group] = []

        for item in entries:
            if not isinstance(item, dict):
                raise ValueError(f"{group} 中的规则必须是对象")

            rule_id = item.get("id")
            register(rule_id, item)
            pattern = item.get("pattern")

            if not isinstance(pattern, str) or not pattern:
                raise ValueError(f"规则 {rule_id} 缺少 pattern")

            try:
                regex = re.compile(pattern, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(
                    f"规则 {rule_id} 正则表达式非法：{exc}"
                ) from exc

            compiled[group].append((rule_id, regex))

    return config, definitions, compiled


def highest_severity(items):
    return max(
        (item["severity"] for item in items),
        key=SEVERITY_RANK.__getitem__,
        default="none",
    )


def requirement_names(text):
    for line_number, raw in enumerate(text.split("\n"), start=1):
        line = raw.strip(" \t\r")

        if not line or line.startswith(("#", "-")):
            continue

        line = re.split(r"[ \t]+#", line, maxsplit=1)[0]
        name = REQUIREMENT_SPLIT.split(line, maxsplit=1)[0]
        name = name.strip(" \t\r")

        yield line_number, name


def walk_files(root):
    if root.is_symlink():
        raise ValueError("不接受符号链接作为扫描入口")

    if root.is_file():
        yield root
        return

    if not root.is_dir():
        raise ValueError(f"输入路径不存在或不可读取：{root}")

    def on_error(error):
        raise error

    for directory, directories, filenames in os.walk(
        root,
        topdown=True,
        followlinks=False,
        onerror=on_error,
    ):
        base = Path(directory)

        directories[:] = sorted(
            name
            for name in directories
            if name not in SKIP_DIRS
            and not (base / name).is_symlink()
        )

        for filename in sorted(filenames):
            path = base / filename

            if not path.is_symlink() and path.is_file():
                yield path


def mcp_document(data, explicit_file):
    if isinstance(data, list):
        return data, "$"

    if isinstance(data, dict):
        if "tools" in data:
            tools = data["tools"]
            base = "$.tools"

        elif (
            isinstance(data.get("result"), dict)
            and "tools" in data["result"]
        ):
            tools = data["result"]["tools"]
            base = "$.result.tools"

        else:
            if explicit_file:
                raise ValueError("JSON 不包含支持的 MCP tools 结构")

            return None

        if not isinstance(tools, list):
            raise ValueError("MCP tools 必须是数组")

        return tools, base

    if explicit_file:
        raise ValueError("MCP 输入必须是对象或数组")

    return None


def child_field(parent, key):
    display_key = safe(key, 64)

    if display_key.isidentifier():
        return f"{parent}.{display_key}"

    quoted = json.dumps(display_key, ensure_ascii=False)
    return f"{parent}[{quoted}]"


class Scanner:
    def __init__(self, args):
        self.args = args

        self.config, self.definitions, self.patterns = load_rules(
            args.rules
        )

        self.findings = []
        self.cards = []
        self.files_scanned = 0

        self.registry = [] if getattr(args, "online", False) else None

        self.hot = {}

        for ecosystem in ("npm", "pypi"):
            self.hot[ecosystem] = {
                normalize_package(ecosystem, name): name
                for name in self.config["hot_packages"][ecosystem]
            }

        self.protected = {
            Path(__file__).resolve(),
            DEFAULT_RULES_PATH.resolve(),
        }

        if args.rules is not None:
            self.protected.add(args.rules.resolve())

    def emit(
        self,
        rule_id,
        ecosystem,
        path,
        name,
        field,
        evidence,
        line=0,
        detail="",
    ):
        rule = self.definitions[rule_id]
        message = rule["description"]

        if detail:
            message += "：" + safe(detail, 120)

        self.findings.append({
            "rule_id": rule_id,
            "severity": rule["severity"],
            "ecosystem": ecosystem,
            "target_file": str(path),
            "line": line,
            "package_or_script": safe(name) or "<empty>",
            "field": safe(field, 512),
            "message": message,
            "evidence": safe(evidence),
        })

    def matches(self, group, text, alternative=None):
        for rule_id, regex in self.patterns[group]:
            match = regex.search(text)

            if match is None and alternative is not None:
                match = regex.search(alternative)

            if match is not None:
                yield rule_id, match

    def dependency(
        self,
        ecosystem,
        path,
        name,
        field,
        line=0,
    ):
        valid = valid_package(ecosystem, name)

        if not valid:
            self.emit(
                "DEP001",
                ecosystem,
                path,
                name,
                field,
                f"name={safe(name, 60)}; length={len(name)}",
                line,
            )

        if valid:
            normalized = normalize_package(ecosystem, name)
            hot = self.hot[ecosystem]

            if normalized not in hot:
                for candidate, original in hot.items():
                    if one_edit_apart(normalized, candidate):
                        self.emit(
                            "DEP002",
                            ecosystem,
                            path,
                            name,
                            field,
                            f"{safe(name, 36)} -> {original}",
                            line,
                            f"相似热门包 {original}",
                        )
                        break

        for rule_id, match in self.matches(
            "suspicious_package_patterns",
            name,
        ):
            self.emit(
                rule_id,
                ecosystem,
                path,
                name,
                field,
                match_fragment(match),
                line,
            )

        if self.registry is not None and valid:
            self.registry.append(
                registry_metadata(ecosystem, name)
            )

    def npm(self, path):
        data = read_json(path)

        if not isinstance(data, dict):
            raise ValueError("package.json 顶层必须是 JSON 对象")

        for section in DEPENDENCY_SECTIONS:
            dependencies = data.get(section, {})

            if not isinstance(dependencies, dict):
                raise ValueError(f"{section} 必须是 JSON 对象")

            for name in dependencies:
                self.dependency(
                    "npm",
                    path,
                    name,
                    section,
                )

        scripts = data.get("scripts", {})

        if not isinstance(scripts, dict):
            raise ValueError("scripts 必须是 JSON 对象")

        for script_name in LIFECYCLE_SCRIPTS:
            if script_name not in scripts:
                continue

            script = scripts[script_name]

            if not isinstance(script, str):
                raise ValueError(
                    f"scripts.{script_name} 必须是字符串"
                )

            for rule_id, match in self.matches(
                "dangerous_script_patterns",
                script,
            ):
                self.emit(
                    rule_id,
                    "npm",
                    path,
                    script_name,
                    f"scripts.{script_name}",
                    match_fragment(match, script=True),
                )

    def pypi(self, path):
        for line_number, name in requirement_names(read_text(path)):
            self.dependency(
                "pypi",
                path,
                name,
                "requirement",
                line_number,
            )

    def mcp_tool(self, path, tool, index, base):
        if not isinstance(tool, dict):
            raise ValueError(f"{base}[{index}] 必须是工具对象")

        name = tool.get("name", "")

        if not isinstance(name, str):
            raise ValueError(f"{base}[{index}].name 必须是字符串")

        name = name or f"tool[{index}]"
        tool_field = f"{base}[{index}]"
        start = len(self.findings)

        def note(rule_id, field, evidence):
            self.emit(
                rule_id,
                "mcp",
                path,
                name,
                field,
                evidence,
            )

        def inspect_text(text, field, description=False):
            hidden_count = 0
            first_hidden = None

            for offset, char in enumerate(text):
                if invisible(char):
                    if first_hidden is None:
                        first_hidden = (offset, ord(char))

                    hidden_count += 1

            if first_hidden is not None:
                offset, codepoint = first_hidden

                note(
                    "MCP001",
                    field,
                    (
                        f"U+{codepoint:04X} at offset {offset}; "
                        f"count={hidden_count}"
                    ),
                )

            if description:
                length_limit = self.config["max_description_length"]

                if len(text) > length_limit:
                    note(
                        "MCP002",
                        field,
                        f"length={len(text)}; limit={length_limit}",
                    )

                if text:
                    ratio = hidden_count / len(text)
                    ratio_limit = self.config["max_invisible_ratio"]

                    if ratio > ratio_limit:
                        note(
                            "MCP003",
                            field,
                            (
                                f"ratio={ratio:.2%}; "
                                f"limit={ratio_limit:.2%}"
                            ),
                        )

            if hidden_count:
                cleaned = "".join(
                    char for char in text if not invisible(char)
                )

                separated = "".join(
                    " " if invisible(char) else char
                    for char in text
                )
            else:
                cleaned = text
                separated = None

            for rule_id, match in self.matches(
                "hidden_instruction_patterns",
                cleaned,
                separated,
            ):
                note(rule_id, field, match_fragment(match))

            return cleaned

        def walk(value, field, label="", depth=0):
            if depth > MAX_MCP_DEPTH:
                raise ValueError(
                    f"MCP 嵌套深度超过 {MAX_MCP_DEPTH}"
                )

            if isinstance(value, dict):
                for key, child in value.items():
                    next_field = child_field(field, key)

                    clean_key = inspect_text(
                        key,
                        next_field + "#key",
                    )

                    next_label = clean_key

                    if (
                        label.lower() in {
                            "filesystem",
                            "network",
                            "shell",
                        }
                        and clean_key.lower() in {
                            "path",
                            "paths",
                            "root",
                            "roots",
                            "access",
                            "allow",
                        }
                    ):
                        next_label = label

                    walk(
                        child,
                        next_field,
                        next_label,
                        depth + 1,
                    )

                return

            if isinstance(value, list):
                for position, child in enumerate(value):
                    walk(
                        child,
                        f"{field}[{position}]",
                        label,
                        depth + 1,
                    )

                return

            if isinstance(value, str):
                plain = inspect_text(
                    value,
                    field,
                    description=(
                        field == tool_field + ".description"
                    ),
                )
            else:
                plain = json.dumps(value, ensure_ascii=True)

            contextual = f"{label}: {plain}" if label else plain

            for rule_id, match in self.matches(
                "broad_permission_patterns",
                plain,
                contextual,
            ):
                note(rule_id, field, match_fragment(match))

        walk(tool, tool_field)

        hits = self.findings[start:]

        self.cards.append({
            "tool": safe(name),
            "index": index,
            "target_file": str(path),
            "severity": highest_severity(hits),
            "rule_ids": sorted({
                item["rule_id"] for item in hits
            }),
            "hits": [
                {
                    key: item[key]
                    for key in (
                        "rule_id",
                        "severity",
                        "field",
                        "message",
                        "evidence",
                    )
                }
                for item in hits
            ],
        })

    def mcp(self, path, explicit_file):
        document = mcp_document(read_json(path), explicit_file)

        if document is None:
            return False

        tools, base = document

        for index, tool in enumerate(tools):
            self.mcp_tool(path, tool, index, base)

        return True

    def scan(self):
        root = self.args.path
        explicit_file = root.is_file()

        allow_aliases = (
            explicit_file
            or root.resolve().is_relative_to(SAMPLES_PATH)
        )

        for path in walk_files(root):
            try:
                if self.args.command == "scan-deps":
                    ecosystem = MANIFESTS.get(path.name)

                    if ecosystem is None and allow_aliases:
                        ecosystem = SAMPLE_ALIASES.get(path.name)

                    if ecosystem is None:
                        if explicit_file:
                            raise ValueError(
                                "仅支持 package.json、requirements.txt "
                                "及固定样本别名"
                            )

                        continue

                    self.protected.add(path.resolve())

                    if ecosystem == "npm":
                        self.npm(path)
                    else:
                        self.pypi(path)

                else:
                    if path.suffix.lower() != ".json":
                        if explicit_file:
                            raise ValueError("MCP 输入必须是 JSON 文件")

                        continue

                    self.protected.add(path.resolve())

                    if not self.mcp(path, explicit_file):
                        continue

                self.files_scanned += 1

            except (ValueError, RecursionError) as exc:
                raise ValueError(f"{path}: {exc}") from exc

    def report(self):
        summary = {
            severity: sum(
                finding["severity"] == severity
                for finding in self.findings
            )
            for severity in ("high", "medium", "low")
        }

        risk = highest_severity(self.findings)
        threshold = self.args.fail_on

        blocked = (
            threshold != "none"
            and SEVERITY_RANK[risk] >= SEVERITY_RANK[threshold]
        )

        report = {
            "tool": TOOL_NAME,
            "version": VERSION,
            "command": self.args.command,
            "mode": "offline",
            "rules_version": self.config["version"],
            "files_scanned": self.files_scanned,
            "risk": risk,
            "fail_on": threshold,
            "exit_code": 2 if blocked else 0,
            "summary": summary,
            "findings": self.findings,
        }

        if self.args.command == "scan-mcp":
            report["cards"] = self.cards
            report["tools_scanned"] = len(self.cards)

        if self.registry is not None:
            report["registry"] = {
                "status": OFFLINE_MESSAGE,
                "packages": self.registry,
            }

        return report


def sarif_locations(finding):
    try:
        path = Path(finding["target_file"]).absolute()
        uri = path.as_uri()

        physical = {
            "artifactLocation": {
                "uri": uri,
            }
        }

        if finding["line"] > 0:
            physical["region"] = {
                "startLine": finding["line"],
            }

        return [
            {
                "physicalLocation": physical,
            }
        ]

    except (OSError, ValueError, UnicodeError):
        return []


def make_sarif(scanner):
    rules = []

    for rule_id, definition in scanner.definitions.items():
        rules.append({
            "id": rule_id,
            "shortDescription": {
                "text": definition["description"],
            },
            "defaultConfiguration": {
                "level": SARIF_LEVEL[definition["severity"]],
            },
        })

    results = []

    for finding in scanner.findings:
        message = (
            f"{finding['message']} | "
            f"{finding['package_or_script']} | "
            f"{finding['field']} | "
            f"{finding['evidence']}"
        )

        results.append({
            "ruleId": finding["rule_id"],
            "level": SARIF_LEVEL[finding["severity"]],
            "message": {
                "text": message,
            },
            "locations": sarif_locations(finding),
        })

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": VERSION,
                        "rules": rules,
                    },
                },
                "results": results,
            },
        ],
    }


def write_sarif(destination, scanner):
    if destination.is_symlink():
        raise ValueError("SARIF 输出路径不能是符号链接")

    if destination.resolve() in scanner.protected:
        raise ValueError("SARIF 输出路径不能覆盖扫描输入或规则文件")

    if destination.exists() and not destination.is_file():
        raise ValueError("SARIF 输出路径不是普通文件")

    payload = json.dumps(
        make_sarif(scanner),
        ensure_ascii=True,
        indent=2,
        allow_nan=False,
    )

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".preflight-",
        suffix=".tmp",
        dir=str(destination.parent),
    )

    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.write("\n")

        os.replace(temporary_name, destination)

    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass


def print_human(report):
    print(
        f"{TOOL_NAME} {VERSION} | "
        f"{report['command']} | OFFLINE"
    )

    if "registry" in report:
        print(report["registry"]["status"])

    if report["command"] == "scan-mcp":
        for card in report["cards"]:
            print(
                f"\n[{card['severity'].upper()}] "
                f"{safe(card['target_file'], 320)} "
                f"| tool={card['tool']} "
                f"| index={card['index']}"
            )

            if not card["hits"]:
                print("  未命中规则")

            for hit in card["hits"]:
                print(
                    f"  [{hit['severity'].upper()}] "
                    f"{hit['rule_id']} | {hit['field']}"
                )
                print(f"    {hit['message']}")
                print(f"    evidence: {hit['evidence']}")

    else:
        for finding in report["findings"]:
            location = safe(finding["target_file"], 320)

            if finding["line"] > 0:
                location += f":{finding['line']}"

            print(
                f"\n[{finding['severity'].upper()}] "
                f"{finding['rule_id']} | {location}"
            )
            print(
                f"  {finding['ecosystem']} | "
                f"{finding['package_or_script']} | "
                f"{finding['field']}"
            )
            print(f"  {finding['message']}")
            print(f"  evidence: {finding['evidence']}")

    if not report["findings"]:
        print("\n未发现规则命中。")

    summary = report["summary"]

    print(
        f"\n风险={report['risk'].upper()} "
        f"文件={report['files_scanned']} "
        f"high={summary['high']} "
        f"medium={summary['medium']} "
        f"low={summary['low']}"
    )

    if "tools_scanned" in report:
        print(f"工具数量={report['tools_scanned']}")

    print(
        f"阈值={report['fail_on']} "
        f"退出码={report['exit_code']} "
        "(0=通过，1=输入或解析错误，2=风险达到阈值)"
    )


class CliParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {safe(message, 500)}\n")


def build_parser():
    parser = CliParser(
        prog="preflight.py",
        description=(
            "preflight-guard：本地、离线、只读的依赖和 MCP 静态预检工具"
        ),
        allow_abbrev=False,
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True,
        title="commands",
      )

    specifications = (
        (
            "scan-deps",
            "扫描 npm 和 pip 依赖声明及 npm 生命周期脚本",
            "file_or_dir",
        ),
        (
            "scan-mcp",
            "扫描 MCP 工具描述、Schema 和权限字段",
            "json_file_or_dir",
        ),
    )

    for command, description, metavar in specifications:
        sub = commands.add_parser(
            command,
            help=description,
            description=description,
            allow_abbrev=False,
        )

        sub.add_argument(
            "path",
            type=Path,
            metavar=metavar,
            help="要扫描的文件或目录",
        )

        sub.add_argument(
            "--json",
            action="store_true",
            help="向 stdout 输出结构化 JSON",
        )

        sub.add_argument(
            "--sarif",
            type=Path,
            metavar="PATH",
            help="将 SARIF 2.1.0 写入指定文件",
        )

        sub.add_argument(
            "--rules",
            type=Path,
            metavar="PATH",
            help="使用指定 JSON 规则配置",
        )

        sub.add_argument(
            "--fail-on",
            choices=("high", "medium", "low", "none"),
            default="high",
            help="阻断阈值，默认 high；none 仅报告",
        )

        if command == "scan-deps":
            sub.add_argument(
                "--online",
                action="store_true",
                help="显示注册表检查占位信息；v0.1 仍然完全离线",
            )

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        scanner = Scanner(args)
        scanner.scan()
        report = scanner.report()

        if args.sarif is not None:
            write_sarif(args.sarif, scanner)

        if args.json:
            print(
                json.dumps(
                    report,
                    ensure_ascii=True,
                    indent=2,
                    allow_nan=False,
                )
            )
        else:
            print_human(report)

        return report["exit_code"]

    except (
        OSError,
        ValueError,
        RuntimeError,
        OverflowError,
        re.error,
    ) as exc:
        print(
            f"{TOOL_NAME}: error: {safe(exc, 500)}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
