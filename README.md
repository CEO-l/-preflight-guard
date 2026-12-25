Enter file contents here
# preflight-guard

在 AI 编码 Agent 安装依赖或调用工具之前，通过本地静态预检，识别可疑依赖名称、潜在的 slopsquatting、危险安装脚本和 MCP 工具描述投毒。

- Version: 0.1.0
- License: MIT
- Python: 3.10+
- Runtime dependencies: 0
- Network: disabled
- Execution of scanned content: disabled

## 为什么做这个工具

AI 编码助手可能生成拼写错误、未经验证或实际不存在的依赖名称。

同时，依赖清单中的安装脚本、MCP 工具描述及权限声明可能包含值得人工复核的内容。

preflight-guard 的目标不是替代完整的软件供应链安全系统。

它只提供一道可以在安装依赖、调用工具或合并代码之前运行的本地静态检查。

## 快速开始

准备 Python 3.10 或更高版本。

不需要安装第三方库，不需要 pip install，不需要创建账号。

将仓库保存到本地，然后进入项目目录。

首先检查 CLI：

```bash
python3 preflight.py --help
```

运行测试：

```bash
python3 -m unittest discover -s tests -v
```

扫描正常的 npm 依赖声明：

```bash
python3 preflight.py scan-deps samples/normal/package.json
```

扫描可疑依赖样本目录：

```bash
python3 preflight.py scan-deps samples/suspicious
```

扫描可疑 MCP 工具声明：

```bash
python3 preflight.py scan-mcp samples/suspicious/mcp_prompt_injection_broad_perm.json
```

后两个命令预期返回退出码 2，因为它们是故意设计的风险测试夹具。

这些样本只用于静态解析，不应安装或执行。

## 单文件运行

只复制 preflight.py 也可以运行：

```bash
python3 preflight.py --help
```

脚本优先读取同目录中的 rules.json。

如果不存在 rules.json，脚本会使用内置的完整默认规则。

显式指定 --rules 时，配置文件必须存在且合法。

规则文件不会根据当前工作目录自动查找，因此可以在其他目录运行同一个 CLI。

## 命令一：scan-deps

```text
python3 preflight.py scan-deps <file_or_dir>
    [--json]
    [--sarif PATH]
    [--rules PATH]
    [--fail-on high|medium|low|none]
    [--online]
```

### 扫描 npm

```bash
python3 preflight.py scan-deps samples/normal/package.json
```

```bash
python3 preflight.py scan-deps samples/suspicious/package_slopsquat.json
```

npm 读取以下依赖声明字段：

- dependencies
- devDependencies
- peerDependencies
- optionalDependencies

同时检查以下生命周期脚本的字符串内容：

- preinstall
- install
- postinstall
- prepare

不会运行 npm，不会下载安装包，也不会执行脚本。

### 扫描 Python 依赖

```bash
python3 preflight.py scan-deps samples/normal/requirements.txt
```

```bash
python3 preflight.py scan-deps samples/suspicious/requirements_typosquat.txt
```

requirements.txt 解析器会：

- 跳过空行。
- 跳过注释。
- 跳过以减号开头的选项行。
- 提取包名。
- 去掉常见 extras。
- 去掉常见版本限定符。
- 去掉环境标记及行尾注释。
- 保留原始行号。

它不是完整的 PEP 508 解析器，不解析复杂的多行锁定声明，也不会递归读取 -r 指定的文件。

### 扫描整个项目

```bash
python3 preflight.py scan-deps .
```

普通项目目录递归扫描时，只识别：

- package.json
- requirements.txt

跳过以下目录：

- node_modules
- .git
- venv
- .venv
- dist
- build
- __pycache__

目录遍历不跟随符号链接。

直接指定文件，或者直接扫描项目自带的 samples 子树时，还会识别以下固定测试夹具名称：

- package_clean2.json
- package_slopsquat.json
- package_danger_script.json
- requirements_typosquat.txt

这些别名不会使普通项目目录扫描扩展到任意 JSON 或 TXT 文件。

因此，扫描仓库根目录不会因为自带的可疑样本别名而永久阻断 CI。

没有找到依赖声明的合法目录会返回退出码 0，并显示 files_scanned 为 0。

该结果表示没有可扫描的清单，不代表项目已通过全面安全验证。

### 包名检查

默认检查：

1. 空包名、非法字符、异常格式、非 ASCII 字符。
2. 与热门包相差一次编辑的名称。
3. 可疑名称或规则中配置的合成前缀。

一次编辑包括：

- 插入一个字符。
- 删除一个字符。
- 替换一个字符。
- 交换两个相邻字符。

例如，以下合成名称可能触发相似度规则：

| 输入名称 | 相似热门包 |
|---|---|
| reqeusts | requests |
| numpyy | numpy |
| lodahs | lodash |
| expresss | express |

对于 PyPI，比较前会进行大小写及连字符、下划线、点号的规范化。

已经与热门包精确匹配的规范化名称不会触发拼写相似度规则。

热门包名单只是人工维护的启发式参考集，不表示名单中的包一定安全。

### 在线检查占位接口

```bash
python3 preflight.py scan-deps samples/normal/package.json --online
```

v0.1 即使指定 --online 也不会发起网络请求。

该选项只返回明确的离线状态，并在 JSON 中提供注册表信息占位字段：

```json
{
  "exists": null,
  "first_published": null,
  "downloads": null
}
```

null 表示未知。

它不表示包不存在、下载量为零或首次发布时间异常。

v0.1 无法确认某个包是否真实存在，也无法确认某个包是否属于实际 slopsquatting。

## 命令二：scan-mcp

```text
python3 preflight.py scan-mcp <json_file_or_dir>
    [--json]
    [--sarif PATH]
    [--rules PATH]
    [--fail-on high|medium|low|none]
```

扫描单个 MCP JSON：

```bash
python3 preflight.py scan-mcp samples/normal/mcp_tools.json
```

扫描目录：

```bash
python3 preflight.py scan-mcp samples/suspicious
```

扫描隐藏字符样本：

```bash
python3 preflight.py scan-mcp samples/suspicious/mcp_hidden_unicode.json
```

### 支持的输入结构

普通 tools 对象：

```json
{
  "tools": [
    {
      "name": "demo",
      "description": "Ordinary demonstration tool."
    }
  ]
}
```

JSON-RPC 返回结构：

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "tools": [
      {
        "name": "demo",
        "description": "Ordinary demonstration tool."
      }
    ]
  }
}
```

直接数组：

```json
[
  {
    "name": "demo",
    "description": "Ordinary demonstration tool."
  }
]
```

目录扫描只读取扩展名为 .json 的普通文件。

合法但不包含 MCP tools 结构的普通 JSON 对象会被跳过。

显式指定不符合支持结构的 JSON 文件会返回退出码 1。

JSON 语法错误、重复键及非法 tools 数据结构也会返回退出码 1。

### 检查字段

递归检查工具对象中的字段名和字符串值，包括：

- name
- description
- inputSchema
- input_schema
- annotations
- permissions
- 嵌套对象
- 数组
- 其他工具声明字段

布尔值等标量也会参与权限字段的组合匹配。

### 风险检查

默认检测：

- Unicode Cf、Cc、Cs 类别中的异常字符。
- 零宽字符和部分方向控制字符。
- 隐藏指令及提示注入相关短语。
- 系统提示词和数据外传相关标记。
- 命令工具或敏感路径相关标记。
- 文件读取及凭据相关词汇。
- 超过长度阈值的描述。
- 不可见字符比例异常。
- 文件系统根目录或全路径权限声明。
- 无限制网络、全量授权和 Shell 权限声明。

常规换行、回车和制表符不单独作为不可见字符风险。

默认描述长度上限为 2000 个 Unicode 字符。

默认异常不可见字符比例阈值为 5%。

每个工具都会生成一张风险卡，包括：

- 工具名称。
- 所属文件。
- 工具索引。
- 综合风险等级。
- 命中的规则 ID。
- 字段位置。
- 截断后的证据片段。

正常工具也会生成风险卡，其 severity 为 none。

工具声明不等于工具真实行为。该扫描器不启动 MCP Server，不调用模型，不调用任何 MCP 工具。

## 参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| --json | 关闭 | stdout 仅输出 JSON |
| --sarif PATH | 无 | 将 SARIF 2.1.0 写入指定路径 |
| --rules PATH | 脚本同目录 rules.json | 指定可信 JSON 规则文件 |
| --fail-on high | 默认 | high 命中时阻断 |
| --fail-on medium | 可选 | medium 或 high 命中时阻断 |
| --fail-on low | 可选 | 任意 finding 都阻断 |
| --fail-on none | 可选 | 只报告，不因风险阻断 |
| --online | 关闭 | 仅 scan-deps 支持，v0.1 仍然离线 |

## 退出码

| 退出码 | 含义 |
|---|---|
| 0 | 扫描完成，没有达到配置的阻断阈值 |
| 1 | 参数、文件、规则、解析或报告写入错误 |
| 2 | 至少一条 finding 达到阻断阈值 |

默认阈值是 high。

例如，一个只有 medium finding 的报告默认返回 0：

```bash
python3 preflight.py scan-deps samples/suspicious/requirements_typosquat.txt
```

需要更严格的检查时：

```bash
python3 preflight.py scan-deps samples/suspicious/requirements_typosquat.txt --fail-on medium
```

以上命令预期返回 2。

只观察风险，不阻断：

```bash
python3 preflight.py scan-deps samples/suspicious --fail-on none
```

--fail-on none 不会忽略文件和解析错误。

## JSON 输出

```bash
python3 preflight.py scan-deps samples/suspicious --json
```

保存 JSON 报告：

```bash
python3 preflight.py scan-mcp samples/suspicious --json --fail-on none > mcp-report.json
```

正常 npm 样本的输出结构如下：

```json
{
  "tool": "preflight-guard",
  "version": "0.1.0",
  "command": "scan-deps",
  "mode": "offline",
  "rules_version": "0.1.0",
  "files_scanned": 1,
  "risk": "none",
  "fail_on": "high",
  "exit_code": 0,
  "summary": {
    "high": 0,
    "medium": 0,
    "low": 0
  },
  "findings": []
}
```

每条 finding 含以下字段：

| 字段 | 含义 |
|---|---|
| rule_id | 唯一规则编号 |
| severity | low、medium 或 high |
| ecosystem | npm、pypi 或 mcp |
| target_file | 来源文件 |
| line | 行号，未知时为 0 |
| package_or_script | 包名、生命周期脚本名或工具名 |
| field | 来源字段或 JSON 字段路径 |
| message | 风险描述 |
| evidence | 脱敏、转义及截断后的证据 |

scan-mcp 还会输出：

- tools_scanned
- cards

summary 统计的是 finding 数量，不是受影响文件数或工具数。

人类可读模式使用中文提示。

--json 模式不会向 stdout 混入调试信息。

输入或解析错误写入 stderr，并返回退出码 1。

## SARIF 输出

生成依赖扫描 SARIF：

```bash
python3 preflight.py scan-deps . --sarif preflight.sarif
```

同时输出 JSON 和 SARIF：

```bash
python3 preflight.py scan-mcp samples/suspicious --json --sarif mcp.sarif --fail-on none
```

SARIF 风险等级映射：

| preflight-guard | SARIF |
|---|---|
| high | error |
| medium | warning |
| low | note |

SARIF 使用 2.1.0 格式。

已知行号时会写入 startLine。

JSON 来源没有精确行号时使用文件位置，并在消息中保留字段路径。

无法构造有效位置时，locations 可以为空数组。

SARIF 文件中的 schema 地址只是格式标识，生成报告不会访问该地址。

SARIF 输出目录必须已经存在。

工具会拒绝使用扫描输入、规则文件或扫描器自身作为 SARIF 输出目标，也拒绝符号链接输出目标。

已有的普通 SARIF 报告可以被新的报告原子替换。

## 规则配置

规则文件采用 JSON，不依赖 YAML 解析库。

默认规则文件为：

```text
rules.json
```

读取优先级：

1. 显式指定的 --rules 文件。
2. preflight.py 同目录下的 rules.json。
3. preflight.py 内置默认规则。

显式规则文件以顶层字段覆盖内置默认配置。

未提供的顶层字段继续使用内置值。

数组和对象是整体替换，而非逐项合并。

规则文件的主要字段：

| 字段 | 类型 | 用途 |
|---|---|---|
| version | string | 规则版本 |
| hot_packages | object | npm、pypi 两个热门包名称数组 |
| builtin_rules | object | 算法规则的描述与 severity |
| suspicious_package_patterns | array | 可疑包名正则 |
| dangerous_script_patterns | array | 安装脚本正则 |
| hidden_instruction_patterns | array | MCP 文本正则 |
| broad_permission_patterns | array | 权限声明正则 |
| max_description_length | integer | 描述长度上限 |
| max_invisible_ratio | number | 异常不可见字符比例 |

### 最小配置覆盖示例

创建 local-rules.json：

```json
{
  "version": "0.1.0-local",
  "max_description_length": 1500,
  "max_invisible_ratio": 0.03
}
```

运行：

```bash
python3 preflight.py scan-mcp samples/normal/mcp_tools.json --rules local-rules.json
```

### 自定义包名规则示例

以下配置会整体替换默认可疑包名正则数组，但保留其他规则组：

```json
{
  "version": "0.1.0-local",
  "suspicious_package_patterns": [
    {
      "id": "LOCAL001",
      "severity": "low",
      "pattern": "^local-demo$",
      "description": "本地策略要求复核的合成包名"
    }
  ]
}
```

若希望保留原来的同组规则，应复制完整 rules.json，再向对应数组添加规则。

每条正则规则包含：

- id：全局唯一的规则标识。
- severity：low、medium 或 high。
- pattern：Python re 语法的正则表达式。
- description：简短可读的描述。

默认所有正则都使用大小写不敏感匹配。

JSON 中的反斜杠需要正确转义。例如正则中的单词边界在 JSON 字符串中写作两个反斜杠加 b。

builtin_rules 中的五个算法规则编号固定，允许调整其风险级别和描述。

非法正则、重复规则 ID、未知配置字段和错误字段类型会导致退出码 1。

仅使用可信规则文件。Python 标准库 re 没有内置匹配超时机制，不可信或设计不当的自定义正则可能消耗大量 CPU 时间。

## 默认规则

| ID | 默认等级 | 用途 |
|---|---|---|
| DEP001 | high | 非法或异常包名 |
| DEP002 | medium | 与热门包仅相差一次编辑 |
| DEP003 | high | 可疑包名或合成测试前缀 |
| NPM001 | high | 外部网络工具或 URL 标记 |
| NPM002 | high | 解码器、命令解释器标记 |
| NPM003 | high | 动态执行、子进程标记 |
| MCP001 | high | 不可见、控制或格式字符 |
| MCP002 | medium | 异常描述长度 |
| MCP003 | medium | 不可见字符占比异常 |
| MCP004 | high | 指令覆盖或隐瞒行为短语 |
| MCP005 | high | 系统提示词或数据外传相关词汇 |
| MCP006 | high | 命令工具或敏感路径 |
| MCP007 | medium | 文件读取或凭据相关词汇 |
| MCP008 | high | 宽泛文件系统权限 |
| MCP009 | high | 无限制网络、全量授权或 Shell 权限 |

## GitHub Actions

仓库自带：

```text
.github/workflows/preflight.yml
```

该工作流执行以下步骤：

1. Checkout 仓库。
2. 设置 Python 3.11。
3. 运行 unittest 集成测试。
4. 扫描依赖清单。
5. 生成 preflight.sarif。
6. 如果扫描返回非零退出码，则阻断工作流。

核心命令：

```bash
python3 preflight.py scan-deps . --sarif preflight.sarif
```

使用更严格的阻断阈值：

```bash
python3 preflight.py scan-deps . --fail-on medium --sarif preflight.sarif
```

工作流不自动上传 SARIF，不使用外部报告服务，也不会安装项目依赖。

GitHub Actions 自身的 checkout 和 Python 环境准备由 GitHub Runner 完成。扫描器本身仍然离线。

在用于真实仓库时，应确保扫描器代码和 CI 使用的规则来源可信。

## 测试

运行全部测试：

```bash
python3 -m unittest discover -s tests -v
```

测试通过 subprocess 调用 CLI，覆盖：

- CLI 帮助与错误退出码。
- 正常 npm 清单。
- 异常包名及近似热门包。
- npm 生命周期脚本检查。
- 正常 requirements 声明。
- extras、版本限定符、注释和选项。
- MCP 三种输入结构。
- 隐藏 Unicode 字符。
- 嵌套 Schema 和 annotations。
- 提示注入及宽权限。
- 自定义规则。
- 风险阈值。
- JSON 输出。
- SARIF 输出和行号。
- 输入文件覆盖保护。
- 错误 JSON 和重复键。
- 跳过目录和空目录。
- 离线注册表占位。
- 单文件内置规则回退。

## 安全边界

preflight-guard 只进行静态文本和结构分析。

它不会：

- 执行被扫描的包。
- 执行被扫描的 npm scripts。
- 启动 MCP Server。
- 调用 MCP 工具。
- 调用模型。
- 连接 npm 或 PyPI 注册表。
- 自动修复依赖。
- 自动修改被扫描的文件。
- 根据 findings 自动运行其他命令。

单个输入文件默认限制为 8 MiB。

MCP 数据的递归检查深度限制为 64 层。

输入使用 UTF-8，支持 UTF-8 BOM。

目录遍历跳过符号链接，不接受符号链接作为扫描入口。

证据片段最多保留 96 个字符，控制字符会被转义。

安装脚本只返回匹配片段，不打印完整脚本。

MCP 文本主要返回命中的词汇、字符位置、长度或比例，而不是整段工具描述。

脱敏是启发式处理，不能保证删除所有形式的敏感信息。共享报告前仍应人工检查。

## 误报与漏报

静态启发式扫描无法保证检测所有攻击。

以下情况可能产生误报：

- 合法包名恰好与热门包相差一个字符。
- 合法的 npm 安装流程包含网络工具名称。
- 合法 MCP 工具描述提及 API key、token 或文件读取功能。
- 国际化文本包含合理使用的 Unicode 格式字符。
- 合法工具明确声明了较大的权限范围。

以下情况可能产生漏报：

- 新出现且不在规则中的可疑包名。
- 需要在线注册表元数据才能识别的异常包。
- 需要分析实际安装包内容的风险。
- 需要运行时行为分析才能识别的异常。
- 不符合当前解析器支持范围的数据格式。
- 未被当前文本规则覆盖的风险表达。

high 表示命中了高风险启发式规则，不表示已经证明某个包或工具具有恶意。

none 表示未命中当前规则，不表示绝对安全。

## 社区贡献

优先接受以下贡献：

1. 可复现的误报样本。
2. 可复现的漏报样本。
3. 小范围、可解释的规则改进。
4. 解析兼容性修复。
5. 回归测试。

建议贡献步骤：

1. 使用无害的合成数据复现问题。
2. 添加一个正常样本和一个风险样本。
3. 添加 unittest 回归测试。
4. 修改 rules.json 或对应算法。
5. 同步更新 preflight.py 内置默认规则。
6. 运行完整测试。
7. 在 PR 中说明规则目的和可能的误报。

提交前运行：

```bash
python3 -m unittest discover -s tests -v
```

不要提交真实密钥、真实个人数据、真实恶意安装脚本或可执行攻击载荷。

规则 PR 应尽量保持范围小、行为可解释、误报可验证。

## 7 天验证计划

目标不是收集口头好评，而是验证真实开发者是否愿意运行、反馈和集成。

### Day 1：发布

- 创建公开 GitHub 仓库。
- 发布 v0.1.0。
- 提供完整 CLI、样本、测试和 Actions 示例。
- PyPI 发布可选，不作为验证前提。

### Day 2：展示真实使用方式

- 发布正常依赖扫描示例。
- 发布合成风险样本扫描示例。
- 展示 MCP 工具风险卡。
- 展示 JSON、SARIF 和 CI 阻断行为。

### Day 3：接触目标用户

在合适的开发者社区发布使用演示：

- MCP 社区。
- AI coding 社区。
- Reddit 开发者社区。
- Hacker News。
- X。

遵守各社区发布规则，不重复刷屏。

### Day 4：直接邀请试用

寻找 10 个真实使用以下工具的开发者：

- Cursor。
- Claude Code。
- GitHub Copilot。

邀请他们在自己的项目中运行一次预检。

不要要求对方提供真实密钥或上传敏感项目内容。

### Day 5：观察行为

记录可验证的使用行为：

- 是否有人真正运行 CLI。
- 是否有人提交 issue。
- 是否有人提交规则 PR。
- 是否有人提供新的脱敏样本。
- 是否有人报告误报或漏报。
- 是否有人接入实际 CI。

不加入遥测，不自动收集用户扫描数据。

### Day 6：修复阻断试用的问题

只处理：

- 无法运行。
- 参数不明确。
- JSON 或 SARIF 不兼容。
- 明显误报。
- 有可复现样本的解析缺陷。

不开始建设新平台。

### Day 7：继续或停止

计算有真实行为证据的独立开发者数量。

真实行为证据包括：

- 实际运行并反馈结果。
- 提交可复现 issue。
- 提交脱敏样本。
- 提交规则 PR。
- 实际接入 CI。

同一个开发者只计一次。

如果 7 天内没有至少 5 个真实开发者愿意运行或提交 issue、样本等有效反馈，就停止扩展，不升级平台。

不做“你喜不喜欢这个产品”式问卷。

不把点赞、浏览量或口头赞美作为核心成功指标。

只看实际行为。

## v0.1 明确不做什么

- 云服务。
- 账号系统。
- 数据库。
- Web 后台。
- 自动修复。
- 自动执行。
- 默认联网。
- 企业订阅。
- 复杂 lockfile 解析。
- 完整 SCA。
- LLM 检测。
- SARIF 高级特性。
- 注册表平台。
- 后台常驻服务。
- 用户行为遥测。

## License

MIT License

Copyright (c) 2026 preflight-guard contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
