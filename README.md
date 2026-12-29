# Codex DeepSeek MCP

通过本地 STDIO 服务，让 Codex 在需要时把代码阅读、批量分析和补丁草拟交给 DeepSeek。ChatGPT 继续规划任务、复核结果和决定是否应用补丁。适用于 Windows 和 Python 3.12。

**默认关闭 · 项目白名单 · 费用预检 · 补丁只在内存中生成**

## 一次委派如何进行

1. 在 Codex 里指定已授权的项目和必要的相对路径。只想估算范围和费用时，使用 `preview`，无须配置 API Key。
2. 服务在本地过滤文件。选目录时先提供文件清单，DeepSeek 在限定的快照中请求必要的代码行。直接点名的小文件可以随首轮请求发送。
3. Flash 返回简短结论和证据。Pro 可以多轮阅读、检索、编辑内存副本并给出统一差异补丁。服务没有执行命令、写项目文件或自动合并的工具。
4. ChatGPT 复核文件与行号，检查补丁，按用户意图决定如何应用及测试。

| MCP 工具 | 作用 | 模型费用 |
| --- | --- | --- |
| `usage` | 授权别名、当日和累计用量、剩余预算 | 本地 |
| `preview` | 文件数量、首轮请求大小及预留金额、缓存命中状态 | 本地 |
| `flash_analyze` | Flash 批量分析，最多 4 轮 | 按需 |
| `pro_task` | Pro 复杂分析或独立编程，最多 8 轮 | 按需 |
| `patch_page` | 分页取回长补丁，复核授权及文件基线 | 本地 |

## 安装

需要 Git、Python 3.12 和 [uv](https://docs.astral.sh/uv/)。以下示例使用 PowerShell，在不存放待分析项目的独立目录中安装。

```powershell
git clone https://github.com/gmailjiyuedan-design/codex-deepseek-mcp.git
Set-Location codex-deepseek-mcp
py -3.12 -m venv --without-pip .venv
uv pip sync --python .\.venv\Scripts\python.exe --only-binary :all: --require-hashes requirements.lock
uv pip check --python .\.venv\Scripts\python.exe
if (-not (Test-Path -LiteralPath policy.toml)) {
    Copy-Item -LiteralPath policy.example.toml -Destination policy.toml
}
```

### 1. 指定可以外发的项目

编辑本地 `policy.toml`。示例模板没有授权任何目录。可在已有的 `[projects]` 后加入下面的项目表，并换成自己的源码路径。

```toml
[projects.demo]
root = 'D:\projects\demo'
exclude = ["clients/", "internal_config.py", "notes/*.md"]
```

选用单独的源码目录，避免授权整个用户目录、安装目录或包含安装目录的父目录。别名可用字母、数字、下划线和横线。开启服务后，所有能访问它的对话都可能指定已授权项目。编辑策略后服务会在下次调用时重新读取。撤销授权时也会清除已有的摘要缓存和补丁编号。

### 2. 配置密钥

在 [DeepSeek 开放平台](https://platform.deepseek.com/api_keys) 申请密钥。打开 **控制面板 → 凭据管理器 → Windows 凭据 → 添加普通凭据**。

| 字段 | 值 |
| --- | --- |
| 地址 | `Codex-DeepSeek-MCP` |
| 用户名 | `DeepSeek` |
| 密码 | 你的 API Key |

请勿将密钥写入代码、TOML、聊天或 Git。Windows 普通凭据属于当前系统用户，同一用户权限下的其他程序也可能读取。需要轮换时更新同名凭据即可。

### 3. 注册并手动开启

把 [codex.example.toml](codex.example.toml) 的服务配置段合并到用户级 `%USERPROFILE%\.codex\config.toml`。将其中三处示例路径替换为实际绝对路径。已有同名服务时请检查原条目，避免重复定义。保留现有模型和登录方式。

初始设置为 `enabled = false`。运行 `codex mcp get deepseek` 可核对注册状态。在 **Codex → 设置 → MCP 服务器 → deepseek** 中开启或关闭，切换后新建对话。若客户端没有刷新，请关闭并重启。不同客户端可能共享同一份配置。[Codex MCP 设置说明](https://learn.chatgpt.com/docs/extend/mcp)

示例为解决首次启动工具清单加载较慢的问题，启用后会等待服务就绪或使用有效的工具目录缓存。若安装目录移动或解释器损坏，启用期间可能影响新会话启动，请先关闭本服务。禁用时不启动该服务。已有会话记录和已提交的外部请求不会随开关撤回。

## 使用示例

先在本地检查一次，不联系 DeepSeek。

> 只用 deepseek 的 usage 和 preview。项目 demo，范围 src/parser.py，任务是定位重复解析原因。告诉我涉及几个文件、首轮预留额和当日剩余额度。不要发起付费请求。

确认范围后再委派。

> 允许将 demo 的 src/parser.py 发给 DeepSeek Flash，找出重复解析的原因并提供行号。请由 ChatGPT 核实关键结论。

> 允许 Pro 在 demo 的 src/parser.py 和 tests/test_parser.py 中拟定修复。只返回待审补丁和测试建议，不应用。

- `project` 为别名，`paths` 接受 1–32 个相对文件或目录。新文件要单独列明，且父目录已存在。`task` 最多 2400 个字符。
- `preview` 的 `mode` 可选 `flash`、`pro`（分析）或 `patch`（编程）。`pro_task` 默认 `patch`，只做分析时使用 `analysis`。
- 分析摘要最长 1500 字符。大于 3600 字符的补丁按页提供，用 `patch_id` 和从 1 起的 `page` 读取，按顺序拼接 `text` 字段。最多暂存 6 份，30 分钟后失效。若文件已变动，请重新检查。项目代码和模型输出都应作为不可信数据处理。
- 同一进程内，完全相同的只读任务可复用最近摘要。默认缓存 300 秒、最多 32 份。修改文件、调整范围或策略会使相应缓存失效。可用 `refresh=true` 强制重新分析，或把 `cache_seconds` 设为 0。补丁任务不复用结果。

## 数据与费用边界

服务只向固定的 [DeepSeek Chat Completions 接口](https://api-docs.deepseek.com/api/create-chat-completion/) 发送请求，不跟随重定向，不使用环境中的 HTTP 代理。没有独立监听端口和后台调度程序。

- 只接受本地磁盘上的受支持 UTF-8 文本。拒绝越界路径、隐藏项、链接和常见凭据文件。检查授权目录内的各级 `.gitignore` 和本地排除配置。敏感检测有误报和漏报的可能。相对路径、任务文本和文件内容都可能包含隐私，使用前应核对范围。
- 快照默认最多 160 个文件、每个 512 KiB、总计 4 MiB。目录扫描会跳过受限项。单列文件合计最多 80000 字节可以随首轮发送。过大的请求会在本地停止。
- 默认预算为每任务 3 元、北京时间每天 10 元。按请求字节、额外开销和最大输出预留，按返回的用量和缓存命中估算费用。`preview` 显示首轮预留，完整多轮任务可能更高。超时或无法确认用量时，保留该笔预算，不自动重试。
- 默认使用 [DeepSeek 高峰时段价格](https://api-docs.deepseek.com/zh-cn/quick_start/pricing/)，如有变化请同步更新本地 `prices`。预算只对本服务生效，实际费用以平台账单为准。ChatGPT 的调度和验收仍会消耗额度。
- 本地 SQLite 账本不保存密钥、提示词、文件名、代码或回答。首个需计费的请求会建立账本。纯本地预检不会创建账本。对话中仍可能记录用户输入和工具返回值。

## 开发与验证

依赖通过哈希锁定。使用 [官方 Python SDK 的 FastMCP](https://py.sdk.modelcontextprotocol.io/v1/) 和 STDIO。测试在临时目录中模拟上游请求和凭据，不需要真实 API Key。测试会用 Git 检查补丁，并在 Windows 测试目录创建临时硬链接及目录联接。

```powershell
& .\.venv\Scripts\python.exe -I -B -X utf8 .\tests\test_mcp.py
```

如需反馈问题，请提交去除敏感信息的错误类型、客户端版本和复现步骤，不要上传项目快照、凭据或本地策略文件。
