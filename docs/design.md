# dsh-secret-redact 设计

## 目标与范围

工具输出进入 LLM context 之前，把凭据替换成可逆 handle，原值只留在本机 vault。

- 防：凭据随工具结果、PTC 输出、报错、后台 job 输出、子代理回传进入模型请求。
- 不防：本机磁盘上的原始副本（bash spill 文件、临时文件）、同机同用户进程、恶意 agent。不改 spill 机制。
- 尽力而为，不承诺 100%。检测器内部出错时扣留本次结果并给出无原文的提示，不中断会话。

两次真实事故都是 agent 把整份配置文件打印进输出：一次是 PowerShell 解析 JSON 失败回显整文件，一次是思源笔记的 conf.json（B2 accessKey/secretKey、api.token、repo.key、cookieKey、AI key）。这些值都不在 SOPS 里，所以不能依赖“已知 secret 清单”。

## Handle 与 vault

- 格式：`[::redaction__<id>]`，`<id>` = HMAC-SHA256(本机密钥, 原值 UTF-8) 的前 16 个 hex 字符。
- 同一原值总是得到同一 handle，模型能判断两处是否相同。vault 中出现 id 碰撞（不同原值同 id）时延长 id，不覆盖。
- vault 与 HMAC 密钥是本机全局的（跨会话共用，便于会话恢复后继续还原），存放在插件自己的目录，文件权限 0600。不做 KMS。
- 扫描时跳过已经是完整 handle 的文本，不递归。
- 不提供返回明文的工具。

## 检测：三层，任一命中即 mask

一个工具结果的所有送往模型的部分（content 各文本块、结构化 value、error.message）作为一个整体处理：先对全部部分做检测（结构化 value 保留键路径，`{auth: {password: x}}` 照样命中字段规则），把所有命中的值放进 vault，再把替换投影到每个部分。这样“先裸露回显、后面才出现字段名”的值，以及只在 value 里有字段名、程序又单独取出该值的情况，都能盖住。命中区间重叠时取并集（已知值的完整区间也参与并集），只替换值本身，不替换字段名或整行。

vault 中保存的是被替换的**原始源文本**（包含输出里的转义和引号写法），保证 `restore(redact(text)) === text`，edit 的 `old_string` 能逐字匹配。结构化文本中，标量含转义或 YAML 折叠、又没有可靠的偏移映射时，不猜偏移，整段原始标量一起 mask。

占位符约定：值整体是 `<UPPER_SNAKE_CASE>`（如 `<API_KEY>`）或纯变量引用（`${VAR}`、`{{ var }}`）时，各层都不 mask。带默认值的引用（`${VAR:-x}`、`${VAR:=x}`）不算占位符，默认值就是变量未设置时的真实口令。系统提示词告诉模型这样写占位符。

结构化 value 中敏感字段的值是数字时同样 mask，换成 handle 字符串，vault 存它的十进制写法。布尔类型的叶子不 mask（文本里的 `true` 若恰好等于已知凭据，仍会被已知值传播遮住）。Host 会按工具的输出 schema 校验替换后的 value，数字换成字符串会校验失败，所以需要替换 value 时（PTC 内层调用、下游插件替换了 value）扣留整个结果，只返回“输出被扣留”的说明；默认原生路径只替换渲染文本，不受影响。

解码后的语义值（JSON `\u` 转义、YAML 转义或折叠、带引号赋值的右侧内容）在本进程内记入只用于传播的已知集合，之后的结果里出现解码形式也会被遮住；vault 仍只存原始源文本，供还原使用。

### ① 统计检测（主检测器）

负责无前缀、无字段名的随机值，这是用户最关心的场景。

- 特征：BPE token efficiency = 字符数 / token 数，tokenizer 用 `cl100k_base`（js-tiktoken）。候选长度 ≥ 12 且 TE ≤ 2.5 判为随机串。参数是起点，用评测集调整，不要当成已校准的值。
- v1 不叠加全局 Shannon 熵阈值（会命中路径和标识符）。评测后再看熵能否独立捞回漏例。
- 切候选是关键，比打分更重要：
  - 结构化输出（JSON、YAML、TOML、env、INI）优先解析成键值，对字符串叶子打分；解析失败的残片（破损 JSON、报错回显）按引号、赋值符、空白和外层括号切出值的范围。
  - 引号或已知字段给出边界时，值内部的 `-_.+/=!:,@` 不再切。裸串先取完整的紧凑 token（可含混合标点），不要用 `\w+` 截一段。只在能识别为赋值的位置切第一个 `=`，Base64 尾部的 `=` 和密码中间的 `=` 保留。
  - 完整 URL、普通文件路径、代码标识符不整体打分。但 URL 的 userinfo 密码、查询参数的值、URL 路径段要单独打分（用户的 WS 路径就是 secret）。
  - 可分解为普通英文词的标识符（如 `connectionPoolTimeout`）作为负证据，但不豁免赋值右侧的值。
  - `data:image/...;base64,` 等明确的媒体载荷整体跳过，不逐片进 vault。
  - 非 ASCII 文本不走这条检测。
- 格式约定：
  - UUID 一律 mask（VMess/VLESS 的 id、TUIC uuid、Hysteria 密码常是 UUID）。
  - 恰好 40 位的纯 hex 跳过（git commit；mask 后模型无法对应 7 位短 hash）。
  - 64 位 hex 正常检测（`openssl rand -hex 32` 的产物），但前面紧跟摘要前缀时跳过：`sha256:`、`@sha256:`；npm integrity 形式 `sha512-<base64>` 也跳过。
  - 其他 hash、digest 的 mask 与否不计分（评测中的 don't-care 类）。

### ② 字段规则

负责短密码、低熵 key 和结构性位置。命中字段时直接 mask 完整的非空值，不看长度和统计特征。

- 键名归一化：先拆 camelCase 和大写缩写边界，再把 `-` 和空格换成 `_`，全部小写。例：`accessAuthCode` → `access_auth_code`，`oauthToken` → `oauth_token`。只归一化键名，不动值。
- 通用规则：精确叶子键名名单；全大写环境变量后缀（`_PASSWORD`、`_SECRET`、`_TOKEN`、`_API_KEY` 等，只匹配全大写形式，小写 `*_token` 不按后缀匹配，以免误伤飞书 `page_token` 之类的资源标识）；URL authority 的 userinfo 密码；凭据型查询参数；HTTP 头 `Authorization`、`X-Auth-Token`、`Cookie` 等；与具体命令绑定的 CLI 参数（`curl -k` 不是密码，`-p` 依命令而定）。
- 按软件的专用规则（只用能限定位置的写法，不设脱离路径的全局键名）：字段路径（含结构性位置，例如 Hysteria2 `auth.userpass` 下的值，键是用户名不 mask）、整文件密钥（例如思源 `~/.config/siyuan/cookie.key`、`.erlang.cookie`、cloudflared token 文件；`read` 工具读到这些路径时整段 mask）、环境变量、CLI 参数。
- 反向名单：公钥、ID、`*_FILE`/`--token-file` 等文件路径引用、`key_sha256`/`token_hash` 等摘要、过期时间、scope、飞书资源 token。
- `secret`、`key`、`token`、`auth`、`path`、`id`、`uuid` 不作为全局键名，只在父路径或协议上下文内生效。

### ③ 格式规则

- 复用 gitleaks 默认规则集（固定 commit，由脚本转换为 JS 正则，见 `scripts/`），保留其 secretGroup、关键词和 allowlist 语义；`generic-api-key` 这类依赖熵的通用规则不导入（由①②覆盖）。
- 补充 gitleaks 未覆盖、且有源码或官方文档依据的格式：Cloudflare `cfut_`/`cfat_`/`cfk_`/`cfast_`、cloudflared tunnel token（`eyJhIjoi` 只用于提取候选，必须 base64 解码并验证 `{a,s,t}` 结构后才 mask）、`-----BEGIN ARGO TUNNEL TOKEN-----` 块、Tailscale `privkey:`/`nlpriv:`、GitHub 新版 `ghs_`、思源 `sy-mcp-[ar].`。只有上下文时才成立的格式（Sub2API `sk-`+64hex、Firecrawl `fc-`）限定上下文，不全局扫描。不要凭文档示例写死长度。

### 已知值传播

某个值被①②③任一层抓到后进入 vault；之后它在任何输出里裸露出现，按子串直接替换。这只是传播，不是独立的检测层。不从 SOPS 预加载。

## 还原

- 只还原完整 handle；截断、拼接、变形的 handle 不猜测。
- bash：在命令里还原完整 handle，原值必须匹配 `^[A-Za-z0-9._~+/=-]+$`，否则拒绝执行本次命令并提示模型改用环境变量等方式。命令中含有 vault 里查不到的 handle 时也拒绝。
- edit：`old_string` 中的 handle 还原；`new_string` 中原样保留的 handle 还原。
- PTC：不替换 JS 源码，只在 `tools.bash` 等子调用的已解析参数中还原。
- 展示、审计、会话日志中的参数一律保持 handle 形式。
- 还原发生在本地执行边界，模型和会话日志都看不到原值。注意 DSH 的工具参数在进入 pipeline 时被 deep-freeze，`tools/pre-execute` 不能改参数，around-dispatch（`tools/execute`）只能替换 signal；还原的接入点需要在实现阶段核实（见下）。

## 系统提示词

插件向系统提示词贡献一段固定说明，告诉模型 handle 的形状、怎么使用 handle，以及不要尝试恢复被 redact 的值。这只能降低风险，模型仍可能绕过，但必须提示。插件关闭时不注入。文本如下（英文，面向模型）：

```text
# Credential redaction

Tool output passes through a credential redactor before you see it. Values that look like credentials are replaced with handles of the form `[::redaction__<hex id>]`. The same value always gets the same handle, so two identical handles refer to the same value.

- Use a handle wherever you need its value. In bash commands and in the edit tool's old_string and new_string, complete handles are replaced with the original value right before execution. Copy the whole handle; a truncated or altered handle cannot be restored.
- A command is rejected when it contains an unknown handle or a value with shell-special characters. Tell the user if that blocks the task.
- Do not try to recover a redacted value. Do not decode, encode, split, reverse, hash, or transform it, and do not print it through another tool or format. If a task needs the plaintext, ask the user.
- Redaction is best-effort and can miss credentials. Do not print whole configuration or credential files; extract only the fields you need (for example with jq), and keep error output from echoing file contents.
- When you write a placeholder for a credential, use `<UPPER_SNAKE_CASE>` (for example `<API_KEY>`) or a variable reference such as `${API_KEY}`; other placeholder text may be redacted.
```

## 接入 DSH（已核对源码的部分）

- 普通工具：`tools/post-execute` 返回 `accept.content` 替换展示内容。插件普通注册，不加 `prepend`，让 spill-policy（`prepend`、先 `await next()`）留在外层，它保存的就是脱敏后的文本。参考 `@deepseek-ai/dsh-spill-policy` 的 `src/index.ts`、`@deepseek-ai/dsh-tools` 的 `src/pipeline.ts`（`postExecute`）。
- post-execute 不能同时替换 value 和 content，也改不了 `error.message`。失败结果命中时用 `block` 返回已脱敏的反馈，同时替换 message。
- PTC：内层程序读 `value`；外层 run_code 的返回值、打印输出、catch 后打印的 `error.message` 都要脱敏。`tools/ptc-dispatch-log` 只影响本地留存副本，不进模型，可以不挂。参考 `@deepseek-ai/dsh-tool-executor-ptc` 的 `src/ptc.ts`。
- 下一次模型请求由 `session.deriveMessages()` 构造；判断内容是否进入模型以它为准。参考 `@deepseek-ai/dsh-agent-loop` 的 `src/agent.ts`、`@deepseek-ai/dsh-tools` 的 `src/batch.ts`。
- 还需逐一验证：后台 job 输出（job_output）、子代理回传的消息、additionalContexts。

## 规则维护

- `rules/redaction-rules.yaml`：通用规则、按软件分组的专用规则（每个软件记录源码链接和版本）、补充格式、反向名单、`no_secrets` 名单（查过且确认无凭据的软件）。
- 发现脚本：从命令行传入的部署仓库目录（例如 `ops`、`lilab-ops`）中提取 ansible role、quadlet/compose `Image=`、systemd `ExecStart`、terraform provider 提取软件清单，与规则文件和 `--evidence` 传入的证据文件对比，只列出新增软件。证据文件记录每个软件出现在哪些部署路径，属于私有部署信息，不放进本仓库。之后由 agent 读该软件源码的配置结构补规则。软件升级时按记录的版本对比配置结构。

## 评测

不申请任何受限数据集。

1. 统计检测：固定种子合成 40 条无前缀阳性（Base64/Base64URL、hex、随机字母数字、含常见标点、纯小写、纯数字；长度 8–11、12–15、16–31、32+；放在普通日志行、无关字段、报错回显中，不带敏感字段名）和 40 段无密输出（源码与长英文词、路径与 URL、编译和命令日志、含媒体或普通标识符的输出）。一半调参，一半冻结。只报两个数：留出阳性被完整盖住的比例；留出负样本被误改的比例。hash/UUID 类中性样本单独标注，不计分。另加代理配置片段（mihomo、Hysteria2、ss-rust、分享链接）和思源 conf.json 结构的阳性样本，值全部合成。
2. 格式规则：使用 gitleaks 每条规则自带的 `tps`/`fps` 样本（`cmd/generate/config/rules/*.go`）。
3. 背景负样本：Loghub 的 2k 日志样本（Linux、OpenSSH、Apache、Hadoop），抽查后使用；下载内容放在 `eval/downloads/`，不入库。
4. 对照：同一数据上跑 gitleaks，看新增捕获和新增误伤。
5. 端到端：8 条任务（2 条 read→edit、2 条 git/ID 操作、2 条 PTC 成功与 catch、1 条后台 job、1 条子代理回传），其中触发一次长 stderr spill 并回读。检查 mock provider 请求里有没有原值、任务结果是否正确。

小数字只用于比较方案和发现失败例，不代表线上概率。

## 已知盲区

- 8–11 位短随机密码，既无字段名又无前缀时会漏。
- 长串纯数字（cl100k 把三位数字打成一个 token）。
- 含空格或引号的密码，没有边界时可能只盖住一部分。
- 两个运维仓库都没管理的软件，只靠统计检测。
- 不经过 `tools/post-execute` 的工具结果：其他插件的 `tools/execute` wrapper 抛出的异常、结果规范化失败，会直接成为最终结果（见 `@deepseek-ai/dsh-tools` 的 `pipeline.ts` dispatch）。只有 wrapper 自己把凭据写进错误信息时才会泄露，实际中少见。彻底兜住需要在发往模型的请求上做出站过滤，而 harness 规定循环构造的请求是会话日志的纯函数、禁止改写（`llm/stream` 收到的是 deep-frozen 请求），因此需要 harness 新增接口，暂不处理。
- 只防进入模型请求。edit 的 UI diff（`tool/result.meta`）由原始文件内容生成，会话日志和界面里可以看到原值，这不在防护范围内。
