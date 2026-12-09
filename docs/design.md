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

但 handle 区间不能吞掉值外面的引号：文本里值被 `\"…\"` 这类转义引号包住时（shell 命令回显、日志），外层引号和转义它的反斜杠是语法，留在区间之外，区间末尾也不留落单的反斜杠；值自身内部的转义（例如编码后的字符串里确实有引号）仍按上面的整段原始标量规则一起 mask。

占位符约定：值整体是 `<UPPER_SNAKE_CASE>`（如 `<API_KEY>`）或纯变量引用（`${VAR}`、`{{ var }}`）时，各层都不 mask。简单 shell 展开中的变量名、数字下标和运算符不是统计候选；`${VAR:-x}`、`${VAR:=x}` 的默认值 `x` 仍会单独评分，敏感字段直接遮住默认值。完整支持的语法限于单行、不嵌套的简单展开；含转义的结构化字符串仍按源文本偏移映射和回退规则处理。

结构化 value 中敏感字段的值是数字时同样 mask，换成 handle 字符串，vault 存它的十进制写法。布尔类型的叶子不 mask（文本里的 `true` 若恰好等于已知凭据，仍会被已知值传播遮住）。Host 会按工具的输出 schema 校验替换后的 value，数字换成字符串会校验失败，所以需要替换 value 时（PTC 内层调用、下游插件替换了 value）扣留整个结果，只返回“输出被扣留”的说明；默认原生路径只替换渲染文本，不受影响。

解码后的语义值（JSON `\u` 转义、YAML 转义或折叠、带引号赋值的右侧内容）符合已知值传播条件时，在当前会话内记录；结构化叶子上解码后命中的格式规则先独立按半开区间（`mapSubOffset(start)..mapSubOffset(end)`）投影，再对未覆盖部分走统计检测；vault 只保存供逐字还原的原始源文本。

### ① 统计检测（主检测器）

负责无前缀、无字段名的随机值，这是用户最关心的场景。

- 特征：tokenizer 用 `cl100k_base`（js-tiktoken），候选须达到 `minLength`（默认 `12`）。把候选按非字母数字字符切出各字母数字段（标点本身不参与计算），一个段在“纯数字且不超过 4 位”或 `段长 / min(tokens(段), tokens(' ' + 段)) >= maxCharsPerToken`（默认 `2.5`）时算“像词（wordy）”。当像词段的字符占比 `wordyShare <= maxWordyShare`（默认 `0.1`），**或** 相邻非像词段仅隔单个 `-` / `_` 合并（分隔符计入长度）后的最长非像词段长度 `>= minLength` 时，判为随机串。`.`、`:`、`/`、`@`、`#` 等其余分隔符不合并。这样 `gpt-6-luna`（`wordyShare = 0.125`）、`r7525-node3`（`0.5`）、`gemini-4-hydrogen`（`1.0`）、`llab3-strata`（`0.545`）等由词段构成的标识不会误报，同时带 `-`/`_` 的 `base64url` 密钥或“词前缀 + 长随机尾”（≥ 12 位）仍能稳定命中，无需原来的 `+8` 分隔符门槛。
- 形状与切段约束：
  - 候选含空白时不评分，但引号内部按普通文本再扫描：统计候选是一整段紧凑值，含空格说明这一段跨了多个词（模型名、日志短语），不整串评分；含空格或制表符的单行引号串（如 `ps aux`、shell history、CI 日志里的 `bash -c "export P=\"...\"; run"`、`ssh host "curl ..."`），只要未被单个 skipSpan 整段覆盖，会把引号内部区间按普通非结构化文本递归走同一套扫描逻辑（按空白切词、剥外层引号与转义引号、切 `KEY=value` 赋值右侧，URL 已由前置扫描覆盖并跳过），命中偏移即原文偏移。
  - 结构切段只在确有结构语法时触发：未解析文本及赋值右侧须包含成对引号、键值语法（引号配冒号/逗号、分隔符后接 `key=`、花括号键值）或代码/括号结构；已解析 JSON 里的非敏感字段字符串默认整值检测，只有内嵌成对引号或键值语法时才切段；单独的 `#`、`:`、`,`、括号或反斜杠不再切碎完整值。切段前先检查完整串是否已命中时间/IP/MAC/规则文件的不脱敏格式，切出来的段不继承完整 token 的不脱敏豁免，以免畸形的组合 ID 被切出合法前缀后整串放过。
- v1 不叠加全局 Shannon 熵阈值（会命中路径和标识符）。评测后再看熵能否独立捞回漏例。
- 切候选是关键，比打分更重要：
  - 结构化输出（JSON、YAML、TOML、env、INI）优先解析成键值，对字符串叶子打分；解析失败的残片（破损 JSON、报错回显）按引号、赋值符、空白和外层括号切出值的范围。赋值右侧、引号字面量、裸 token 与结构化叶子统一进入 `collectStatisticalRunHits`，保持 `isAssignmentRhs`（因此赋值右侧对路径豁免的绕过行为不变）。
  - 裸串先取完整的紧凑 token（若以 URL 开头且后接 shell 管道 `|`，在 `|` 前断开使后续管道字段仍可进入检测），不要用 `\w+` 截一段。只在能识别为赋值的位置切第一个 `=`，Base64 尾部的 `=` 和密码中间的 `=` 保留。
  - 完整 URL、普通文件路径、代码标识符不整体打分。URL 的 userinfo 密码、查询参数的值和路径段单独检查；访问日志引号内 `"GET /path?key=value HTTP/1.1"` 形式的请求目标也按同样的路径、查询规则检查，不把普通文件路径当作 HTTP 请求。
  - 可分解为普通英文词的标识符（如 `connectionPoolTimeout`）作为负证据。版本化小写名称和斜杠分隔的路由（含模型路由、子代理路径）按 `-`、`.`、`/` 切分；至少有两个易分词的英文词段或常用缩写，允许短版本号，有非词段时若其达到或满足随机判据仍继续命中。原单独的 `isWordChainIdentifier` 已被按段计算的 `wordyShare` 判据完全覆盖。这也适用于赋值右侧；字段、格式规则和已知值传播不受影响。
  - `data:image/...;base64,` 等明确的媒体载荷整体跳过，不逐片进 vault。
  - 非 ASCII 文本不走这条检测。
- 格式约定：
  - 普通日志和无凭据上下文的 JSON 值中的裸 UUID 不打分；凭据字段、URL 密码与凭据查询参数、代理分享链接和已知值仍照常遮蔽。URL 路径段中的 UUID 仍遮蔽，例如 WebSocket 和订阅路径。
  - 固定格式的 DSH 会话、计划、目标、已知 job kind 的任务、Claude mods 调用及 spill 路径跳过统计评分。观察到的 OpenAI / Anthropic 调用、响应与条目 ID 只有前缀、长度和字符集都匹配才跳过；Responses 的 `call_id|fc_…` 组合、后接 `:ptc:<序号>` 的已知调用 ID 也适用。未识别的 provider 变体、未标记的复合尾段和格式或字段规则命中仍正常检测。
  - 恰好 40 位的纯 hex 跳过（git commit；mask 后模型无法对应 7 位短 hash）。仅 GitHub 的仓库 `blob`、`tree`、`commit` URL 中，紧接路由的短 hex ref 也跳过。
  - 64 位 hex 正常检测（`openssl rand -hex 32` 的产物），但前面紧跟摘要前缀时跳过：`sha256:`、`@sha256:`；npm integrity 形式 `sha512-<base64>` 也跳过。
  - 其他 hash、digest 的 mask 与否不计分（评测中的 don't-care 类）。

### ② 字段规则

负责短密码、低熵 key 和结构性位置。命中字段时直接 mask 完整的非空值，不看长度和统计特征。

- 键名归一化：先拆 camelCase 和大写缩写边界，再把 `-` 和空格换成 `_`，全部小写。例：`accessAuthCode` → `access_auth_code`，`oauthToken` → `oauth_token`。只归一化键名，不动值。
- 通用规则：精确叶子键名名单；全大写环境变量后缀（`_PASSWORD`、`_SECRET`、`_TOKEN`、`_API_KEY` 等，只匹配全大写形式，小写 `*_token` 不按后缀匹配，以免误伤飞书 `page_token` 之类的资源标识）；URL authority 的 userinfo 密码；凭据型查询参数；HTTP 头 `Authorization`、`X-Auth-Token`、`Cookie` 等；与具体命令绑定的 CLI 参数（`curl -k` 不是密码，`-p` 依命令而定）。
- 按软件的专用规则（只用能限定位置的写法，不设脱离路径的全局键名）：字段路径（含结构性位置，例如 Hysteria2 `auth.userpass` 下的值，键是用户名不 mask）、整文件密钥（例如思源 `~/.config/siyuan/cookie.key`、`.erlang.cookie`、cloudflared token 文件；`read` 工具读到这些路径时整段 mask）、环境变量、CLI 参数。
- 反向名单：公钥、ID、`*_FILE`/`--token-file` 等文件路径引用、`key_sha256`/`token_hash` 等摘要、过期时间、scope、飞书资源 token。
- `secret`、`key`、`token`、`auth`、`path`、`id`、`uuid` 不作为全局键名，只在父路径或协议上下文内生效。

- 非结构化文本中，逐行识别 grep/rg 的行号前缀（可带路径和列号，或使用上下文行的连字符分隔符），去掉前缀做字段检测，再把命中区间映射回原文，不推断跨行的字段路径。

### ③ 格式规则

- 复用 gitleaks 默认规则集（固定 commit，由脚本转换为 JS 正则，见 `scripts/`），保留其 secretGroup、关键词和 allowlist 语义；`generic-api-key` 这类依赖熵的通用规则不导入（由①②覆盖）。
- 补充 gitleaks 未覆盖、且有源码或官方文档依据的格式：Cloudflare `cfut_`/`cfat_`/`cfk_`/`cfast_`、cloudflared tunnel token（`eyJhIjoi` 只用于提取候选，必须 base64 解码并验证 `{a,s,t}` 结构后才 mask）、`-----BEGIN ARGO TUNNEL TOKEN-----` 块、Tailscale `privkey:`/`nlpriv:`、GitHub 新版 `ghs_`、思源 `sy-mcp-[ar].`。只有上下文时才成立的格式（Sub2API `sk-`+64hex、Firecrawl `fc-`）限定上下文，不全局扫描。不要凭文档示例写死长度。

### 已知值传播

①②③ 任一层命中的原始值进入 vault。传播按子串匹配，分两种来源：

- 当前会话：本次检测发现的值（含解码后别名）达到 4 字符即可用于同一工具结果和之后的同会话输出。工具本次实际从 handle 还原进参数的值，也会按原文匹配其结果及本会话后续输出，即便值是低熵常见词。根会话和子会话各自记录；会话释放时清除这层状态，已有 handle 仍可还原。
- 全局 vault：读入时只传播至少 8 字符、且按当前统计判据重新判定仍然成立的值：同一份 `statistical` 配置（`wordyShare <= maxWordyShare` 或 `-`/`_` 合并最长非像词段 `>= minLength`）、同一批豁免和负证据（DSH 与 provider 标识、npm 包名、版本化名称、路径、可分解标识、占位符），或者完整命中可靠格式（这条保留 8 字符的短值下限）。统计分支还要求值是一整段紧凑文本：跨引号、括号或分隔符存下来的切片是文本碎片，不是凭据。这样旧版本误判过的普通文本（包名、点分标识、跨词片段）不会永远传播到每个会话；不删除 vault 里的旧条目，恢复 handle 不受影响，会话层语义不变。
- 两种来源都排除占位符、既有 handle 或其前缀、短版本号；用小写词的 BPE 可分词程度识别常见纯字母词；只有实际参数还原才能把这些词加入当前会话。在敏感字段原位被遮蔽并不意味着一定进入传播集合。不从 SOPS 预加载。
- 匹配位置也要跳过新检测已经豁免的上下文（`collectDigestContextSpans` 复用 `collectSkipSpans` 的摘要判据）：`sha256:`、`@sha256:`、`sha512-` 等摘要，以及以十六进制摘要为叶子名的对象路径（附件库 `objects/<2 位 hex>/<64 位 hex>`）。附件对象路径里的十六进制之前被当随机串进 vault 时，按子串匹配会切进 `attachmentId`，Host 下次构造请求即报 `INVALID_ATTACHMENT_REF`。
- 结构化值中只有通过 `attachmentId` 格式校验（`sha256:<64 位 hex>`）的 Host 附件引用里的已验证元数据标量字段（`attachmentId`、`mediaType`、`bytes`、`width`、`height`，以及文件引用的 `name`）在各层检测与已知值传播中受保护；同一对象内的敏感兄弟字段与嵌套子结构照常检测与脱敏。

## 还原

- 原生与 PTC 内层都检查已注册工具的字符串参数，递归进入对象和数组，不改键名。未知的完整 handle 在审批和 guard 前拒绝；不猜测不完整的 handle。执行器的传输入口 `run_code` 不改源码，也不因脚本里的陌生 handle 拒绝整个程序；实际发出的内层工具调用仍需校验。
- `preserveHandleTools` 配置项列出要保持 handle 原样的工具。默认覆盖压缩 `context_compress`（包括查找边界用的 `range.text` 和替换 `summary`）、委派与转发 `subagent`、`subagent_fork`、`send_message`、`workflow`、`ralph`，以及 `team_task_create`、`team_task_update`、`todo_write`、`create_goal`、`update_goal`、`schedule_create`、`schedule_edit`、`exit_plan_mode`、`ask_user_question`。这些工具会把用户或模型可见文本交给现有或将来的会话；不用依赖接收方再次检测。
- 其余工具在执行体中用还原副本；审批、guard、执行上下文和调用日志仍保留 handle。`bash.command` 要求每个还原值只包含 `A–Z a–z 0–9 . _ ~ + / = - @ : , %`（在普通未加引号的 bash 单词内不触发展开或语法；`@` 只在 `$@`、`${@}` 里有意义，`:`、`,`、`%` 只在扩展语法内部才有意义），这样 `user@host`、带端口的 URL 可以直接进命令；引号、`$`、`` ` ``、`;`、`|`、`&`、glob、空白等仍拒绝；`edit.new_string` 只能使用 `edit.old_string` 中已有的 handle，次数不能增加。拒绝原因不含原值。
- `tools/post-execute` 把此次实际传给工具执行体的原值作为精确回显证据，覆盖原生及 PTC 内层的成功、失败结果。即使进程刚重启、会话层为空，也能根据本次还原值遮蔽回显。`session/disposed` 清理本会话的内存传播状态，不删除持久 vault。

## 系统提示词

插件向系统提示词贡献一段固定说明，告诉模型 handle 的形状、怎么使用 handle，以及不要尝试恢复被 redact 的值。这只能降低风险，模型仍可能绕过，但必须提示。插件关闭时不注入。文本如下（英文，面向模型）：

```text
# Credential redaction

Tool output and agent messages pass through a credential redactor before you see them. Values that look like credentials are replaced with handles of the form `[::redaction__<hex id>]`. The same value always gets the same handle, so two identical handles refer to the same value.

- Use a handle wherever you need its value. Tools that use credentials for local execution restore complete handles in their string arguments immediately before execution. Tools that save or pass on model-visible text, such as context compression, delegation, messaging, and scheduling, keep handles as written. In run_code, only actual inner tool arguments are checked and restored where applicable; the program source is not rewritten. Copy the whole handle; a truncated or altered handle cannot be restored.
- A registered tool call is rejected if its arguments contain an unknown complete handle. A bash command is also rejected if restoring a handle would insert shell-special characters. Tell the user if that blocks the task.
- Do not try to recover a redacted value. Do not decode, encode, split, reverse, hash, or transform it, and do not print it through another tool or format. If a task needs the plaintext, ask the user.
- Redaction is best-effort and can miss credentials. Do not print whole configuration or credential files; extract only the fields you need (for example with jq), and keep error output from echoing file contents.
- When you write a placeholder for a credential, use `<UPPER_SNAKE_CASE>` (for example `<API_KEY>`) or a variable reference such as `${API_KEY}`; other placeholder text may be redacted.
```

## 接入 DSH（已核对源码的部分）

- 普通工具：`tools/post-execute` 返回 `accept.content` 替换展示内容。插件普通注册，不加 `prepend`，让 spill-policy（`prepend`、先 `await next()`）留在外层，它保存的就是脱敏后的文本。参考 `@deepseek-ai/dsh-spill-policy` 的 `src/index.ts`、`@deepseek-ai/dsh-tools` 的 `src/pipeline.ts`（`postExecute`）。
- post-execute 不能同时替换 value 和 content，也改不了 `error.message`。失败结果命中时用 `block` 返回已脱敏的反馈，同时替换 message。
- PTC：内层程序读 `value`；外层 run_code 的返回值、打印输出、catch 后打印的 `error.message` 都要脱敏。`tools/ptc-dispatch-log` 只影响本地留存副本，不进模型，可以不挂。参考 `@deepseek-ai/dsh-tool-executor-ptc` 的 `src/ptc.ts`。
- 每步 `agent/pre-step` 在下游钩子返回 `enter` 后，只扫描此次待写入的新输入，包括消息文本和通知的 `source.summary`。默认扫描所有来源（包括新加入的来源）；根会话中的 `user` 消息原样保留，除非它的 ID 来自工具的 `additionalContexts`。子会话通过 `session.header.parentSession` 识别，也扫描 `user` 消息：DSH 在 `@deepseek-ai/dsh-subagent/src/manager.ts` 第 406–412 行把本地委派的初始 prompt 标成了 `user`，普通子代理、团队成员委派、workflow 子调用和 Ralph worker 共用这条路径。代理续发消息用 `agent-message`，旧 `team-message` 仍可解码。子会话中直接输入的人类消息也会被扫描。
- `agent-instructions`（指令文件）和 `skill-catalog`（技能清单）按配置输入处理，不扫描，以保留原样。`runtime-context` 也不扫描：AgentLoop 在 `pre-step` 后重新渲染它，该钩子里的修改不会成为最终文本。运行时上下文可以包含当前工作目录等动态信息；不要把凭据放进这些配置或上下文字段。
- `@deepseek-ai/dsh-agent-loop/src/agent.ts` 先把 `enter.messages` 写入日志，再以 `session.deriveMessages()` 构造冻结的模型请求。历史消息不再走 `pre-step`；`deriveMessages()` 在普通追加时只投影新增节点，重复请求复用已入库的脱敏消息。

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

公开语料基准：`node eval/corpus.mjs --corpus <文件清单> [--real-vault] [--hits <jsonl>]` 在真实但无凭据的文本（上游仓库 docs 与 `packages/**/src`、会话快照 JSONL、本仓库 `src` 与 `docs`、技能文档）上整体跑一遍，只报聚合数字：被改写的字符比例、每 100KB 命中数、按规则命中数、按形状（hex64 / hex / uuid / 纯数字 / 其他）拆分；hash 与 UUID 类按中性样本单列，不计入误伤。`--hits` 落盘的记录只有路径、偏移、长度、层和规则 ID，不含原值。`--real-vault` 只读运行实例的 vault（不打印任何值），只统计由已有条目触发的 `known:vault` 命中数，用来衡量全局传播的放大程度。前后对比用 `git worktree add` 拉基线提交，不用 stash。

另用固定种子生成 DSH 运行时负样本（模型和子代理路由、会话和任务 ID、spill、shell 片段）、provider / PTC ID 和普通 UUID 负样本，分别报告误改率。用带随机后缀的版本化字符串检查词段豁免是否降低阳性覆盖，并单独检查 URL 路径和分享链接中的 UUID。小样本用于比较方案和定位失误，不代表线上概率；尤其不能排除恰好由英文词与短版本号构成的无上下文凭据。

## 已知盲区

- 8–11 位短随机密码，既无字段名又无前缀时会漏。
- 像词的前缀后面跟着不到 12 位的随机尾时会漏检：词前缀拉高了整串的 `wordyShare`，而随机尾本身未达 `minLength`（12）（例如评测集 `Version-shaped` 中 6–11 位随机尾的样本仅 12 位尾的 2/24 命中，单独出现的 8–11 位随机串也同属这一盲区）。这是用户确认接受的取舍：这种格式如果在实际使用中常见，应该由对应软件的专用规则（字段路径、格式规则）覆盖，不靠统计检测兜底。
- 含成对引号或键值结构语法的凭据被逐段评分后，短于 12 位的片段会漏（单独出现的 `:`、`#` 等已不再切碎整串凭据）。
- 旧版本存进 vault 的条目若按当前判据不再成立，就不跨会话传播，跨会话场景可能漏；handle 还原和会话层不受影响。
- 长串纯数字（cl100k 把三位数字打成一个 token）。
- Mihomo TUIC 入站 `users` 映射只遮密码值，不遮 UUID 键；入站认证需要 UUID 和密码。出站 `uuid` 是凭据字段，会遮蔽。
- 两个运维仓库都没管理的软件，只靠统计检测。
- 不经过 `tools/post-execute` 的工具结果：其他插件的 `tools/execute` wrapper 抛出的异常、结果规范化失败，会直接成为最终结果（见 `@deepseek-ai/dsh-tools` 的 `pipeline.ts` dispatch）。只有 wrapper 自己把凭据写进错误信息时才会泄露，实际中少见。彻底兜住需要在发往模型的请求上做出站过滤，而 harness 规定循环构造的请求是会话日志的纯函数、禁止改写（`llm/stream` 收到的是 deep-frozen 请求），因此需要 harness 新增接口，暂不处理。
- 只在本地 DSH 请求循环里处理工具结果和新注入消息。外部子代理后端的模型请求、已入库的历史和 `agent/pre-step` 之后重渲染的上下文不经过这个钩子。edit 的 UI diff（`tool/result.meta`）由原始文件内容生成，会话日志和界面里仍可能看到原值。
