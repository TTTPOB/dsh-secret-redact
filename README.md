# dsh-secret-redact

这是一个 DSH 插件，用来阻止凭据进入模型请求。工具输出送到模型之前，看起来像凭据的值会被替换成 handle，形如 `[::redaction__<16 位十六进制>]`。原值保存在本机 vault 里。模型在本地执行工具的字符串参数中写入完整 handle，工具执行时会换回原值。

插件尽力阻止检测到的凭据进入模型请求。会话日志、界面（例如 `edit` 的 diff）和本机磁盘上的 spill 文件仍可能有原值。设计与取舍见 [docs/design.md](docs/design.md)。

## 安装

本版适配 DSH `0.3.0-rc.1` 的工具注册表，并提供 `dsh.bundle`（`cordis.patch.yml`）。作为 profile 组合包安装后会自动插入 `id: secret-redact` 行；需要覆盖配置时在 profile 或 home 的 `cordis.patch.yml` 中按 `id` 替换（不要再写 `- insert:`）：

```yaml
- id: secret-redact
  config:
    rulesPatchPath: /path/to/rules-patch.yaml
```

插件要排在 `base` bundle 以及 `tool-bash`、`tool-fs` 之后。原因有两个：

- `timeout-policy` 和 `session-checkpoint-policy` 必须包在本插件外层。本插件还原 handle 时会跳过内层的 `tools/execute` 链，排在外层的包装不受影响。
- `spill-policy` 必须在本插件之后处理结果，才能把脱敏后的文本写进 spill 文件。

## 配置

所有配置项都可省略。

| 配置项 | 默认值 | 作用 |
| --- | --- | --- |
| `enabled` | `true` | 设为 `false` 时插件什么都不做，也不注入系统提示词。 |
| `vaultDir` | `<DSH home>/plugins/dsh-secret-redact/vault` | 存放 `hmac.key` 和 `vault.jsonl`，文件权限 `0600`。DSH home 依次取 `profileContext.home`、`DSH_HOME`、`~/.dsh`。 |
| `rulesPath` | 包内 `rules/redaction-rules.yaml` | 字段名、软件配置路径、整文件规则、补充格式和不脱敏的格式。 |
| `formatsPath` | 包内 `rules/gitleaks.generated.json` | 从 gitleaks 转换来的凭据格式规则。 |
| `rulesPatchPath` | 不加载补丁 | 增量 YAML 文件。先加载上面两份基线，再合并补丁。 |
| `statistical.minLength` | `12` | 统计检测的最短候选长度，同时用作单个（或经 `-`/`_` 合并后的）非像词段命中的最低长度门槛。 |
| `statistical.maxCharsPerToken` | `2.5` | 单个字母数字段在 `cl100k_base` 下平均每个 token 的字符数达到此值时，该段视为像词（wordy）。 |
| `statistical.maxWordyShare` | `0.1` | 候选中像词字母数字字符占比不超过此值时判为随机串（否则需有相邻 `-`/`_` 合并后的非像词段达到 `minLength`）。 |
| `preserveHandleTools` | 委派、消息、压缩摘要、任务、目标、计划、定时、提问类工具，以及把参数转交其他模型的 `web_search`、OAR 子代理和 Stagehand 工具（完整名单见 `src/plugin/config.ts`） | 这些工具的参数会成为模型可见文本，执行时保留 handle 不还原。设置后整表替换默认名单。 |
| `extraPreserveHandleTools` | `[]` | 追加到 `preserveHandleTools` 的工具名，不替换默认名单。新增会转发参数给模型的工具时用这一项。 |

### 增量更新规则

只增删少量规则时，在插件的 `config` 中设置 `rulesPatchPath`，指向独立的 YAML 文件。`rulesPath` 和 `formatsPath` 仍是整份替换，不会自动继承包内未列出的规则。以下补丁新增一个字段，并为已有的 PQ 私钥格式增加一个预筛选关键词。经典和 PQ age 私钥默认都会脱敏，无需配置补丁：

```yaml
version: 1
generic:
  keys:
    $add: [internal_service_token]
formats:
  - id: age-secret-key-pq
    keywords:
      $add: [age-secret-key-pq]
```

每次都从基线重新合并，不会叠加上一次补丁。省略的字段继承基线，标量覆盖，对象逐字段合并。字符串数组直接给列表表示整体替换，也可用 `$add` 和 `$remove` 增删单项。对象数组按以下标识匹配：

| 数组 | 标识 |
| --- | --- |
| `formats`、`gitleaks`、`software`、`notSecret.formats` | `id` |
| `paths`、`sources` | 分别用 `path`、`url` |
| `cliFlags` | `command` 和可选的 `subcommand` |
| `noSecrets` | `software` |

已有项只需写标识和变化的字段，新增项需提供完整定义，删除项写标识和 `$delete: true`。用 `$replace` 可整体替换对象或数组。`formats` 只修改补充格式，导入规则用 `gitleaks`。改正则时要同步检查 `keywords` 预筛选和 `secretGroup` 捕获组。

启用 DSH HMR 时，插件通过 `hmr.watchConfig()` 监听显式指定的外部文件。保存后等文件写入稳定，插件重新读取并编译；失败时继续使用上一份可用规则，修正后再次保存即可。要撤销全部增量，保存仅含 `version: 1` 的文件，不要删除文件。没有 HMR 的 Host 在启动时加载。热更新不会清除会话已识别的值，也不会使已有 handle 失效。

## 检测方式

一次工具结果的所有部分（文本块、结构化值、错误信息）作为整体检测。任一部分里发现的值，在同一结果的其他部分里也会被遮住。之后的工具结果按两层继续遮：

- **当前会话**：本会话检测到的 4 个字符及以上的值，在本会话后续输出里继续遮住。这一层只存在内存中，Host 重启后清空；子会话与父会话各自独立。
- **本次还原的值**：工具执行时实际还原进参数的原值（4 个字符及以上，`1.2.3` 这类短版本号形状除外），即使是低熵常见词，也会在这次结果和本会话后续输出中遮住，防止命令把它回显出来。
- **所有会话**：vault 里 8 个字符及以上的值，只有在按当前统计判据重新判定仍然像随机串（或完整命中凭据格式）时才继续遮。旧版本误存进 vault 的普通文本（包名、点分标识、跨词片段）不再传播；vault 条目不删除，已有 handle 照样还原。

常见单词、短版本号、占位符和 handle 本身不会被传播，即使它们曾作为字段值被遮过（例如测试文件里的 `password=same` 只遮那一处）。传播按子串匹配，但不会切进摘要（`sha256:`、`@sha256:`、`sha512-`）或内容寻址路径里的十六进制，也不会改写通过校验的附件引用元数据字段。

1. **字段名**：`password`、`token`、`api_key` 等通用字段，以及登记过的软件配置路径、环境变量、命令行参数。只要字段名对上，值多短都遮。值是数字时也遮；布尔类型的值不遮。
2. **已知格式**：gitleaks 规则和补充规则，例如 `ghp_`、`sk-ant-`、JWT、私钥块。
3. **统计检测**：没有字段名也没有前缀的随机串，按非字母数字字符切出各字母数字段并统计“像词”程度（1–4 位纯数字或 `cl100k_base` 字符/token 比达到 `maxCharsPerToken` 算像词）。当像词字符占比 `wordyShare <= maxWordyShare`，或相邻非像词段仅隔单个 `-` / `_` 合并后的最长段达到 `minLength` 时，判为随机串。候选必须是一整段紧凑文本（含空白的不算）；含空格或制表符的引号串不会整段评分，而是把引号内部按普通非结构化文本再扫描一遍（沿用空白切词、剥外层引号与转义引号、`KEY=value` 赋值等规则，不另起切词逻辑），因此命令回显里的嵌套命令与参数也能命中。只有出现成对引号、键值语法或未解析文本的代码/括号结构时才切段（已解析 JSON 字符串默认整值检测，仅内嵌成对引号或键值语法时切段），单独的 `#`、`:`、`,`、括号或反斜杠不切段；切出来的段不继承只适用于完整 token 的不脱敏豁免。
4. **UUID**：单独出现的 UUID 不遮，因为会话 ID、消息 ID 等大量日常标识都是 UUID。VMess、VLESS、TUIC 等协议的 UUID 密钥靠字段规则、分享链接、URL 路径段和访问日志请求行（如 `"GET /sub/<UUID> HTTP/1.1"`）的路径与查询参数识别；同一会话里已知的 UUID 密钥再次单独出现时也会遮住。

以下内容不会被遮：

- 40 位十六进制的 git commit，以及 GitHub `blob`/`tree`/`commit` 链接里的短 SHA
- 由单词和短版本号组成的标识，例如模型名 `gpt-6-luna`、`gpt-6.2-sol`、`r7525-node3`
- 前缀、长度和字符集都对得上的 DSH 标识（会话、消息、bash 任务、webhook、schedule、spill 文件名等），以及 OpenAI、Anthropic 的工具调用、响应和条目 ID（含 PTC 派生 ID）。格式不认识的 ID 照常检测
- `sha256:` 和 `sha512-` 形式的摘要
- 附件对象路径 `objects/<2 位 hex>/<64 位 hex>`，以及通过 `attachmentId` 格式校验（`sha256:<64 hex>`）的 Host 附件引用中的已验证元数据字段（`attachmentId`、`mediaType`、`bytes`、`width`、`height` 及文件引用的 `name`）；同对象内的敏感兄弟字段与子结构照常检测
- npm 包名和 pnpm 版本串
- 由常见英文词段和短数字组成的点分配置键、指标名与连字符标识（如 `config.server.timeout.retry`、`build-cache-warmup-v2`），其像词占比高于 `maxWordyShare` 且不含达到 `minLength` 的非像词段
- 占位符：`<UPPER_SNAKE_CASE>`、`${VAR}`、`{{ var }}`

带默认值的变量引用（如 `${PASS:-默认值}`）中，变量名不遮，默认值照常检测。

文本里的值被 `\"…\"` 这类转义引号包住时（shell 命令回显、日志），只遮引号内部的值：外层引号和转义它的反斜杠留在 handle 之外，值自身内部的转义照常保留。

## 处理位置

- **原生工具结果**：只替换送给模型的文本。如果另一个插件替换了结构化值，就对新值脱敏后交给 Host 重新渲染；检测时原来的值也一起参与，字段名证据不会丢。
- **`read` 结果**：先用文件路径匹配整文件规则，再按完整文件内容解析结构化配置。另一个插件替换了 `read` 的结构化值时同样处理。
- **PTC 内层调用**：替换结构化值，模型代码拿到的就是 handle。敏感字段是数字时，换成 handle 字符串会违反工具的输出 schema，这时扣留整个子调用结果，只告诉模型输出被扣留。
- **失败结果**：错误文本和 `error.message` 一起检测。
- **每步请求前的新消息**：扫描后台任务通知、委派 prompt、代理间消息、工具补充上下文等非用户输入。根会话中的 `user` 消息原样保留，已知来自工具的除外；有父会话的会话也会扫描 `user` 消息，委派的初始消息按 `agent-message` 扫描。指令文件、技能目录和运行时上下文不扫描。已写入会话历史的消息不会每步重扫。
- **检测器自身出错时**：扣留本次输出，不中断会话。

## handle 还原

- 还原注册工具的对象或数组参数中的字符串叶子，不改键名。`preserveHandleTools` 名单内的工具除外：它们的参数会进入模型上下文，因此保留 handle。还原只作用于执行时使用的参数副本，审批、guard 和工具调用日志看到的仍是 handle。
- `edit` 的 `new_string` 只能保留 `old_string` 里已有的 handle，出现次数也不能更多，否则拒绝执行。
- `bash` 中还原的值只能由 `A-Z a-z 0-9 . _ ~ + / = - @ : , %` 组成：这些字符在普通、未加引号的 bash 单词里不触发展开或语法（`@` 只在 `$@`、`${@}` 中有意义），所以 `user@host`、带端口和百分号编码的 URL 可以直接用。含引号、`$`、`` ` ``、`;`、`|`、`&`、重定向、glob 或空白的值仍会被 shell 解释，拒绝执行。
- 未知的完整 handle 会让工具调用在审批前被拒绝，原因不含原值。不完整的 handle 不会还原。
- PTC 对内层工具入参执行同样的规则。`run_code` 的程序源码不改写，也不检查其中的 handle；只检查实际调用的内层工具参数。执行主机重命名该入口时，插件沿 `origin` 识别原定义。

- `invoke_tool` 默认原样转发 handle，内层策略和审批看到的仍是 handle。显式覆盖 `preserveHandleTools` 时请保留该名称。
- PTC 内层凭据还原需要工具分派扩展 `exec.withBodyArguments`。没有该扩展的官方 RC1 仍可执行原生还原和不涉及还原的 PTC 调用；需要还原的 PTC 子调用会明确拒绝，不直接调用可能已撤销的旧定义。

插件会在系统提示词里告诉模型：handle 长什么样、怎么使用、不要尝试还原原值、不要整份打印配置文件、占位符怎么写。

## 已知盲区

完整列表见 [docs/design.md](docs/design.md#已知盲区)。

- 8–11 个字符的短随机密码，没有字段名也没有格式前缀时会漏掉。
- 像词的前缀后面跟着不到 12 位的随机尾时会漏检：词前缀拉高了整串的像词占比，而随机尾本身未达 `minLength`（12）。这是用户确认接受的取舍：这种格式如果在实际使用中常见，应该由对应软件的专用规则（字段路径、格式规则）覆盖，不靠统计检测兜底。
- 被结构语法切碎的凭据：真凭据里若同时嵌有成对引号或键值语法而被逐段评分，段长不足 12 的段会漏掉。
- vault 里旧版本存下的条目，如果按当前判据不再成立，就不再跨会话传播（handle 还原不受影响）。
- 纯数字串会漏掉。`cl100k_base` 会把三位数字合成一个 token，导致纯数字串的统计特征不像随机串。
- 没登记的软件的专用字段，只能靠通用字段名和统计检测。
- 有些工具结果不经过 `tools/post-execute`，例如其他插件的 `tools/execute` 包装抛出的异常。这类结果不会被检测。
- 随 Bundle 交付，冷更新；重启替换插件实例时，磁盘 vault 中的 handle 映射与还原能力保持连续，但仅在内存中的会话态（`sessionValues`、`deferredMessageIds`、`restoredByExecution`）会重置。

## 开发

```bash
pnpm install
pnpm check                 # 编译并运行测试，不需要网络
node eval/generate.mjs     # 生成评测集，写到 eval/generated/
node eval/download.mjs     # 可选：下载 Loghub 日志和 gitleaks 样本，写到 eval/downloads/
node eval/run.mjs          # 输出检出率和误报率
```

规则维护流程（新增软件、更新 gitleaks 基线）由工作区的 `update-redaction-rules` skill 描述，用 `scripts/discover-software.mjs` 和 `scripts/import-gitleaks.mjs` 完成。
