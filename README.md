# dsh-secret-redact

这是一个 DSH 插件，用来阻止凭据进入模型请求。工具输出送到模型之前，看起来像凭据的值会被替换成 handle，形如 `[::redaction__<16 位十六进制>]`。原值保存在本机 vault 里。模型在 `bash` 命令或 `edit` 参数里写 handle，执行前会换回原值。

插件只保证模型请求里不出现原值。会话日志、界面（例如 `edit` 的 diff）和本机磁盘上的 spill 文件仍可能有原值。设计与取舍见 [docs/design.md](docs/design.md)。

## 安装

在 profile 的 `cordis.patch.yml` 里加入插件，不要改生成的 `cordis.yml`：

```yaml
- insert:
    - id: secret-redact
      name: dsh-secret-redact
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
| `statistical.minLength` | `12` | 统计检测的最短候选长度。 |
| `statistical.maxCharsPerToken` | `2.5` | 候选串在 `cl100k_base` 下平均每个 token 的字符数不超过此值时，视为随机串。 |

## 检测方式

一次工具结果的所有部分（文本块、结构化值、错误信息）作为整体检测。任一部分里发现的值，在同一结果的其他部分里也会被遮住；在同一个 DSH 进程之后的工具结果里，4 个字符及以上的值同样会被遮住。

1. **字段名**：`password`、`token`、`api_key` 等通用字段，以及登记过的软件配置路径、环境变量、命令行参数。只要字段名对上，值多短都遮。值是数字时也遮；布尔类型的值不遮。
2. **已知格式**：gitleaks 规则和补充规则，例如 `ghp_`、`sk-ant-`、JWT、私钥块。
3. **统计检测**：没有字段名也没有前缀的随机串，靠 BPE token 效率识别。这是主要的兜底手段，因为很多密码只是随机字符串。
4. **UUID 一律遮住**，因为 VMess、VLESS、hysteria 等协议用 UUID 作密钥。

以下内容不会被遮：

- 40 位十六进制的 git commit
- `sha256:` 和 `sha512-` 形式的摘要
- npm 包名和 pnpm 版本串
- 占位符：`<UPPER_SNAKE_CASE>`、`${VAR}`、`{{ var }}`

带默认值的变量引用（如 `${PASS:-默认值}`）不算占位符，仍会被遮住。

## 处理位置

- **原生工具结果**：只替换送给模型的文本。如果另一个插件替换了结构化值，就对新值脱敏后交给 Host 重新渲染；检测时原来的值也一起参与，字段名证据不会丢。
- **`read` 结果**：先用文件路径匹配整文件规则，再按完整文件内容解析结构化配置。另一个插件替换了 `read` 的结构化值时同样处理。
- **PTC 内层调用**：替换结构化值，模型代码拿到的就是 handle。敏感字段是数字时，换成 handle 字符串会违反工具的输出 schema，这时扣留整个子调用结果，只告诉模型输出被扣留。
- **失败结果**：错误文本和 `error.message` 一起检测。
- **下一轮请求前的消息**：后台任务完成通知、子代理结果、代理间消息和团队消息。
- **检测器自身出错时**：扣留本次输出，不中断会话。

## handle 还原

- 只在 `bash` 的 `command` 以及 `edit` 的 `old_string`、`new_string` 中还原。还原只作用于执行时使用的参数副本，审批、guard 和会话日志看到的仍是 handle。
- `edit` 的 `new_string` 只能保留 `old_string` 里已有的 handle，出现次数也不能更多，否则拒绝执行。
- `bash` 中还原的值只能由 `A-Z a-z 0-9 . _ ~ + / = -` 组成。含其他字符的值可能被 shell 解释，因此拒绝执行。
- handle 未知或不完整时拒绝执行，拒绝信息里不含原值。
- PTC 不改写 JavaScript 源码，只还原其中 `tools.bash`、`tools.edit` 调用的参数。

插件会在系统提示词里告诉模型：handle 长什么样、怎么使用、不要尝试还原原值、不要整份打印配置文件、占位符怎么写。

## 已知盲区

完整列表见 [docs/design.md](docs/design.md#已知盲区)。

- 8–11 个字符的短随机密码，没有字段名也没有格式前缀时会漏掉。
- 纯数字串会漏掉。`cl100k_base` 会把三位数字合成一个 token，导致纯数字串的统计特征不像随机串。
- 纯文本里含空格或引号、又没有赋值符号界定的密码，可能只遮住一部分。
- 没登记的软件的专用字段，只能靠通用字段名和统计检测。
- 有些工具结果不经过 `tools/post-execute`，例如其他插件的 `tools/execute` 包装抛出的异常。这类结果不会被检测。

## 开发

```bash
pnpm install
pnpm check                 # 编译并运行测试，不需要网络
node eval/generate.mjs     # 生成评测集，写到 eval/generated/
node eval/download.mjs     # 可选：下载 Loghub 日志和 gitleaks 样本，写到 eval/downloads/
node eval/run.mjs          # 输出检出率和误报率
```

规则维护流程（新增软件、更新 gitleaks 基线）由工作区的 `update-redaction-rules` skill 描述，用 `scripts/discover-software.mjs` 和 `scripts/import-gitleaks.mjs` 完成。
