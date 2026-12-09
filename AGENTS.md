# dsh-secret-redact

DSH 插件：工具输出进入模型之前，把凭据替换成可逆 handle。设计见 [docs/design.md](docs/design.md)，模块间契约见 [src/contracts.ts](src/contracts.ts)。

- 文档用中文，代码注释用英文。
- 包管理用 pnpm，使用用户级全局 store；不要在项目内创建 store 或 cache。
- 测试用 `node --test`，TypeScript 测试文件由 Node 直接剥离类型运行。测试只验证行为：不要把规则文件、常量或阈值的字面值在测试里再抄一遍；新增测试后做一次变异检查（临时破坏实现，确认测试变红，再恢复）。
- 评测集生成或下载的数据放 `eval/generated/` 或 `eval/downloads/`（已 ignore），只提交生成脚本和小型手写样本。合成凭据必须是随机生成的假值，不得使用任何真实凭据。
- 不读取、不解密、不输出任何真实凭据：不运行 sops 或 ansible-vault，不打印运行实例上的配置文件。
- 不启停 DSH Host，不改真实 profile、profile lockfile、已安装的 node_modules；不 push、不发布。
- `deepseek-harness` 是上游 fork，本仓库不修改它。如果实现需要 harness 新增接口，先停下来向 lead 报告方案。
- 开发机内存有限：只跑本仓库的构建和测试，需要时加 `NODE_OPTIONS=--max-old-space-size=4096`；不要跑 deepseek-harness 全仓 typecheck、build 或 test。

## 验证节奏

引擎吞吐约 1 MB/s，几千万字符的语料单遍就要近一分钟。以下做法来自一次实际开发：反复全量遍历语料占了全部工具时间的 95%。

- 迭代时只跑相关的测试文件：`node --test tests/<目录>/<文件>.test.ts`。完整的 `pnpm check` 只在提交前跑一次。
- 误报基准用小语料迭代：每个文件最多取前 64KB，排除重复的翻译文档（`*.zh.md`）和巨型生成文件，总量控制在几 MB。全量语料只在出最终数字前跑一次。
- 检测只跑一次，结果落盘：把每个命中的路径、偏移、层、ruleId 和长度写进 `.work/` 下的 jsonl，不写原值。分类统计和阈值扫描都读这个文件，不要每种统计各遍历一次语料。
- 脚本输出先写进 `.work/` 下的文件，再用 `sed -n`、`head`、`tail` 切片；不要为了换一个切片参数重跑脚本。
- 和旧版本对比时，用 `git worktree add` 在临时目录单独构建基线，只跑一次并把结果存成文件。不要用 `git stash` 来回切换：命令中途被中止时，改动会留在 stash 里。
- 预计超过约 60 秒的命令放后台运行，再取结果，不要让单次前台调用超时白跑。

## 在已启用本插件的会话里开发

开发会话自己的工具输出同样经过已安装的本插件，源码里的正则字面量、包名和普通短串可能显示成 handle。

- 判断引擎会不会遮某段文本，不要看工具输出。在 worktree 的 `dist/engine` 上建 redactor，用自己写的合成输入跑，只打印 `layer:ruleId@start-end`，再按偏移对回输入。
- 源码行显示成 handle 时，用 `edit` 并把 handle 整段复制进 `old_string`；`new_string` 只能使用 `old_string` 里已有的 handle。
- 只读加载真实 vault 只用来判断命中与否，不打印其中的值、形状或片段。

