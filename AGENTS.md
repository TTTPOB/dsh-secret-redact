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
