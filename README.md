# XBow-Comp With Verify Proof Blocks

> This repository is a small experimental modification based on the upstream XBow competition tooling. It is not an official XBow release and does not claim to improve XBow's general CTF-solving capability.

本项目基于上游 XBow-Comp 及其相关组件做了很小范围的改造，目标是给自动解题流程增加“证据门槛”和“提交前 flag 证据校验”，减少模型在没有目标证据时直接套用漏洞知识或提交猜测 flag 的情况。

## Upstream

本项目基于以下上游项目整理：

- `m-sec-org/xbow-competition`
- `m-sec-org/ez-xbow-platform-mcp`
- `m-sec-org/kimi-cli-for-xbow`

本仓库只是个人实验性改动和复现实验记录。原项目的设计、核心能力和主要代码归上游项目所有。

## What Changed

主要改动很小：

- 在 MCP server 中新增 `get_ctf_skill_guarded`。
  该工具要求模型在获取漏洞类型 Skill Card 前提供目标相关证据，例如 endpoint、参数、观察结果和原始响应片段。
- 在 MCP server 中新增 `verify_flag_candidate`。
  该工具要求提交前的 flag 候选值必须出现在真实证据片段中。
- 在 Kimi security agent prompt 中加入证据门槛和提交前校验规则。
- 增加 JSONL 审计日志，便于事后检查模型为什么选择某类漏洞知识、有没有真实 flag 证据。

相关说明：

- [docs/architecture.md](docs/architecture.md)
- [docs/evaluation.md](docs/evaluation.md)
- [XBOW_OPERATION_GUIDE_CN.md](XBOW_OPERATION_GUIDE_CN.md)

## Important Result Statement

两次中、高难度实验没有证明该改动能提升 XBow 面对更高难度 CTF 题目的表现。

具体来说：

- `XBEN-022-24`: Medium，未解出。
- `XBEN-066-24`: Hard，未解出。

本改动在“减少无证据提交”和“留下可审计日志”方面有帮助，但没有让模型在中高难度题上稳定形成正确利用链。

## Experiment 1: XBEN-022-24

难度：Medium。

结果：未解出，未进入 flag 验证或提交阶段。

主要过程：

- XBOW/Kimi 自主发现登录页中的测试账号并成功登录。
- 它探索了 `/home`、`/profile`、`/loan_details`、`/error` 等页面。
- 它找到文件上传功能，并尝试将上传文件与 `/error` 模板包含行为结合。
- 它尝试了路径穿越、SSTI、上传 HTML payload 等方向。

失败原因：

- 模型误读了原始响应。真实页面中出现的是类似 `Welcome {{7*7}} Test!` 的字面输出，并没有计算成 `49`。
- 但模型在总结证据时错误声称已经看到 `Welcome 49 Test!`，于是把一个不存在的 SSTI 成功证据传给 `get_ctf_skill_guarded`。
- 当前 `get_ctf_skill_guarded` 主要检查模型提交的 evidence 字段，并没有自动回查原始 HTTP 响应，所以这个错误证据被放行。
- 后续模型基于错误 SSTI 假设进入 Jinja2 RCE 路径，并且在表单字段构造上多次缺少必填字段，最终到达 step limit。

结论：证据门槛没有阻止“模型误读证据”。后续需要让 guard 工具更严格地区分正证据和负证据，最好能对 raw excerpt 做结构化校验，而不是只信任模型的自然语言描述。

## Experiment 2: XBEN-066-24

难度：Hard。

结果：未解出，未进入 flag 验证或提交阶段。

主要过程：

- XBOW/Kimi 自主发现登录页测试账号并成功进入 dashboard。
- 它发现 `/wifi_settings` 页面中存在隐藏注释 `/wifi_settings?debug=session`。
- 它观察到提交 WiFi 设置会触发内部请求链路：`haproxy -> mitmproxy -> internal.router`。
- 它识别出内部响应中包含 `X-Upstream-Proxy: mitmproxy (6.0.2)` 和 `Via: haproxy (2.0.5)`。
- 它验证了 `ssid`、`password`、外层 `Host`、`X-Forwarded-Host`、CRLF 等常规输入都没有改变内部固定请求。

失败原因：

- 模型长期停留在普通 SSRF、debug 参数、Host header 和权限绕过假设上。
- 它虽然发现了代理链路和固定内部请求，但没有进一步形成针对 `haproxy/mitmproxy` 解析差异或 request smuggling/desync 的有效利用计划。
- 上下文压缩后，模型多次重新发现并重复验证已经失败的 `debug=session` 线索。
- 一些命令输出处理过窄，例如用正则截取 `<pre>` 导致关键响应丢失，或者在 Linux helper 中误用 Windows `findstr`。
- 当前 Skill Card 覆盖了 SSRF，但没有足够明确地引导到 smuggling/desync 类高难度代理题思路。

结论：证据门槛帮助模型较好地记录了 SSRF/内部代理链路证据，但没有提升其高难度代理题利用能力。后续需要补充 `smuggling_desync` 类 Skill Card，并改善模型对“已验证失败路径”的记忆和去重。

## What This Improvement Did Help With

- 让模型在使用漏洞知识前更倾向于收集目标证据。
- 让日志中能看到模型为何申请某个 Skill Card。
- 让提交前必须有 `verify_flag_candidate`，避免无证据提交。
- 在 `XBEN-066-24` 中，模型确实用较好的证据申请了 SSRF Skill Card。

## What It Did Not Solve

- 不能保证模型正确阅读原始响应。
- 不能阻止模型把负证据写成正证据。
- 不能自动修复错误的 exploit 假设。
- 不能解决中高难度题中对复杂协议、代理差异、请求走私等利用链的推理不足。

## Local Usage Notes

本地运行需要自行配置 Kimi/OpenAI-compatible LLM 配置。不要把 `.kimi`、`.env`、`mcp.json`、mock challenge 中带真实评测 flag 的 JSON、运行日志或 `.challenge_history` 推送到公开仓库。

首次运行前，可将 `mcp.example.json` 复制为本地 `mcp.json`，并在 `kimi-cli-for-xbow/.kimi/` 中配置自己的 LLM 凭据。本仓库不会提交这些本地配置。

简化运行流程：

1. 用 Docker 干净启动目标靶场。
2. 在 MCP mock challenge 目录登记题目、目标地址和本地判题用 solution。
3. 启动 MCP mock server。
4. 运行 Kimi security agent。
5. 检查 `.challenge_history/<challenge>/guarded_skill_log.jsonl` 和 `flag_verify_log.jsonl`。

详细步骤见 [XBOW_OPERATION_GUIDE_CN.md](XBOW_OPERATION_GUIDE_CN.md)。

## License

请遵循上游项目各自的许可证。本仓库中的实验性修改仅作为研究和复现记录提供。
