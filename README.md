# 验证器

## 获取代码与在其他电脑安装

此目录作为独立 Git 仓库管理。仓库包含验证代码、vendor 后端、示例、测试和实验脚本；
`experiments/results/`、`test_result/`、抓包文件、缓存及本机配置由 `.gitignore` 排除，
它们仍保留在原电脑，不随 Git 克隆或更新。

安装 Python 3.10 或更新版本后，在其他电脑执行：

```bash
git clone <远程仓库地址> verify
cd verify
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[test]'
python -m pytest -q
python -c "from verify.deployment import verify_plan; print('verify import OK')"
```

Windows 的虚拟环境激活命令为 `.venv\Scripts\activate`。
发行包名为 `kt2-verify`，Python 导入名仍为 `verify`。安装后不要求仓库位于 `/mnt/kt2`，
仓库目录也可以使用其他名称；在线调用入口和输入契约保持不变。

以后获取更新，在仓库中执行 `git pull --ff-only`。
在修改验证代码后，可用 `git status` 查看改动，`git add <文件>` 后执行
`git commit -m "描述修改"`，最后 `git push` 同步到远程仓库。

如果没有远程仓库，也可在原电脑导出已有提交：

```bash
git bundle create ../verify.bundle --all
```

将 `verify.bundle` 复制到其他电脑，执行 `git clone /路径/verify.bundle verify`，即可得到
代码及完整提交历史；这个离线方法不需要 GitHub 账号。

**环境边界：**核心验证器和 vendor 后端可以独立安装。Harness 编译器联调、
真实打流和华为设备实验还需要本仓库之外的 `local-knowledge`、`ensp-traffic-lab`、
SSH 配置与实验设备。四个依赖这些外部组件的测试模块会在组件缺失时明确跳过；
完整 kt2 环境中仍执行这些测试。报告绘图可额外安装 `python -m pip install -e '.[report]'`。

此前 Harness 场景实验使用其专用观测片段，并非默认 1 秒／1,000 包的在线告警封窗链路。
仓库包含这些实验程序，不表示在线采集器已经接入同一输入契约。

## 调用入口

唯一在线入口为 `verify.deployment.verify_plan(native_plan, window=W, suspicious=labels, A=A, B=B)`。
没有独立命令行流量入口。只有 W 提供原始包；A 为上游攻击范围，B 为可信业务范围，
`suspicious` 为按攻击 observation_index 分组的 PCAP 原始记录偏移。

W 使用 online-window-v4，绑定绝对路径、大小、SHA256、包数及时间范围。
A/B 不从待验证配置反推。缺少证据或不支持的模型不会被当作通过。

## 目录

```text
verify/
├── deployment.py       唯一对外入口
├── pipeline.py         验证调度与结果汇总
├── inputs/             窗口契约、A/B检查、包读取
├── rules/              配置解析、字段和匹配、确定性范围验证
├── effect/             逐包回放、状态与动作模型、效果统计
├── experiments/        实验入口、计时、真实抓包统计、报告
├── tests/              离线测试
└── vendor/             NDD/MCP后端
```

规则相关代码统一放在 rules，不再单独设 plans、deterministic、common 或 utils 目录。
旧的顶层内部模块已移除，不提供旧路径转发；调用方直接使用新模块位置。

## 在线流程

1. `inputs/window.py`、`inputs/cohorts.py` 检查并整理窗口、标记、A/B 和阈值。
2. `rules/native.py`、`rules/filters.py` 解析实际配置命令。
3. `pipeline.py` 调度范围验证与效果验证。
4. `rules/check.py` 通过 `rules/symbolic.py` 调用 vendor 下的 NDD/MCP，检查 A 的覆盖及 B 的冲突，
   不读取 PCAP；纯确定性规则的效果阶段不执行。
5. 统计、有状态规则通过 `inputs/traffic.py` 读取完整 W，`effect/runtime.py` 按时间执行动作链，
   `effect/evaluation.py` 按上游可疑标记和未标记业务包统计模型损失。

输出只有 range、effect 两项验证结果。输入转换不是额外的验证级别。

## 动作模型与公共模块

- `effect/actions.py`：静态过滤、限速、首包、SYNACK、HTTP、TLS 等动作实现及工厂。
- `rules/matching.py`、`rules/fields.py`：实际包匹配、字段标准化。
- `effect/traffic_state.py`、`effect/tls.py`：通用效果模型内部的连接、HTTP/TLS 状态与协议重组；不是 Harness 的攻击特征提取入口。
- `effect/ack_action.py`：ACK 丢弃判定。
- `effect/ack_state.py`：ACK 速率确认、恢复、状态快照。
- `effect/tcp_sessions.py`：ACK 模型的 SYN 代际、握手确认、序列关联和 FIN/RST 跟踪。
- `effect/dns.py`：保留按源与 CPU 分桶的 DNS 限速模型，当前四场景不调用它。

模型覆盖范围比某一次实验使用的动作更多。未用于四场景的动作模型仍保留。
较早被逐包动作链替代的批量观察实现、旧 TLS 专用实验审计及旧结果图片导出已移除。

## ACK 状态

ACK 仅对当前 auto / 500pps / 200000kbps 配置提供同观察对象状态回放。
W 携带 W 起点的紧凑检查点；验证器复制检查点并处理 W，不从可疑标记或 B 创建会话，
不读取历史 PCAP。检查点不能包含 W 内未来事件。

上游目前仍会读取历史快照构建检查点。这一实际准备开销纳入新实验计时，未在本次改动中
重写为持久增量采集。整秒桶、触发确认、恢复与连接跟踪是软件模型，不等于精确固件实现。

## Harness 接入与实验

`local-knowledge/harness_learning_v1/verification.py` 封装本轮 review 的有限 W，
在真实下发或 ACK 清洗激活前调用验证器，保存输入、结果、诊断和完整计时。
Harness 的私有命名空间加载方式和对外入口保持不变；动态导入指向新的 inputs、rules、effect 子包。
源码冻结覆盖这些子包的中间 __init__.py 以及实际模块。

所有当前验证实验代码统一放在 `experiments/`；唯一实验 CLI 为 `experiments/run.py`。
实验模式执行一个 W1 的下发前预测，然后与配置确认后的三个固定后续窗口比较。
确定性策略额外执行实验用逐包数值预测；耗时单列且发生在下发前。
普通在线入口仍沿用确定性范围验证、统计性效果验证的分工。

详见 [实验流程及指标](experiments/README.md)。`experiments/results/` 中的历史原始证据、
冻结源码是不可变实验记录，不是当前实验入口；本次没有重写历史结果或把旧抓包当成新实验。
