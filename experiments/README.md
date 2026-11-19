# 一个预验证窗口、三个后续窗口

当前唯一实验入口：`python /mnt/kt2/verify/experiments/run.py`。
导入模块、查看帮助或运行单元测试不会启动流量或设备操作。

## 文件

- `run.py`：统一 prepare / run / report 入口，调用现有真实 Harness campaigns。
- `protocol.py`：冻结实验规则、窗口边界和反馈调度。
- `timing.py`：采样、验证专用状态准备的单调时钟记录。
- `measurement.py`：事后私有真值与设备前后抓包匹配，不参与预验证。
- `report.py`：每份候选配置的一次预测与三次实测对比，输出 JSON、CSV、HTML。
- `snapshot.py`：在私有挂载命名空间中运行只读源码快照；不替换共享工作区代码，结果目录仍可写。

旧 benchmark、live_report、live_closed_loop、ACK 校准与重复重数、报告补丁脚本已删除。
历史 results 下的冻结代码和原始证据不作为新执行入口。

## 时间窗口与执行

保持 UDP 已知、UDP 修订、HTTP、ACK 四个场景；每个场景使用新流量、对照/防护两臂和真实设备。
每份配置 P 是一组独立记录。UDP 修订产生 P2 时另起一组，不把 P1 预测与 P2 实测配对。

1. Harness 正常采样、识别和提取特征，沿原流程形成 W1、可疑标记、A、B。
2. 生成 P；构建有限 W1 和必要的 ACK 起点状态。
3. 执行预验证；确定性配置另外计算 W1 的逐包数值预测，统计性配置复用效果验证输出。
   预测和配置哈希在实际下发前落盘，不用后来流量修改预测。
4. 真实下发并取得配置确认回执。将控制端回执时间加 Client 时钟偏移上界作为观察起点 T。
   不等待设备出现首次丢包，不挑选稳定起点。声明文件一旦生成不会随样本或丢包结果滑动。
5. L 为 W1 原长度。观察 [T,T+L)、[T+L,T+2L)、[T+2L,T+3L)，即 W2、W3、W4。
   连续抓包保证覆盖；事后按固定边界截取，不用三次耗时 sample 调用代替连续窗口。
6. 普通攻击效果失败在三窗口结束后进入修订；普通 native.finish 在窗口结束且取得之后一次配置回读前返回 waiting，
   原发送、抓包与设备租约心跳继续运行。正常业务、配置所有权或注册失败可立即退出，
   程序清理 abort 不等待窗口。源已结束也不为凑数维持无流量窗口。
7. 设备回滚并独立审计抓包，固定 W1 预测分别对比 W2/W3/W4 真实结果。

不完整窗口、提前撤销、没有攻击/业务样本、抓包丢失及不能唯一分配的重传均明确保留原因，
不伪造 0%。配置撤销后的流量不能算成该 P 的真实效果。三窗口合并结果按包计数，
不直接平均三个百分比。整场暴露仍保留在 Harness 原始审计中，不替代三窗口预测偏差。

## 指标

预测攻击样本取 W1 的上游可疑标记；预测业务取未标记且匹配 B 的包。
实验数值统一统计朝向受保护目标的入向流量。

- 预测漏防率 = 模型放行的可疑包 / 可疑包总数。
- 预测误伤率 = 模型丢弃的正常业务包 / 正常业务包总数。
- 真实漏防率 = 后端找到的攻击包 / 前端实际发出的攻击包。
- 实测误伤率 = 后端未找到的正常包 / 前端实际发出的正常包。
- 有符号预测偏差（百分点） = 100 ×（后续窗口实测比例 − W1 预测比例）。另报绝对偏差。

实测用独立实验真值，不使用上游标记代替攻击真值。匹配保留 IP/传输身份和 TTL 一跳关系，
规范化传输校验和，重复包用计数保留可识别上下界。HTTP 攻击单位是每次实际尝试的首个 SYN，
不是请求是否成功。正常包丢失不是因果归因，也不是应用失败；应用业务审计沿 Harness 原结果单独保留。
这里的预测偏差包含攻击随时间变化、上游识别误差、模型误差和设备执行行为，不声称隔离其中某一项。

## 耗时

保留 observation-timing.json 与 verification-timing.json：

- observation_ms：快照、传输、对齐、特征提取等整个采样调用。
- upstream_verifier_initialization_ms、upstream_ack_checkpoint_ms：上游已发生的验证专用准备。
- input_preparation_ms：封装 W、标记及 A/B、校验和输入保存。
- preparation_ms：初始化、输入准备及上游验证专用准备之和。
- range_ms、effect_ms：两种检查各自耗时，未执行为 null。
- deterministic_prediction_ms：确定性配置的额外数值预测。
- verification_local_wall_ms：验证入口开始到结果、诊断保存的本地耗时。
- verification_total_ms：local_wall 加上此前发生的上游验证专用准备。
- observation_to_verdict_ms：整个 Harness 本轮开始采样，到预验证完成的实际总耗时。
- binding_and_admission_gap_ms：采样结束到验证入口的间隔，包含策略生成、编译与准入，不能称作纯模型时间。
- native_apply_ms：真实提交意图到配置确认回执；独立于验证耗时。

父阶段包含子阶段，不可重复相加。新实验必须使用修改后的代码重新冻结和准备，不能复用旧协议直接启动。

## 命令

先提供 base-protocols.json，四个键 udp_known、udp_revision、http、ack 的值分别为已接受父协议的路径。
prepare 会调用已配置模型、冻结代码并生成新协议；run 才会打流和写设备。
run 在启动第一个发送端之前检查全部四个场景、预先声明的窗口规则、源码冻结、私有打流配置及工作流文件。
旧协议、准备不齐全或源码变化会在任何打流前被拒绝。
HTTP 如需分类器源码迁移，额外提供已验证的 --http-source-requalification；旧资格不会自动继承。

```bash
python /mnt/kt2/verify/experiments/run.py prepare --output /path/to/new-run --regression-log /path/to/offline-tests.log --base-protocols /path/to/base-protocols.json
python /mnt/kt2/verify/experiments/run.py run --output /path/to/new-run
python /mnt/kt2/verify/experiments/run.py report --output /path/to/new-run
```

report 只读取完成的原始证据，不重新打流、不连接设备、不事后改预测。

共享目录有并行代码修改时，可以通过 `isolate --source-manifest ... --directory ... -- prepare/run/report ...`
运行已经冻结的模型和 Harness；每次仍执行原有源码校验。只读快照仅显式更新实验编排/报告，
不会用新模型重算旧的 W1 预测。`run --scenarios http ack` 可显式仅运行尚未完成的场景；
`report --case-map ...` 记录每个场景选用的原始完成目录，旧失败数据保留且不冒充完整配对。
旧审计的分阶段5010/501包资格门槛不替代本次固定时间窗口测量；可独立验证完整抓包、
实际发送字节和内核回执后计算本次指标，但不会因此授予旧门槛的通过资格。
