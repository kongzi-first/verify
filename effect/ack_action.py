"""ACK auto session model for the registered same-observer transition."""
from .actions import Action
from .ack_state import ACKState


class ACKSessionCheck(Action):
    def __init__(self,identity,policy):
        super().__init__(identity,policy)
        self.state = None
        self.decision = None

    def initialize(self,state):
        params=self.policy.parameters
        if (params['mode'],params['alert_pps'],params['alert_kbps']) != ('auto',500,200000):
            raise ValueError('ACK效果模型仅覆盖当前已校准auto/500pps/200000kbps配置')
        self.state=ACKState(self.policy.target,params['observer_id'],state,
                            alert_pps=params['alert_pps'],alert_kbps=params['alert_kbps'])

    def step(self,row,hit,shared):
        if self.state is None:raise ValueError('ACK simulation requires the upstream pre-window observer state')
        observed=self.state.feed(row)
        active=observed['active'];clean=self.policy.parameters['ddos_mode']=='detect-clean'
        dropped=bool(hit and observed['candidate'] and clean and active and not observed['established'])
        reason=('outside_ACK_family' if not observed['candidate'] else 'detect_only' if not clean else
                'below_trigger' if not active else 'observed_session' if observed['established'] else 'uncreated_ACK')
        self.decision={'reason':reason,'session_established':observed['established'],
                       'protection_active':active,'at_unix':row.get('ts_unix',row['ts'])}
        self.trigger.update(triggered=active,first_trigger_unix=observed['first_trigger_unix'])
        return dropped

    def snapshot(self):
        return self.state.snapshot()

    def report(self,total):
        result=super().report(total)
        result.update(observer_id=self.state.observer_id,model_scope='observed_SYN_generation_ACK_auto',
                      software_model_is_not_native_effect_qualification=True,
                      assumptions=['告警使用PCAP整秒桶、连续两次超限确认；设备秒计时相位误差在触发边界实测对照',
                                   '使用观察到的完整握手及序列关联；ACK本身不创建可信会话',
                                   '模型按候选配置作用于W计算；真实提交到首次丢包的时延由独立实测记录',
                                   '仅覆盖当前受控短时ACK场景，不推断任意固件auto学习规则或长连接空闲超时'])
        result['evidence_gaps'] += self.state.sessions.issues
        return result
