# AdsOS 4.1 Agent 安装分发与 Runner

> 状态：4.1 受信安装脚本与离线/容器化动态 smoke 测试已就绪；Runner 仅使用离线单测与隔离 `ubuntu:24.04` `systemd` 容器（stub 二进制 + 本地模拟 TLS 1.3 / mTLS / Ed25519 DSSE 源），不代表真实客户实机或生产控制面验收

本仓只含经过审核的 AdsOS 4.1 受信节点安装脚本（`install/adsos4_agent_install.py`）、其离线单元测试（`install/install_test.py`）、离线 CLI 护栏测试（`tests/test_template.py`）、容器化 `systemd` 动态 smoke 测试（`tests/systemd_smoke.py`）、公开范围检查和 Linux 托管 Runner。它不是完整集群或 Agent 服务端源码仓库。

4.1 受信安装入口位于 `install/adsos4_agent_install.py`（从 `cluster-agent` 审定提交投影），使用 Python3 标准库与系统 OpenSSL，在执行任何下载字节之前完成 Ed25519 DSSE 签名、摘要与策略校验，随后走官网真实登记与 `adsos4-agent install-service`。

本地安全检查与动态 smoke：

```sh
python3 tools/check_public.py
python3 -m unittest discover -s tests -v
python3 -m unittest discover -s install -p '*_test.py' -v
python3 tests/systemd_smoke.py
```

`tests/systemd_smoke.py` 在隔离的 `ubuntu:24.04` `systemd` 容器内以容器 root 身份运行，使用编译后的 stub `adsos4-agent` 二进制与容器内 TLS 1.3 / mTLS / Ed25519 DSSE 本地源覆盖 5 类端到端场景（无需 `sudo`、不修改宿主机）：
1. `systemd` 安装与真实 `/proc/<pid>/exe` + SHA-256 校验（`ready: true`）；
2. DSSE 签名篡改 / 二进制字节篡改 / 策略不匹配拒绝（`REFUSED`，退出码 `2`，线上 PID 与二进制不变）；
3. `--layout node-mtls` 非受信 CA 负向拒绝（`v1` 保持不变）与正向升级至 `v2`（真实 `systemctl restart`）；
4. `AGT-03` 签名候选失败自动回退（`restore_agent_snapshot` + `systemctl restart`，恢复 `v1` 为 `active`）；
5. `uninstall --purge-state --retain-root` 逐字节保留及重叠/软链 `--retain-root` 拒绝。

Runner 绝不执行宿主机 root 安装或连接业务服务器。实际 Linux 宿主机安装、内核/NAT 兼容、国内生产控制面与真实节点二进制联调仍由后续专项实机验收证明，不以本工作流绿灯冒充。

尚未为脚本新增开源许可证；保留原权利和发布范围，不把 SDK 的 MIT 许可证应用到安装器。未包含任何签名私钥、加入凭据、节点二进制或私有配置。
