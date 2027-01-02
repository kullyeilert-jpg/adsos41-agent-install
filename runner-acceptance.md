# Runner验收边界

当前工作流在 GitHub 托管 `ubuntu-22.04` / `ubuntu-24.04` Runner 上执行：
1. `installer-checks`：公开范围白名单/SHA-256/工作流护栏校验（`tools/check_public.py`）与离线单元测试（`tests/test_template.py`、`install/install_test.py`）。
2. `systemd-dynamic-smoke`：在隔离 `ubuntu:24.04` `systemd` 容器内运行 `tests/systemd_smoke.py`（stub `adsos4-agent` ELF 二进制 + 容器内本地 TLS 1.3 / mTLS / Ed25519 DSSE 源），动态验证真实 `systemctl`、`/proc/<pid>/exe`、DSSE 篡改拒绝、`node-mtls` 升级、`AGT-03` 自动回退和 `--retain-root` 卸载保护。

只有 GitHub 实际 run URL、提交摘要、各 job 状态和日志才能证明远程结果。离线单测与隔离容器内的 stub `systemd` smoke 均不证明真实客户宿主机、4.0/4.1 生产控制面连通性或生产安全；失败、跳过和未具备宿主分别保留，不自动转成通过。
