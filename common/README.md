# 公共运行逻辑

各案例通过 `run_helpers.sh` 编译 P4，再启动拓扑并保留测试退出码。运行器负责清理本次启动的进程和链路。

`compile_p4` 按源码文件名生成 JSON 和 P4Info。例如 `indirect_meter.p4` 生成 `build/indirect_meter.json` 和 `build/indirect_meter.p4info.txt`。拓扑读取这两个文件，每次运行都会重新编译。

控制器共用根目录的 `go.mod` 和 `go.sum`。运行脚本从根目录构建对应的 Go 包，依赖版本以这两个文件为准。

## 拓扑和控制器

各案例使用 `P4NetRuntime(topo, log_dir=...)` 启动 P4Net，并由 Go 控制器通过 P4Runtime 安装流水线。`runtime.net` 提供 P4Net 的主机和交换机接口，`start_host_probe` 在主机命名空间内运行探针，`runtime.run_cli()` 打开交互环境。

```python
from pathlib import Path
from common.p4net_runtime import P4NetRuntime

with P4NetRuntime(build_topology(), log_dir=Path("build/p4net")) as runtime:
    address = runtime.net.switch("s1").bmv2.grpc_address
    controller = runtime.start_controller([
        "bin/controller", "-addr", address,
        "-p4info", "build/main.p4info.txt", "-config", "build/main.json",
    ])
    if not controller.wait_ready("ready", timeout=15):
        raise RuntimeError("controller did not become ready")
    runtime.run_cli()
```

控制器输出由后台线程持续读取并显示。`wait_ready` 和 `lines_for` 使用单调时钟限制等待时间，静默控制器不会阻塞超时判断。尚未消费的输出最多缓存 4096 行，超出后继续显示日志，但读取接口会报错，避免漏读内容后仍把测试判为成功。

需要向控制器发送 stdin 命令时，使用 `interactive=True`，再调用 `controller.send("dump")`。Case 08 的计数器读取要求四秒内收到 `dump-done`，未完成的回复会报错。

退出上下文时会停止控制器及其子进程，再关闭网络。网络构建、交换机启动、控制器启动和测试阶段发生异常时都走同一套清理流程。SIGHUP、SIGINT 和 SIGTERM 触发清理，分别返回 129、130 和 143。若 P4Net 报告清理失败，运行层会重试一次。

## 交换机路径

P4Net 从 `PATH` 查找 `simple_switch_grpc`。在案例目录运行时，可用 `P4_SWITCH_PATH` 指定可执行文件。

```bash
sudo env P4_SWITCH_PATH=/your/path/simple_switch_grpc ./run.sh
```

默认 gRPC 端口从 9559 开始，Thrift 端口从 9090 开始，同一拓扑内逐台递增。P4Net 启动时检查端口占用。交换机日志位于 `build/p4net/s1.log`，其他交换机按名称生成日志。不同案例应顺序运行。

## 回归测试

安装 Mininet 后，可在仓库根目录创建访问系统 Mininet 的虚拟环境。以下检查以普通用户身份运行。

```bash
/usr/bin/python3 -m venv --system-site-packages venv
venv/bin/python -m pip install -r requirements.txt
venv/bin/python -m compileall -q common tests ./*/*.py
venv/bin/python -m unittest discover -s tests -v
go vet ./...
go test -race ./...
shellcheck -x common/run_helpers.sh */run.sh
```

运行测试覆盖日志超时、提前退出、输出过量、stdin 命令、启动异常、信号退出和进程回收。案例回归测试还覆盖报文构造、完整内容、计数及结果校验。

真实数据面测试通过各案例的 `sudo ./run.sh` 执行，Case 08 还需运行 `sudo ./run.sh test direct`。CI 编译全部 17 份 P4 源码并运行单元测试，15 种完整运行方式的范围见[总 README](../README.md)。
