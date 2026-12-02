# Case 08：按端口统计包数和字节数

本案例用两种 counter 统计入端口的流量，并在端口 1 和端口 2 之间双向转发。两份 P4 程序都保留完整以太网帧，解析失败或来自其他端口的报文会被丢弃。

## 间接 counter

`indirect_counter.p4` 使用容量为 512 的计数器，以 `standard_metadata.ingress_port` 为索引。端口 1 的报文从端口 2 发出，端口 2 的报文从端口 1 发出，然后累加对应入端口的包数和字节数。

控制器通过 `counter.NewReader` 按索引读取 `MyIngress.port_counter`。每次读取必须返回一条索引匹配、数值非负的记录。

## 直接 counter

`direct_counter.p4` 把 `direct_port_counter` 绑定到 `count_table`。控制器写入两条精确匹配入端口的表项，分别执行 `forward(2)` 和 `forward(1)`。未命中时执行丢弃动作。

在 v1model 中，直接 counter 会自动统计命中表项的报文。控制器使用包含表 ID 和匹配键的 `DirectCounterEntry` 读取对应表项的累积值，并检查回复中的表项和数值。

控制器根据 P4Info 选择读取方式。它在标准输入上接受 `dump` 命令，依次打印两个端口的包数和字节数，最后打印 `dump-done`。读取失败时退出，测试不会把缺失的记录当作零。

## 文件

| 文件                  | 作用                                                |
| --------------------- | --------------------------------------------------- |
| `indirect_counter.p4` | 按入端口索引计数，并执行双向转发                    |
| `direct_counter.p4`   | 通过两条转发表项统计各入端口                        |
| `controller/main.go`  | 安装流水线、配置直接 counter 的表项，并按需读取计数 |
| `topology.py`         | 启动 P4Net 拓扑，验证双向转发及入端口计数           |
| `probe.py`            | 发送原始以太网帧，捕获带有本轮标记的入站帧          |
| `run.sh`              | 选择 counter 类型，编译并启动测试或交互模式         |

## 运行

首次运行时按[快速开始](../README.md#快速开始)在仓库根目录安装 P4Net，再到本目录运行。

```bash
# 默认运行间接 counter 的自动测试
sudo ./run.sh

# 运行直接 counter 的自动测试
sudo ./run.sh test direct

# 打开 P4Net 交互环境
sudo ./run.sh cli
sudo ./run.sh cli direct
```

在 P4Net 交互环境中执行 `h1 cmd ping -c 3 10.0.0.2` 可检查连通性。自动测试直接发送原始以太网帧。

在另一个终端运行 `simple_switch_CLI --thrift-port 9090` 可读取当前计数。间接模式执行 `counter_read MyIngress.port_counter 1`，端口 2 使用索引 `2`。直接模式先执行 `table_dump MyIngress.count_table` 查找入端口对应的表项句柄，再执行 `counter_read MyIngress.direct_port_counter <十进制句柄>`。

## 自动验证

测试先检查空闲状态，再分别检查 h1 到 h2 和 h2 到 h1 的流量。每个方向发送 30 帧，帧长为 60、64、128、512、1500 和 1514 字节，每种长度各 5 帧。

每轮都读取两个端口的前后计数，并在两台主机上捕获带有本轮标记的帧。判定条件如下：

- 对端完整收到全部测试帧，内容逐字节一致，没有丢失、重复或额外帧
- 发送端没有收到被反射的测试帧
- 对应入端口恰好增加 30 包和 18890 字节
- 另一入端口的包数和字节数保持不变
- 空闲阶段两个端口的计数均保持不变

字节数包含以太网头，不包含前导码和 FCS。测试使用前后增量，不要求计数器初始值为零。P4Net 在本案例的 IPv4 链路上关闭 IPv6，避免邻居发现报文影响精确计数。

成功时输出：

```text
SUCCESS: both ports forward complete frames and count exact packets and bytes
```

计数回复缺失、格式异常、读取超时或收发进程失败都会使测试退出。退出时会清理本次启动的收发进程、控制器和网络。
