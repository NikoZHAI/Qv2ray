# Qv2ray 的 macOS TUN 模式设计草案

首版面向 Apple Silicon、macOS 26.2 的本机日用场景，使用 Xray-core v26.11.9 连接现有 VMess AEAD 节点。开启 TUN 时，公网流量经过代理，物理接口直连子网上的局域网流量可以直连。验证在独立的 macOS 环境进行。

## 用户操作与兼容性

在 macOS 托盘选择「启用 TUN」，由后台服务接管当前节点。界面区分「正在启用保护」「已保护，正在连接」「TUN 已连接」和「已保护，代理离线」。关闭窗口、退出 GUI、崩溃和换网期间持续保护。用户关闭 TUN 或执行本机紧急解除命令时恢复普通联网，重启电脑后默认关闭。

首轮以无需外部插件的简单节点验证，优先复用用户正在使用且与 Xray 兼容的配置。没有真实节点时，用受控的 VMess AEAD 测试端覆盖 TCP 和 UDP。依赖外部插件进程、任意自定义 JSON 或当前转换器无法表达的路由选项，应在改变系统网络前报告具体字段或协议。单独安装的 V2Fly 核心仍由原有连接模式使用。

## 运行结构

公网流量经 macOS 路由进入 utun，由 Xray 转发给当前节点。独立的 PF 规则在启动 Xray 前生效，核心离线时继续拒绝公网应用流量。TUN 模式跳过主窗口自动设置系统 HTTP/SOCKS 代理的回调。进入 TUN 时释放上一会话由 Qv2ray 设置的系统代理。

| 组件 | 设计职责 |
| --- | --- |
| Qt 客户端 | 选择节点、校验能力、展示状态和日志。以普通用户运行。 |
| 连接与路由管理器 | 根据当前节点生成会话计划，在运行时添加 TUN 入站。端口占用检测只处理实际监听端口的入站。 |
| macOS 后台辅助服务 | 通过一次管理员安装注册 LaunchDaemon，经本地 IPC 接收启动、查询、停止请求。独占一个系统级会话，管理 PF、核心、DNS、网络变更和中断恢复。 |
| Xray | 用辅助服务传入的 utun 描述符接收并转发数据。由辅助服务配置会话路由、监督退出和清理残留。 |

辅助服务校验本地调用者和会话归属。高权限路径使用安装在受保护目录的固定版本核心和资源，独立校验允许的入站、出站和路由字段。运行配置仅会话可读，日志隐去节点凭据。下一阶段须在隔离环境验证 PF 对既有流量状态的处理，并验证节点例外可限制在专用套接字身份上。Xray 的 Darwin 实现可以接收已打开的 TUN 文件描述符，初始化路由、网卡的职责由辅助服务承担时可据此评估让转发核心以专用非特权身份运行。[固定版本的 Xray Darwin 实现](https://github.com/XTLS/Xray-core/blob/v26.11.9/proxy/tun/tun_darwin.go) · [Apple PF 技术说明](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api)

## 路由与 DNS

1. 启动前记录物理出口、网络服务标识和已有路由。选择可用的 utun 名和与当前网络无冲突的隧道地址。首轮实机试验只接管测试目标的 IPv4 和 IPv6 前缀，验证后再测试双栈默认路由。
2. 在路由切换前确定物理接口。将节点解析为拨号 IP 后保留 TLS serverName、WebSocket Host 和路径、gRPC authority 及服务名。验证时应覆盖拨号域名与 SNI 不同的配置。缓存失效时仅允许具备独立套接字身份的后台解析器查询当前节点域名，PF 例外限定解析器端点和节点端点。发现其他 VPN 与当前路由冲突时，给出具体冲突并保留已有保护。
3. macOS 需要客户端配置系统 DNS。原型在隧道内指定专用解析地址，将发往该地址的 TCP/UDP 53 请求送给 Xray DNS 出站。DNS 上游及其引导解析独立于系统解析器。已有分域解析配置保留，物理出口的普通外部 DNS 仍受 PF 约束。主接口的本地 mDNS 组播可用于局域网发现。
4. 通过 SystemConfiguration 的独立临时条目指定会话解析器。只有当系统将其列为首选，且通过隧道对该解析器的查询获得回应后，才确认 DNS 已就绪。隔离验收还要从应用侧验证默认系统查询的实际出口、策略冲突和崩溃后的清理。应用自带的加密 DNS 作为普通网络连接经过代理。
5. 节点域名引导查询当前使用 Cloudflare 的 DoH 端点。独立服务 UID 只获得该端点的 TCP 443 例外，并只查询当前节点的 A/AAAA。隧道就绪前移除此例外。隧道内的 A/AAAA 使用 Cloudflare 的 IPv4 和 IPv6 上游，HTTPS、SVCB、TXT 等其他查询保留原报文并发送到首选上游。两类查询都通过 VMess 节点转发。[DoH 接口](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/) · [Xray DNS 出站](https://xtls.github.io/en/config/outbounds/dns.html)

## 生命周期与恢复

| 时机 | 行为与完成条件 |
| --- | --- |
| 预检 | 核对本地调用者、核心安装路径和版本、节点配置及 PF 入口。首次切换前，以 `pfctl -n` 检查基线规则、以 Xray 的 `run -test -c` 检查配置结构。预检通过后结束普通连接。在 PF 生效后解析真实节点，并核对最终生成的配置。 |
| 启动 | 先记录会话及系统状态，再安装 PF 阻断、处理旧状态和验证保护，最后启动核心。确认进程、路由和实际 DNS 解析后通知 Qt 已连接。 |
| 主动关闭 | 停止核心并恢复本会话修改的 DNS 与路由，最后解除阻断。恢复只触及本会话创建且仍匹配的条目。 |
| 异常 | GUI 或核心退出时保留 PF 阻断。辅助服务重启时根据当前开机标识、会话记录和实际规则确认保护状态。节点记录缺失或损坏时，请在「保护未核验」状态下主动关闭旧保护。核心不可用时，后台服务仍可接受关闭请求。 |
| 换节点、换网、休眠唤醒 | 在阻断持续生效时串行重建出口、节点地址和 DNS。即使主接口暂时不可确定，物理接口也可交换 DHCP 和 IPv6 邻居发现报文。运行中的路由或解析器被替换时自动重连。 |

辅助服务在本次开机的受保护目录中原子保存用户意图、PF 规则及启用引用，并在启动时核对记录。开始保护前另发布一个不含节点信息的标记。即使服务正在重启、控制套接字暂时不可用，GUI 也能据此暂缓普通代理自动启动。退出保护并读回规则后移除标记。隧道路由随专用 utun 描述符回收，DNS 使用独立临时条目。隔离验收包含在网络变更前后逐步终止进程，以覆盖「系统操作已完成、结果尚未写回」的窗口。

## 代码接入位置

- [ConfigHandler.cpp](../../src/core/handler/ConfigHandler.cpp) 将所选节点传给后台服务，托盘通过本地控制协议展示就绪及失败状态。开机内的 TUN 意图由辅助服务保存。
- [config.go](../../src/platforms/macos/tun/config.go) 根据节点出站生成独立的 TUN 运行配置。普通模式继续使用原有节点和分组配置。
- [V2RayKernelInteractions.cpp](../../src/core/kernel/V2RayKernelInteractions.cpp) 从核心版本输出识别 Xray，选用对应配置检查及启动参数，并传播进程错误。TUN 后台服务还要用网卡、路由和 DNS 的实际状态判定就绪。[Xray 命令说明](https://xtls.github.io/en/document/command.html)

## 分阶段验收

| 阶段 | 可判定的结果 |
| --- | --- |
| 基线 | 在隔离配置目录完成 Qv2ray 构建。对同一受控节点，先用本地 Xray 的普通代理模式完成 HTTPS 请求、UDP 请求与回应，记录服务端所见流量。 |
| 独立断线保护 | 在隔离环境验证双栈、既有连接、换网、辅助程序退出、局域网和紧急解除。用物理出口抓包与受控公网对端记录确认阻断。 |
| 限定路由及全机原型 | 在独立阻断通过后测试限定路由，再覆盖双栈公网。关闭系统代理并检查公网 TCP、UDP、系统 DNS 经代理，局域网可用。 |
| 故障恢复 | 分别强制终止 GUI、Xray 和辅助服务。确认故障、切换和退出 GUI 时持续阻断公网，主动关闭、紧急解除和重启后的状态符合约定。 |
| 本机日用 | 使用旧配置验证普通模式。验证管理员安装、首次连接和卸载，再确认所测 macOS 版本和架构。 |

## Linux 前置验证

可在独立的 Linux 环境运行共享 Go 测试，覆盖 VMess 配置转换和会话状态机。规则生成用例只检查生成内容和约束。可选的 Xray 测试使用固定版本的 Linux 二进制读取合成配置，检查 TCP、WebSocket、gRPC 和 DNS 配置能否被核心接受。测试不会启动 TUN 网卡，也无需真实节点凭据。[Xray 配置测试入口](https://github.com/XTLS/Xray-core/blob/v26.11.9/main/run.go#L69-L91)

```sh
cd src/platforms/macos/tun
go test -race ./...
QV2RAY_TEST_XRAY=/absolute/path/to/xray go test -v -run '^TestXrayAcceptsGeneratedTUNConfig$' .
```

Linux 也可以构建 Qt 客户端并跑现有 CTest，先排查普通模式的共用代码回归。Linux 证据覆盖共享代码和核心配置。Qt 的 macOS 交接、PF 的执行效果、LaunchDaemon、utun 路由和系统 DNS 恢复在下节验收。

要重复运行实际转发验证，用下面的脚本。它需要 Go、Python 3、OpenSSL、iproute2、util-linux、`/dev/net/tun` 和创建网络命名空间及虚拟接口的权限。每轮使用新的客户端和服务端命名空间以及合成节点，自动清理进程和临时凭据。可选的第二个参数是日志的父目录，脚本为每轮创建新的子目录。[Linux TUN 回归入口](../../tools/linux_tun_regression.sh)

```sh
bash tools/linux_tun_regression.sh /absolute/path/to/xray ./linux-tun-results
```

脚本分别验证 TCP、WebSocket+TLS 和 gRPC+TLS。每种传输都必须通过 IPv4/IPv6 TCP 和 UDP 回显，以及通过 TCP 和 UDP 查询 DNS A、TXT。TLS 用例只给本次实验客户端加载临时证书，继续校验证书，系统信任库和宿主机路由由原环境管理。

2026-11-29 在 CentOS Stream 10 x86_64 验证。Go 1.26.11 下的竞态测试和 Xray 26.11.9 配置检查通过，共 17 个顶层用例。Qt 5.15.18 构建及 6 项 CTest 全部通过。两个独立的 Linux 网络命名空间使用合成 VMess 节点实测 TCP、UDP、WebSocket+TLS、gRPC+TLS 出站，覆盖 IPv4/IPv6 TCP 和 UDP 回显，以及 TCP/UDP DNS 的 A 和 TXT 查询。TLS 实验添加了本轮生成的测试证书，证书校验保持开启。

## 隔离 macOS 验证入口

[macOS TUN 实现](../../src/platforms/macos/tun) 包含节点配置转换、PF 规则和控制器、会话状态与恢复、权限校验后的 IPC、utun 路由、临时系统 DNS、节点引导查询及非特权 Xray 进程。Qt 托盘连接同一控制协议。[tun_lab.py](../../tools/tun_lab.py) 提供普通 VMess 连通性和独立 PF 实验。[macos_tun_service.py](../../tools/macos_tun_service.py) 提供隔离 VM 的安装、卸载与控制台恢复。

在隔离 Apple Silicon macOS VM 的仓库根目录准备 Go、CMake、Ninja、编译器、Qt 5（含 Svg 和 LinguistTools）、gRPC、Protobuf 和 OpenSSL。让 `protoc` 与 `grpc_cpp_plugin` 出现在 VM 的 PATH 中，并将 `QV_VM_QT5_PREFIX` 和 `QV_VM_DEPS_PREFIX` 设置为 VM 内的实际安装前缀。以下命令使用同一轮的临时目录保存辅助程序、Qt 构建和空白用户配置。CMake 4 通过命令行指定策略最低版本，以配置仍声明较旧版本的子模块。[CMake 策略变量](https://cmake.org/cmake/help/latest/variable/CMAKE_POLICY_VERSION_MINIMUM.html)

```sh
git submodule update --init --recursive
vm_output="$(mktemp -d "${TMPDIR:-/tmp}/qv2ray-tun-vm.XXXXXX")"
export QV2RAY_CONFIG_PATH="$vm_output/profile"
(
  cd src/platforms/macos/tun &&
    go test -race ./... &&
    go build -o "$vm_output/qv2ray-tund" ./cmd/qv2ray-tund
)
cmake -S . -B "$vm_output/gui" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="${QV_VM_QT5_PREFIX:?};${QV_VM_DEPS_PREFIX:?}" \
  -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
  -DQV2RAY_AUTO_DEPLOY=OFF -DQV2RAY_USE_V5_CORE=ON -DBUILD_TESTING=ON
cmake --build "$vm_output/gui" --parallel
ctest --test-dir "$vm_output/gui" --output-on-failure
```

在 VM 中以普通用户运行 `"$vm_output/gui/qv2ray.app/Contents/MacOS/qv2ray"`。先验证原普通代理，再用受控的 VMess 节点配置或经用户同意带入的现有节点文件运行如下命令。替换占位路径与地址，保留测试端日志，并用普通用户启动本地 Xray。

```sh
python3 tools/tun_lab.py vmess-check --xray ./xray --profile ./vmess.qv2ray.json --run
curl --fail --max-time 10 --proxy socks5h://127.0.0.1:10808 https://<controlled-https-host>/
python3 tools/tun_lab.py socks-udp --echo-address <controlled-ipv4-address> --echo-port <echo-port>
```

从 VM 控制台确认网卡和本地子网，先做语法检查，随后在持续向受控公网对端发送 TCP、UDP、DNS 探针的同时启用实验。另开监控口采集 IPv4 和 IPv6 数据，并在开启前建立长连接，以验证旧 PF 状态不会绕过规则。下列示例中的接口与网段须换为 VM 的实际值。激活时会刷新 VM 的 PF 连接状态。

```sh
sudo python3 tools/tun_lab.py pf-experiment --isolated-macos-vm --interface en0 --lan 192.168.64.0/24
sudo python3 tools/tun_lab.py pf-experiment --isolated-macos-vm --interface en0 --lan 192.168.64.0/24 --activate
sudo python3 tools/tun_lab.py pf-release --isolated-macos-vm
```

实验会在正常结束和收到可捕获的退出信号时清理规则。强制终止实验进程后，从 VM 控制台执行 `pf-release`，并确认正常公网流量恢复。隔离验证需保留实验开始、结束时间，出口抓包和对端日志作为验收证据。

## 后台服务安装与端到端验收

完成独立 PF 阻断实验后，在带快照和控制台的 Apple Silicon macOS VM 准备两个专用本地服务账户。每个账户有独立 UID 和主组，主目录为 `/var/empty`，登录 shell 为 `/usr/bin/false`。以登录用户的名字替换示例中的 `vmuser`，准备同一架构的 Xray 26.11.9 和本页构建的服务程序。

```sh
sudo python3 tools/macos_tun_service.py install --isolated-macos-vm \
  --daemon "$vm_output/qv2ray-tund" --xray ./xray --owner vmuser \
  --core-user _qv2ray_xray --resolver-user _qv2ray_dns
```

首次对受控前缀验收时，安装命令额外传入 `--capture-prefixes`，值为测试目的地址的 IPv4 和 IPv6 前缀，以逗号分隔。安装会暂存启动任务及专用 PF 入口。重启 VM 后由系统加载入口，启用 TUN 后才添加阻断规则。控制器要求专用锚点位于实际 PF 根过滤规则首位，且非回环接口没有启用跳过。首次启用及规则切换清理本机及会话端点相关的既有 PF 状态。任何仍可能绕过规则的状态会导致保护核验失败。

在 VM 的 Qt 托盘选择已验证节点并启用。分别验证受控前缀、全机 TCP/UDP、系统 DNS 和 IPv6。确认崩溃后控制器恢复 PF，路由、DNS 和核心资源随后重建；主动关闭时，各项资源应在 PF 规则解除前清除。另测 PF 入口错位、非回环接口跳过、DNS 首选项竞争、默认路由冲突、节点切换、换网、休眠和已有长连接。全机验收使用省略 `--capture-prefixes` 的安装配置。

DNS 转发验收用确实配置了 TXT、HTTPS 或 SVCB 的受控域名。向本次会话在 `scutil --dns` 中列出的虚拟解析地址分别发送 UDP 和 TCP 查询，核对实际记录内容，并检查物理接口没有把这类 DNS 查询直接发往上游。

从 VM 控制台查询后台服务状态，将输出的 Unix 时间戳与出口抓包和对端日志对照。以下命令应在对应的启停操作之后执行。状态回复可说明服务何时确认启动和恢复，断线期间是否有公网直连以物理出口抓包及受控对端记录为准。

```sh
python3 tools/tun_lab.py service-status --isolated-macos-vm --expect connected
python3 tools/tun_lab.py service-status --isolated-macos-vm --expect disabled
```

如果系统代理无法连接或 GUI 不可达，从 VM 控制台执行恢复命令。恢复会停止 LaunchDaemon 并解除本次开机的专用规则。PF 启用过程中发生崩溃时，恢复会读取已捕获的启用令牌。若进程在返回令牌前终止，工具将报告引用状态不明，此时在 VM 控制台用 `pfctl -s References` 核对。卸载还会移除安装文件及 PF 配置中的专用入口。专用账户由 VM 管理员管理。

```sh
sudo python3 tools/macos_tun_service.py recover --isolated-macos-vm
sudo python3 tools/macos_tun_service.py uninstall --isolated-macos-vm
```

如果辅助程序无法启动或 PF 引用记录损坏，VM 控制台还可只解除 Qv2ray 的 PF 锚点。该操作先停止任务，等相关 utun 退出并保存关闭意图，然后清空并读回专用锚点。PF 启用引用留给管理员依据 `pfctl -s References` 核对。

```sh
sudo python3 tools/macos_tun_service.py recover --isolated-macos-vm --anchor-only
```

验收这条分支时，在已启用保护的 VM 中先保留 PF 锚点与引用，再让辅助程序不可执行。恢复后确认专用规则为空，其他锚点和启用引用仍然存在。修复辅助程序后，在同一次开机中重启服务，确认旧节点没有自动重新接管网络。

普通代理交接验收同时打开 Qv2ray 的自动连接和自动设置系统代理。TUN 在线后终止辅助服务，在套接字不可用且保护标记仍存在时重启 GUI，确认普通代理没有接管。服务再次确认 TUN 在线后，检查上一条普通代理及其本次设置的系统代理已退出。执行控制台解除后，确认旧套接字与标记均清除，普通模式可重新启用。

附加恢复场景先停止 VM 中的 LaunchDaemon，保留该开机的 `pf.json`。对节点意图文件分别测试缺失和损坏，再重新启动服务。确认状态为 `protection-unverified`，界面仍可请求关闭。另测核心文件不可用时，控制通道仍能处理关闭。用退出码、PF 规则和令牌读回确认只解除了本次会话的保护。
