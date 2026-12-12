# Qv2ray AIO 第二轮稳定性更新与验收记录

2026 年 12 月 12 日，基线 `0b49439`，构建号 `8cabfe83bd8dbc0ca0416758`。适用于 Apple Silicon、macOS 26.0 及以上。内置 Xray 26.11.9。

## 升级与使用

升级前请断开 TUN 并退出 AIO，保留配置目录。建议先备份重要节点。旧版本已覆盖的 UUID 或密码无法从现有配置可靠还原，请以原始订阅或备份为准。

- **更新订阅**时，相同名称和地址的不同账号各自保留本地 ID、统计和跨分组引用。SIP008 支持按同一订阅源和协议下的唯一节点 ID 轮换密码。订阅地址或类型变更后，旧映射失效。没有稳定来源 ID 且凭据变更时会新增节点。
- **部分更新**只增改校验通过的节点。无效、重复或身份不明确的条目会列出数量、位置和脱敏原因。只有完整更新才会询问是否移除下架节点。在用节点保留到断开后的下一次完整更新。身份确认后的在用节点修改会保存，重连时生效。
- **混合 SSD** 链接逐台解析。第 2 条链接中的第 3 台服务器会标为 `2.3`。主动过滤的条目不计入解析失败。
- **重新连接**会优先使用当前运行的节点和模式。断开后，明确执行 `--reconnect` 可恢复上次成功连接的节点、分组和模式。勾选框待用状态与连接历史分开。首次升级时若缺少模式记录，请手动连接一次。原分组或节点不可用时需重新选择。
- **旧版 VMess WebSocket TLS 链接**只有缺少 `sni` 字段时，才从有效的 Host 域名推断 SNI，并去掉端口。明确留空、独立 SNI 和新版链接保留原意。不会批量重写已存配置，也不会放宽证书校验。

应用已在运行和冷启动时均可使用同一条命令。冷启动明确重连优先于自动连接。若上次使用 TUN，这条命令会请求恢复 TUN。服务状态未知、保护待处理或正在切换时不会改用普通代理。

```sh
"/Applications/Qv2ray AIO.app/Contents/MacOS/qv2ray-aio" --reconnect
```

## 隔离验收

在 macOS 26.5.2 上使用临时目录、合成节点和本地回环服务。未安装安装包、读取真实订阅或启动真实系统隧道，未修改系统代理、PF、DNS 或路由。

| 检查 | 结果 |
| --- | --- |
| CTest | 12 个目标、49 个用例全部通过。使用包内 Xray 和外置 V2Ray 4.27.5 时共 1,520 项断言。未提供外置测试核心时，12 个目标也全部通过。 |
| 订阅身份 | 同名同地址、不同 UUID 连续刷新 20 次，交替调整顺序，中途重启，节点、统计和跨组引用均保持对应。重复或校验失败的来源 ID 不会被复用同一密码的无 ID 条目接管。 |
| 订阅事务 | 覆盖密码轮换、无效 SIP008、混合 SSD、部分失败、下架确认、并发更新、写入失败和中断恢复。使用包内 Qt、两个内置插件和 Xray 独立复跑 719 项订阅断言。 |
| 在用节点 | 两个本地监听端口验证在用代理刷新订阅后继续访问原端口，明确重连后才切换到新端口。 |
| TLS | 读取 Xray 发出的 5 组 ClientHello，核对缺省 SNI、带端口 Host、IP、明确留空和独立 SNI。测试服务在读取 ClientHello 后结束握手。 |
| 模拟 TUN | 离屏 Qt 界面和模拟后台完成 20 轮连接及断开。覆盖勾选待用、忙时拒绝、在线重连、断开后恢复、切换、流量、日志、HTTPS 失败重试、保护超时、保留会话重开和冷启动优先级。 |
| Go | `go test -race` 通过 44 个顶层测试。`TestInspectHostResidue` 需读取当前主机安装残留，本轮按隔离要求跳过。`go vet ./...` 通过。 |
| 安装包 | 解包后通过主应用、维护工具、两个后台程序和两个插件的签名校验。安装器选择清单可读取，SHA-256 匹配。应用使用本地临时签名，外层安装包未做 Apple 发布签名或公证。 |

### 包内应用的普通代理回环测试

通过 SOCKS、VMess 客户端、本地 VMess 服务端和 HTTP 回显服务验证请求。三组均通过冷启动 `--reconnect`、运行中 `--disconnect` 和 `--reconnect`，并检查启动次数及退出后保存的累计流量。

| 客户端 | 服务端 | 两次退出后的累计字节 |
| --- | --- | --- |
| 内置 Xray 26.11.9 | 内置 Xray | 468 → 1,516 |
| 外置 V2Ray 4.27.5 | 同版本 V2Ray | 669 → 2,093 |
| 外置 V2Ray 4.33.0 | 内置 Xray | 844 → 2,470 |

字节数是本次运行的观测值。回归检查要求计数持续增长。真实 TUN 接管、断线保护及网络恢复仍需在允许切换网络的维护窗口验收。

## 复测

在源码目录中执行。以下命令使用已构建的 Qt 测试程序，安装包只解包到临时目录。真实 Xray 的握手测试依赖 Python 3 标准库。

```sh
qt_build=../build-aio
pkg=../dist/Qv2ray-AIO.pkg
(cd ../dist && shasum -a 256 -c Qv2ray-AIO.pkg.sha256)
python3 -B test/macos/aio_package_smoke.py "$pkg" \
  --subscription-test "$qt_build/test/subscriptions" --recover-index --stats-api --reconnect
```

设置 `xray_release` 为含 Xray 可执行文件和资源文件的目录，`v2ray427` 与 `v2ray433` 为对应版本的可执行文件路径。无需外置核心时可省略相关变量与两条外置核心测试命令。

```sh
export QV2RAY_TEST_XRAY="$xray_release/xray"
QT_QPA_PLATFORM=offscreen QV2RAY_TEST_V2RAY4="$v2ray427" \
  ctest --test-dir "$qt_build" --output-on-failure --timeout 120
(cd src/platforms/macos/tun && env -u QV_AIO_TEST_ORPHAN_OWNER go test -race -count=1 ./... && go vet ./...)
python3 -B test/macos/aio_package_smoke.py "$pkg" --external-v2ray "$v2ray427" --legacy-server --stats-api --reconnect
python3 -B test/macos/aio_package_smoke.py "$pkg" --external-v2ray "$v2ray433" --stats-api --reconnect
```

安装包 `Qv2ray-AIO.pkg` 的 SHA-256 为 `7edc2f3589424589283a5a18fe73dc3869973fea908f2bede1ef308918f76d1c`。
