# 运行时性能优化：当前实现与验证

更新至 2026-12-04。当前 Android 默认开启协商共享通道，关闭 AUTO 短自旋和 CPU 亲和分组；`openat2` 快捷路径在 Android 编译期禁用。本文记录保留实现、复测入口和关键历史结果，原始批次证据保持不变。

**共享通道已通过功能回归，尚无独立整机启动收益证明。** 减少查询或组合变快不能代替单项证据。未修改 DSH、Node、语言模块打包，未增加跨请求目录或 metadata 缓存。

## 当前保留的实现

| 实现 | 范围与边界 |
| --- | --- |
| 可选只读 FD 与定位读取 | 保留授权、直接读取和 broker 回退，以及 offset、dup、关闭语义。历史测量见[项目文件 I/O](android15-project-file-io.md)。 |
| 共享 metadata/close | 合格的 `stat`、`fstat`、`PRIVATE_CLOSE` 请求及应答使用每连接共享页，仍逐个经过原 broker dispatch；不合并请求、不延迟关闭、不扩大工作区权限。 |
| 同请求末段 stat 复用 | 普通 `stat` 复用本次 walker 已成功取得的最终普通文件或目录 metadata，省一次重复 `fstatat`。仅在该请求栈内存活；链接、provider、`.dsh` bind 和 managed-inode 转换仍保留。并发外部修改可能让观察点提前到本次 lookup，不提供原子文件系统快照。 |
| 普通 socket 包提示 | 共享计数仅提示可能有新包。只有自旋时才据此减少无结果的接收探测；当前 AUTO OFF 不能算这项探测收益。提示不替代 socket 数据、SCM_RIGHTS、EOF 或协议校验。 |
| 匿名 UNIX shutdown | 修复 Node stdio socketpair 误报 `ENOTSOCK`：retained FD pin 下仅接受两端无名、已连接的 AF_UNIX socketpair，再校验 `how`；INET 授权及其他 FD 错误不变。属于正确性修复。 |

fork/exec 快照修复保留；研究 launcher、profiler、FD 槽计数、wait-context、owned-disarm、入口 probe、copy/直接收包等实验不纳入生产。

## ELF 子进程 exec 快照输入

fork/vfork-child 通过 sealed memfd 交给 fresh runner 的 ELF 输入，在原 seals、文件类型和长度校验后，仅当文件 **≥4 MiB** 时尝试只读 `MAP_PRIVATE` 映射。更小的文件直接沿用原 `malloc/pread`；大文件映射被拒绝时也沿用该回退。`SUCRUNE_EXEC_SNAPSHOT_MMAP_MIN` 是内部固定常量，不读取 guest 环境变量或程序名。普通顶层首次 `executePath` 和后续 in-place pending exec 仍持有 HEAP 输入。

4 MiB 是本机测量后的保守适用范围，**不是通用性能交叉点**。早期全文件映射的六批样本中，约123 MB的Node受益，而约1.3 MB的Bash及约203 KB的解释器没有可靠收益，Bash并行还出现小幅退步，因此小文件恢复旧复制路径。这六批属于旧全映射方案的A/B对照，不能与最终阈值版混算。

HEAP/HOST_MAPPING由显式owner区分，不按 `s.inherited` 推断释放方式。映射是host临时只读输入，不登记guest VMA；ELF验证和guest PT_LOAD复制保持不变，进入guest前释放。正式产物无映射marker或stagegate。阈值边界、回退、FD/offset/seals、owner释放失败和guest VMA测试在真实Linux内核通过17300个断言，在Android UID2000 helper通过17298个断言；它们不替代普通App验收。

最终阈值诊断版在普通Sugar App中通过：只有123378856字节Node主文件出现mapped/released两条标记，1346480字节Bash和202912字节解释器未尝试映射；inherited Bash→两次pending exec保留PID/cwd/env、ENOENT后成功exec、FD连续偏移，并完成四项回收屏障和同项目复用。最终**无诊断**整合APK `832136622cfc056b233def6d6fb29bde21da2ce4502d68564a4ef25490b71954` 的两工作区37项验收全部通过。成功映射后、guest进入前取消的stagegate测试使用的是**此前全映射诊断版**：准确child PID已reap、四屏障与复用通过；其123 MB Node分支仍满足最终guard，不能把旧诊断APK说成最终阈值APK。

最终无诊断整合包按B–A–B执行，每个程序/模式每批3个正式样本、另有1个warmup。下表是每行两次子进程启动至stdout/stderr关闭的总耗时中位数（ms），不是单次启动，也不包含顶层Node首次启动：

| 程序 / 模式 | 候选B1 | 基线A | 候选B2 |
| --- | ---: | ---: | ---: |
| 42字节 true 脚本 / 串行两次 | 74.878 | 78.063 | 74.380 |
| 42字节 true 脚本 / 并行两次 | 44.495 | 42.066 | 44.632 |
| Bash / 串行两次 | 61.447 | 66.161 | 66.596 |
| Bash / 并行两次 | 42.083 | 45.303 | 38.877 |
| Node / 串行两次 | 431.840 | 653.269 | 425.600 |
| Node / 并行两次 | 298.499 | 408.199 | 306.943 |

每个程序/模式，基线A仅3个、候选B合并仅6个原始正式样本。仅就这组样本，Node串行合并中位数为430.054 ms，基线为653.269 ms；并行为304.791 ms，基线为408.199 ms。合并中位数来自原始行，不是对两批中位数取平均，也不代表稳定总体收益。小命令与Bash没有可推广的统一收益，true脚本并行的候选合并中位数44.564 ms反而高于基线42.066 ms。最终APK还包含同期其他已验证运行时变更；这些是完整子进程测量，不是ELF复制阶段的单独耗时，也不是DSH或模型响应速度。

三批结束时记录的policy0/policy6 `scaling_max_freq` 均为2400000/1689600 kHz；B1和A开始为3072000/3801600，B2开始为2400000/3801600。只有批次边界读数，无法证明运行期间同频或确定限制出现的时刻/原因。结果限于一台Android 15 ARM64手机与这些少量样本，不作统计显著性或跨设备保证。完整APK/source/hash、9批原始rows和频率条件、版本分开的App诊断及验收见[ELF快照验证记录](validation/android15-elf-snapshot-20261204.json)。

## 构建默认与可选调度

| 构建选项 | 默认 | 含义 |
| --- | --- | --- |
| `SUCRUNE_BROKER_ACCELERATION` | ON | 启用可协商共享通道；父目录快捷方式另受非 Android 条件限制。 |
| `SUCRUNE_BROKER_SCHEDULER_AUTO` | OFF | 默认阻塞等待，显式开启后使用自适应短自旋预算。 |
| `SUCRUNE_BROKER_AFFINITY` | OFF | 可选地将专用 manager 接收线程分散到允许 CPU 集的子组。 |

CMake、Probe 和官方构建入口默认一致；PowerShell 参数为 `-BrokerAcceleration`、`-BrokerSchedulerAuto`、`-BrokerAffinity`，不读取 guest 环境变量。

显式开启 AUTO 时，预算从 50 µs 起，连续有效命中后可升至 100、200 µs；空闲超过 2 ms 的首次等待不自旋，连续三次耗尽后退避 5 ms。每会话每 10 ms 准入 1 ms、每进程合计 4 ms，可归还未用预留。它们是检查与记账预算，不是受抢占时的硬墙钟保证，也不是跨进程统一的设备 CPU 百分比配额。原 deadline、取消、有限循环与 socket 存活检查保留。

亲和分组仅影响专用 manager 线程，按当前允许 CPU 列表分组，不识别大小核、不独占核心、不改变 guest mask。整个 fork session，包括子 broker/DNS 线程创建，外包 suspend/resume；正常结束恢复 mask。系统若拒绝恢复，较窄 mask 仍可能留下并被新线程继承。实测分组生效但没有收益，因此默认关闭。策略没有前后台或温度回调，不能称为温控感知。

## 共享协议与生命周期

实现见 `native/broker_channel.c`、`native/broker_transport.c`。每个 manager broker 和明确启动的 Linux client 分别持有 channel、共享页、cookie、序号与消费计数。注册表记录当前 FD 与对象；引用计数保护活跃对象，transaction 锁串行化完整 client exchange。必须先解除注册再关闭，避免数字 FD 重用继承旧连接状态。

能力通过原 socket 协商 `SETUP → ACK`。manager 提供固定长度、尺寸已封印的读写 memfd；client 校验文件类型、访问模式、CLOEXEC、尺寸、seals 及初始页。manager 成功发送普通 ACK 应答后才启用共享，client 成功接收后启用。共享请求先复制为私有快照，再校验操作、长度、参数与应答形状；路径、句柄、namespace、写入策略仍由原 broker 验证。该机制不构成已经审计的恶意代码安全边界。

SCM_RIGHTS 被完整丢弃、映射权限拒绝或平台不支持时，只能在共享请求尚未发布前明确 ABORT 并退回普通 socket。畸形帧、错误 FD、错误序号会终止连接。**共享请求一旦发布，超时或断连不会将它重新发到 socket**，避免重复执行。

新 runner exec 使用新注册表，在 metadata 交易空闲时重新协商 manager 页。旧 epoch 的迟到 WAKE 仅在 SETUP 阶段有界排空，ACK 后 cookie 不匹配仍属协议错误。raw fork/vfork 子进程沿用独立 broker 的普通 socket，不访问继承的 Bionic 注册表锁；锁前 PID 检查阻止误用。直到新 runner exec 才可独立协商，不能称所有 fork 路径都已加速。

正常返回时 client 解除注册，manager 关闭 socket 前解除注册。`exit_group` 或取消终止进程时，由 OS 回收其映射，manager 经 socket EOF 收尾。执行环境必须等到 **worker 结束、stdout/stderr EOF、全部 broker completion、stdin feeder 完成** 四项条件满足才可释放；Binder death 不能代替它们。

共享页用 release/acquire 发布，并通过 sleeping 字段的原子交换配合 arm、再次检查、poll、disarm。WAKE 只是唤醒消息，不是业务应答；控制包、EOF 与 FD 仍通过 socket 处理。manager 的 ICMP echo 外层等待先 arm 并检查共享请求：已就绪时执行非阻塞网络 poll，否则正常等待，再 disarm 并进入原接收校验。普通 TCP 测试不能证明这个 `echo_count > 0` 分支正确。

零超时仍可立即读取已经排队的普通帧或已就绪共享应答；没有结果则返回 `ETIMEDOUT`，不阻塞、不重算 deadline。非法包不修改调用方输出，接收后被拒绝的 FD 仍关闭。

## Android 与非 Android 路径解析

首次普通 App 调用 ARM64 syscall 437（`openat2`）被 seccomp 直接以 `SIGSYS / SYS_SECCOMP` 终止，不会先返回 errno；Shell UID 成功和 errno 回退不能证明 App 安全。当前由 `__ANDROID__` 编译期排除整段快捷实现，不探测、不装信号恢复处理器，始终使用原 walker；共享通道不依赖此 syscall。

非 Android 的 `native/pathwalk_fast.c` 仍可尝试无歧义的绝对父路径：单个起始斜杠、普通分量、无 `.`/`..` 和反斜杠，以 `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` 钉住父目录。最后分量、尾斜杠、链接及原错误优先级交回原 walker；失败也回退，不缓存目录或 metadata。**整个 broker family 只要有虚拟 mount/bind，快捷路径就全部禁用**，没有改成仅检查当前路径前缀。上述条件不能解释为 Android 能启用这条路线。

## 关键历史结果与证据

各批次单独保留，不跨批次拼接提速比例。下列均来自一台 Android 15 / ARM64 手机，不是跨设备保证或统计显著性结论。

| 批次 | 结果 | 解释 |
| --- | --- | --- |
| 12 月 3 日首轮 App 集成，AUTO ON | Probe 49 通过、1 已知失败；共享目录、约 31 秒常驻 HTTP 通过；Sugar 两工作区 37 项通过。 | 首轮配置与 APK 属于历史，不能写成当前默认。隔离 worker 实际出现 active/shared-response 诊断，确认共享路线启用。 |
| 同日 CPU 分组 ABBA，各 6 次计时 | affinity OFF/ON 原生中位 602.5/613.5 ms，完整完成中位 675.0/692.5 ms。 | 两者均 shared/AUTO ON；Node 混合热工作负载，不是 DSH 启动或 shared 相对 socket 的对照。观察到分组，但无净收益。 |
| 同日默认 OFF 的后续正式组合 | Probe 49 通过、1 同样失败；Sugar 两工作区 37 项通过；B/C 启动中位 7.818/7.069 秒，各 4 次正式样本。 | 无插桩整包 ABBA，进程冷启动、文件缓存暖；749 ms 是组合差额，不能归给共享、stat 或 AUTO 单项。 |
| 12 月 4 日双配置协议回归 | OFF/ON 各 3 次全部通过，见下表。 | Shell UID 协议正确性证据，不是 App 隔离或启动收益。 |

首轮见[原生证据](validation/android15-runtime-integration-20261203.json)，其中 AUTO ON 是历史配置；后续构建、验收、APK、样本与失败尝试见 Sugar [正式启动复测](../../DSH-Sugar/docs/android15-startup-followup.md)与[验证记录](../../DSH-Sugar/docs/validation/android15-startup-followup-20261203.json)。

必须保留的验收边界：

- `linux_node_owned_proc_stat` 在原基线和候选都失败：期望受限 `/proc` 路径返回 `ENOENT`，实际 `EACCES`，不能称全部 Linux 检查通过。
- Sugar 未连接 scope bus 的普通 control fixture 默认 `SIGTERM` 返回 `ENOTSUP`；最终基线和候选明确用 `SIGKILL` 验证 close/reuse。scope-bus 项目路径支持 TERM，不能泛化为运行时不支持 TERM。
- 共享目录回执曾被宿主解析器误判，已据原始 `PASS shared directory` / code `-1` 更正；该记录与首次 App `openat2` 崩溃均保留。
- 末段 stat 实机回归 157 断言，普通末段真实 `fstatat` 为 1；UNIX shutdown 内核回归 23/23、零跳过，App Node 文件/worker/子进程检查通过。它们不是单项启动收益证明。

## 双配置复测入口

复测说明见 [broker 检查 README](../native/tests/broker/README.md)。`scripts/build-broker-checks.py` 只编译五个产物，记录哈希并检查编译前后输入未变，不安装或运行测试。

同一 fixture 必须跑两种产物：`channel-blocking-test-arm64` 为默认 OFF，`channel-test-arm64` 沿用历史名称、为 AUTO ON。二者共享开启、affinity 关闭，仅 AUTO 宏与输出路径不同；检查两端真实 policy、重连状态和 OFF 零预算。

12 月 4 日顺序为 OFF → AUTO → AUTO → OFF → OFF → AUTO；各次为独立 native 进程，外部强制终止时限 45 秒：

| 配置 | 成功次数 | 每次断言 | 实际自旋次数 |
| --- | ---: | ---: | --- |
| AUTO OFF | 3/3 | 3283 | 0 / 0 / 0 |
| AUTO ON | 3/3 | 3249 | 894 / 361 / 1326 |

OFF 多 34 个零预算断言。每轮 4 组用例、17 个 endpoint 统计完整，退出 0、stderr 空，线程 join、注册表清理、FD 恢复通过，专属目录已清理。覆盖共享/FD、重协商/旧 WAKE、断连复用、零超时与真实 ICMP，详见 README。AUTO 可合法跳过自旋，不能要求必须发生 burst。

补充哈希守卫后重编，五个二进制逐字节相同，未重复设备执行；另三个产物本批只编译，不计实机通过。此次仅改测试/文档，原始回执见[双配置验证记录](validation/android15-broker-dual-policy-20261204.json)。

该 fixture 在 Shell UID 2000 的同进程原生线程间验证协议；同 socket 重协商不等于真实 fork/exec，对端关闭不等于完整 App 取消。普通 App/隔离 worker 的 seccomp、SELinux、共享内存准入和四项回收仍需独立验收。
