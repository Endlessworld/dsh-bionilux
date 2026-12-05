## 修复

- **loader 注入 SIGSYS 入口 stub**（`cargo xtask loader`）：Android app 域的 seccomp 会把 glibc 装载期的系统调用变成 `SIGSYS`，进程在 `main()` 之前就被打死。此前只能靠 `run_traced()` 的 ptrace 盯住 launcher 自己的进程树；不经 launcher、直接用 loader 启动的 glibc 程序完全裸奔。现在 loader 在 `e_entry` 处被写入一条分支，进 stub 装好 `SIGSYS` handler 后再执行原首指令、回到 `e_entry+4`；`e_entry` 字段本身与 phdr 表一律不改（改 `e_entry` 会让 `<loader> prog` 这种形式 SIGSEGV）。真机 A/B：原版 loader 装载 glibc 程序 `RC=159`（128+SIGSYS），打桩后 `RC=0`。x86_64 暂不注入（需指令长度解码搬移首指令）。
- **发布 rootfs 在构建期就带 Android 的 ldconfig divert**（`prepare-rootfs.sh --android`）：`libc-bin` 的 dpkg trigger 执行静态 `/usr/sbin/ldconfig`，preload 管不住它，在 app 里 `apt-get install` 会去写宿主只读的 `/etc`。真机对照：未 divert 时 `Can't create temporary cache file /etc/ld.so.cache~: Read-only file system`（RC=1），divert 后 RC=0，cache 在 rootfs 内重建（4211 → 14223 字节）。
- **ldconfig adapter 在 guest 里解析路径失败**：adapter 用 `readlink -f` 做物理路径校验，而它在 guest 里运行时 preload 会把物理 rootfs 路径映射回 guest 路径，导致解析失败、直接 `cannot resolve <rootfs>/etc` 退出（RC=2）。宿主测试覆盖不到（测试会清掉 `BIONILUX_*`），只有真机才暴露。现在解析失败时按原样返回，上层的「必须以 rootfs 开头」检查继续生效。
- **安装器：崩溃后不再删掉唯一的旧副本**（`cleanup_staging`）：`<id>.old` 只在 `<id>` 已就位时才是多余的；若上次在 `slot → .old` 与 `staging → slot` 之间被杀，它是唯一副本，现在不会被清掉。
- **安装器：续传与重试更严谨**：206 必须校验 `Content-Range` 的起点与总量，不符则重新发无 Range 请求（不把错位字节 append 进去）；408/429/5xx 才重试，其它 4xx 立即失败并带上状态码；内容校验失败不再整包重下；错误文案不再声称“临时文件保留”除非它真的还在。升级时保留 guest 的 `/root` 与 `/home`（符号链接原样搬、特殊文件跳过；旧家目录不是目录时拒绝安装而不是静默丢数据）。
- **launcher：ptrace supervisor 三处加固**：`traceme`/`setoptions` 失败不再静默；只在没有 tracee 时才退出（否则后台子孙会被 detach 成无人监督）；`SIGSYS` 只在 `si_code == SYS_SECCOMP` 时丢弃，guest 自建 seccomp 沙箱或 `kill -SYS` 的信号原样转发。
- **preload：Android 会 trap 的系统调用直接回 `-ENOSYS`**：`io_uring_setup/enter/register`、`faccessat2`，以及 aarch64 的 `sysinfo`/`syslog`。`syscall()` 的汇编快路径与 C 分派链同时处理，只改一处不生效。

## 其他

- CI：`bionilux-loader-<arch>.so` 改为经 `cargo xtask loader` 产出（直接从 rootfs 拷会把未打桩的 loader 发出去）；rootfs 打包前清理 apt 二进制索引（`pkgcache.bin`/`srcpkgcache.bin`）并断言归档里没有；依赖下载与安装拆成两段超时（240s download-only + 420s install）。
- 清单 `minMobileVersion` 调整为 `0.0.0`：校验逻辑已在消费方就位，但 app 版本与清单下限尚未对齐，先不拦截。
- 版本号 0.12.2。launcher / preload / rootfs / node / backend 资产重建。
