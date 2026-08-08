# popsicle T5M 移植调试现状（App 闪退问题）

> 最后更新：2026-08-08
> 项目：popsicle - CVE-2026-43499 Android 本地提权漏洞利用
> 适配设备：Redmi T5M (dash) / MT6991 / Linux 6.6.118-android15
> 制作者：酶游明 (Enzymeym)，酷安：Enzymeym

---

## 1. 问题描述

Exploit（`preload.so`，通过 `LD_PRELOAD` 注入 `/system/bin/true` 触发）执行后**能够成功提权**（uid=0、root 生效、嵌入式 su daemon 安装成功），但会造成内核"半崩溃"：

- 新启动的 Android App 全部闪退，无法完成 Framework 初始化；
- 原本有后台留存的应用与部分系统应用可以继续运行；
- KernelSU（ksu）提示提权失败；
- **重启后一切恢复正常**。

说明是内核 RAM 中的**持久性损坏**（重启清空内存即恢复），与引导加载器无关（见 §5）。

## 2. 已实施修复与结果

| 轮次 | 修改内容 | 位置 | 结果 |
|---|---|---|---|
| 1 | 交换 `cred` / `real_cred` 写原语执行顺序，避免 rb 树操作污染全局 `init_cred` | `main.c` `run_direct_root_stage()` | ❌ 仍崩溃 |
| 2 | 删除 `selinux_state` 直接写入 + 删除 `direct_reload_selinux_policy()`，改用 selinuxfs `/sys/fs/selinux/enforce` 正规写入 permissive | `main.c` `set_selinux_permissive()` | ❌ 仍崩溃 |
| 3 | 捕获 exploit 前的原始 boot_id，拿到 root 后用写原语把被 SLIDE 写坏的 16 字节 boot_id 缓冲区写回并回读校验 | `main.c` `save_boot_id()` / `restore_boot_id()` | ❌ 点击 App 仍闪退 |

当前最新构建产物：

```text
source/build/bin/preload.so
SHA256: 89DAA2C7C81F56B9816D095B9E810124AF2303614DE95A01D01183861FE98B3A
```

## 3. 技术背景（本 exploit 的持久性破坏来源）

### 3.1 利用链概览

1. **SLIDE（KASLR 泄露）**：`pselect()` 栈覆盖 + `futex_wait` 的 `rt_mutex_waiter` 栈布局重叠，伪造 waiter 树节点，触发 rb 树遍历/旋转，把内核函数指针写入 boot_id 数据缓冲区，通过读取 `/proc/sys/kernel/random/boot_id` 泄露 `nfulnl_log_packet` 地址 → 计算 `stext`（KASLR base）。
2. **写原语（shape=0/1）**：`sched_setattr` 触发 PI 链遍历（`rt_mutex_enqueue_pi` / `rt_mutex_enqueue` + `rb_insert_color`），借助伪造的 waiter 树指针（`parent = target - 8; right = value; left = 0`）向任意内核地址写 8 字节。
3. **提权**：写 `current->cred` / `current->real_cred` 为 `init_cred` → root。
4. **SELinux**：写入 `/sys/fs/selinux/enforce` 置为 permissive。
5. **su daemon**：安装到 `/apex/com.android.virt/bin/su`，socket 位于 `/data/local/tmp/temp_su.sock`。

### 3.2 关键地址（target.h）

```text
INIT_CRED_OFF            0x02150788
SELINUX_STATE_OFF        0x0237a378
SLIDE_NFULNL_LOGGER_OFF  0x02132278
SLIDE_LOGGERS_0_1_OFF    0x021321c0   /* nfulnl_logger - 0xb8（nf_logger 数组区） */
SLIDE_RANDOM_BOOT_ID_DATA_OFF 0x02259c60  /* random_table + 0x108，boot_id 数据缓冲 */
SLIDE_SYSCTL_BOOTID_OFF  0x0239b370   /* 注释声称用于恢复，实际从未使用（死代码） */
TASK_CRED_OFF            0x820
TASK_REAL_CRED_OFF       0x818
```

## 4. 根因分析

### 4.1 崩溃与 lk（bootloader）无关

- lk（Little Kernel）只在开机阶段运行，exploit 全程在用户态 + 内核内存操作（pselect/futex/skb/SELinux），不触碰 boot 分区与 lk 的代码/数据。
- 设备在 exploit 后能正常点亮、解锁、进桌面，重启即恢复——若 lk 被破坏，表现是卡 Logo / 无法进 fastboot / 变砖。
- "新 App 闪退 + 重启恢复"正是**内核 RAM 持久性损坏**的典型特征。

### 4.2 持久性损坏清单

exploit 结束后、重启前，内核中残留的改动：

| # | 内核状态 | 说明 | 恢复状态 |
|---|---|---|---|
| 1 | boot_id 数据缓冲区（`random_table + 0x108` 的 16 字节） | SLIDE 阶段被当作 rb 节点写入内核指针（泄露用） | ✅ 第 3 轮已实现写回 |
| 2 | **nf_logger / nfulnl_logger 区（`SLIDE_LOGGERS_0_1`）** | SLIDE 树旋转时 `__rb_change_child()` 会把节点指针写进该数组槽位 | ❌ 未恢复（最大嫌疑） |
| 3 | **SELinux enforcing 全局标志** | 运行时写入 `/sys/fs/selinux/enforce=0` 置 permissive | ❌ 未恢复 |
| 4 | random_table 相邻 sysctl 条目 | boot_id 缓冲区附近的 sysctl 表项可能被连带写坏 | ❌ 未恢复 |

### 4.3 重要发现

- **恢复代码缺失**：`target.h` 中 `SLIDE_SYSCTL_BOOTID` 注释声称"SLIDE 覆盖后用于恢复 boot_id data 指针"，但**整个代码库没有任何调用点（死代码）**。SLIDE 造成的 `.data` 损坏从未被恢复，直到重启。
- **README 自认固有**：`README.md` 明确记载"利用完成后新启动的 Android App 无法完成 Framework 初始化造成闪退；重启后恢复"，即原版 popsicle（6.12.23）同样存在此行为，作者未修复。
- **fake 堆结构不残留**：写原语遗留的 fake_task/fake_w0 所在 SKB 堆页，在 direct 子进程退出时随 reclaim socket 关闭而释放，可排除。

## 5. 当前待验证项（需要设备侧日志）

已向用户请求以下诊断数据，用于把剩余损坏点（§4.2 中 #2/#3/#4）逐个定位：

```sh
# 1) 确认第 3 轮修复是否真正生效（boot_id 恢复 ok=1 才算成功）
adb shell 'LD_PRELOAD=/data/local/tmp/preload.so /system/bin/true 2>&1 | grep -aE "saved pre|restore boot_id|selinux=|root-summary"'

# 2) exploit 结束后立即检查三处内核状态
adb shell cat /proc/sys/kernel/random/boot_id
adb shell cat /sys/fs/selinux/enforce
adb shell cat /proc/sys/net/netfilter/nf_log/2   # 若卡住/乱码 → 实锤 nf_logger 损坏

# 3) 抓闪退 App 的报错
adb shell 'logcat -d | grep -aE "FATAL|Force finishing|am_crash|SELinux|avc:" | tail -n 50'
adb shell 'dmesg | tail -n 80'
```

### 5.1 SELinux 隔离实验（30 秒）

```sh
adb shell setenforce 1   # exploit 完成后手动恢复 enforcing，再点 App
```

- 设回 1 后 App 正常 → 问题出在"运行时切 permissive"这一操作本身，修复方向：su daemon 就绪后把 enforcing 恢复为 1。
- 仍闪退 → 与 SELinux 无关，锁定 nf_logger / random_table 损坏，再按日志做定向恢复。

## 6. 下一步计划

1. 收集 §5 的设备侧日志，确认损坏点。
2. 若为 nf_logger：用写原语把 `SLIDE_LOGGERS_0_1` 槽位恢复为原始指针（需先确定原始值，例如 slot 0 = `&nfulnl_logger`，slot 1 = NULL）。
3. 若为运行时 permissive：su daemon 安装完成后调用 `setenforce 1` 恢复 enforcing，验证 App 启动恢复。
4. 若为 random_table 相邻条目：读取并比对原始值后定向恢复。
5. 修复后重新编译、上机验证（boot_id 恢复 + 新损坏点恢复后 App 正常启动）。
6. 更新 `README.md` 中关于固有行为的说明。

## 7. 文件与构建

```text
source/src/main.c        # 核心流程 + 3 轮修复（cred 顺序 / selinux sysfs / boot_id 恢复）
source/src/fops.c        # pselect fdset 写原语路由
source/src/pipe.c        # direct 写原语执行器（fork 子进程 + SKB 堆风水）
source/src/slide.c       # SLIDE KASLR 泄露
source/src/util.c        # SKB payload / 堆页构造
source/src/target.h      # 内核符号与结构体偏移
source/src/preload.c     # LD_PRELOAD 入口 + su 安装
source/build_preload.bat # Windows 构建脚本（NDK r27c）
source/Makefile          # 构建入口（Linux/macOS）
```

构建命令（Windows）：

```bat
cd source && build_preload.bat
```

产物 SHA256 见 §2。
