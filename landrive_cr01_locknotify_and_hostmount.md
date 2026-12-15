# LanDrive 增量需求变更单（CR-01）：双向占用通知、管理员客户端解锁与宿主机统一挂载

本文档为 `LanDrive_SPEC.md` 的增量变更说明，适用于 Antigravity 已开始开发后的需求追加。**原有架构、PostgreSQL 表结构、100 年自签 TLS 1.3 及防误报构建规范保持不变**，仅按以下要求增量扩展。

## 1. 变更摘要

1. **宿主机统一通过客户端挂载访问**：宿主机本机同样使用客户端连接 `127.0.0.1` 挂载虚拟盘进行日常读写，使宿主机与所有局域网客户端完全纳入同一套 `HandleTable` 管控，无需内核过滤驱动即可实现 100% 双向冲突感知与互解。
2. **宿主机底层文件夹权限隔离策略**：主程序**不自动静默修改** NTFS 拒绝权限（避免触发杀软勒索行为拦截及卸载后锁死目录），改为在 `packaging/tools/` 下提供透明可控的管理员手动隔离/恢复脚本，并建议将数据存放在专用隐藏/非显眼目录。
3. **双向实时占用冲突通知**：当文件发生占用冲突时，服务端实时向**占用方客户端、请求方客户端、以及服务端桌面托盘伴侣**推送通知弹窗（带防抖去重）。
4. **管理员在客户端或服务端统一解除占用**：扩展协议支持管理员账号在客户端直接查看占用并强制解锁，并增加 Windows 资源管理器右键快捷入口。

## 2. 宿主机统一挂载与底层文件夹权限策略

### 2.1 宿主机本机挂载（`127.0.0.1`）
- 服务端宿主机日常访问共享文件时，直接运行本机客户端连接 `127.0.0.1:9443` 挂载为盘符（如 `Z:` 盘）。
- 客户端连接 `127.0.0.1` 时，走完全一致的 `AUTH`、`HandleTable`、锁冲突检测与通知链路，在占用列表中清晰标识客户端主机名及 IP（如 `127.0.0.1 (宿主机)`）。
- 服务端安装包（`server.iss`）在安装完成页提供引导说明，或允许管理员直接同机安装客户端并预设 `127.0.0.1` 连接配置。

### 2.2 底层共享文件夹防直读与权限规避方案
- **严禁在 `landrive-server.exe` 或安装脚本中自动给共享文件夹添加 NTFS `Deny` 权限**（该行为极易触发 Windows Defender / 360 / 火绒的“勒索软件防篡改”拦截，且卸载异常时容易导致管理员自己无法打开文件夹）。
- **推荐默认方案（软隔离）**：
  - 引导管理员将服务端真实共享目录放在专用数据路径下（如 `D:\LanDriveData\shares\`），并在文档中约定宿主机人员统一从客户端挂载盘（如 `Z:` 盘）访问。
- **可选硬隔离方案（独立手动运维脚本）**：
  - 在 `packaging/tools/` 中提供两个独立的 PowerShell 运维脚本（需管理员右键手动执行，不打包进主程序自动调用）：
    - `lock_share_acl.ps1 -Path "D:\LanDriveData\shares"`：使用 Windows 原生 `icacls` 移除 `Users` 组的直接读写权限，仅保留 `SYSTEM`（服务端运行账号）与 `Administrators` 完全控制权，防止普通宿主机账户绕过客户端直接打开底层文件。
    - `restore_share_acl.ps1 -Path "D:\LanDriveData\shares"`：一键恢复标准继承权限，确保任何时候都不会锁死数据。

## 3. 双向实时占用冲突通知设计

### 3.1 新增服务端主动推送帧
在 `shared/protocol` 中新增操作码：

| OpCode | 名称 | 方向 | 载荷字段 |
| :--- | :--- | :--- | :--- |
| `0xF1` | `OP_LOCK_CONFLICT_NOTIFY` | S -> C | `ShareName`, `RelPath`, `ConflictType` (`"NETWORK"` / `"LOCAL_HOST"`), `HandleID`, `HolderUser`, `HolderIP`, `HolderHost`, `RequesterUser`, `RequesterIP`, `RequesterHost`, `LocalProcessName`, `LocalPID`, `Timestamp` |

### 3.2 服务端冲突触发与防抖机制（关键细节）
- 当任意客户端（请求方 B）发起 `OPEN` / `CREATE` / `RENAME` / `UNLINK` 并因锁冲突收到 `ERROR_SHARING_VIOLATION` 时：
  1. 服务端先在 `HandleTable` 中按 `(ShareID, RelPath)` 查找当前持有写锁或冲突锁的活跃句柄（占用方 A）。
  2. 若 `HandleTable` 无记录，则调用只读 Restart Manager API 查出宿主机本地占用进程（`LocalProcessName`、`LocalPID`）。
  3. **通知防抖（必须实现）**：Windows 资源管理器或 Office 打开失败时会在 1 秒内连续重试多次 `OPEN`。服务端必须维护一个轻量内存防抖表（Key 为 `ShareID + RelPath + RequesterSessionID`，TTL **5 秒**），5 秒内同一请求方对同一文件的重复冲突只推送 1 次通知，防止客户端桌面弹窗刷屏。
  4. 通过防抖检查后，服务端并发推送：
     - **给请求方 B**：提示「`<文件名>` 正被 `<HolderUser> (<HolderHost>)` 占用」。
     - **给占用方 A**（若为网络句柄）：提示「`<RequesterUser> (<RequesterHost>)` 正在尝试打开你占用的 `<文件名>`」。
     - **给服务端通知通道**：通过本机 WebSocket（`ws://127.0.0.1:8443/ws/notifications`）广播给已打开的 Web 管理后台与服务端托盘伴侣程序。

### 3.3 解决 Windows Session 0 隔离：服务端托盘伴侣
- 由于 `LanDrive-Server` 作为 Windows 系统服务运行在 Session 0，无法直接向宿主机桌面弹窗，需新增极轻量程序 `server/cmd/landrive-server-tray/`（编译为 `landrive-server-tray.exe`，约几 MB，同样注入 `goversioninfo` 元数据且禁用 UPX）：
  - 随宿主机桌面登录启动，常驻右下角托盘。
  - 连接 `ws://127.0.0.1:8443/ws/notifications` 接收冲突推送，调用 Windows 原生 `Shell_NotifyIconW` 弹出气泡通知。
  - 右键菜单支持：「打开 Web 管理后台」、「查看当前文件占用」、「退出托盘（不影响后台服务）」。
- 客户端同样使用 Windows 原生 `Shell_NotifyIconW` 气泡通知，确保 **Win7 / Win10 / Win11** 样式正常、零额外依赖。

## 4. 管理员账号在客户端或服务端统一解除占用

### 4.1 新增管理员 RPC 指令
在 `shared/protocol` 中新增两条指令，**服务端必须严格校验当前会话 `Session.Role == "admin"`**，普通账号调用一律返回 `ERR_PERMISSION_DENIED`：

| OpCode | 名称 | 方向 | 说明 |
| :--- | :--- | :--- | :--- |
| `0x30` | `LIST_LOCKS` | C -> S | 可选参数 `RelPath`（为空查全部，非空查指定文件/目录）；返回活跃网络句柄列表及宿主机本地只读占用进程（如有） |
| `0x31` | `FORCE_UNLOCK` | C -> S | 参数 `HandleID`；服务端校验管理员权限 -> 从 `HandleTable` 移除并调用 `CloseHandle` -> 向被解锁客户端推送 `OP_HANDLE_REVOKED` -> 异步写入 `FORCE_UNLOCK` 审计日志（记录操作管理员、目标用户、文件路径） |

### 4.2 客户端管理员解锁交互
1. **托盘「文件占用管理」入口**：
   - `AUTH` 响应中返回当前账号的 `Role` 字段。
   - 若 `Role == "admin"`，客户端托盘菜单显示 **「查看/解除文件占用」**；点击后弹出轻量列表窗口，展示占用文件、占用人、IP/主机名、打开时间，每条支持点击 **「强制解除占用」**（带二次确认提示“强制解除可能导致对方未保存内容丢失”）。
   - 普通用户登录时隐藏解锁按钮（仅可查看冲突通知，不可强解）。
2. **资源管理器右键快捷菜单（客户端安装包注册）**：
   - `packaging/client.iss` 安装时在注册表 `HKCU\Software\Classes\*\shell\LanDriveInspectLock` 注册右键菜单 **「LanDrive：查看/解除占用」**（写 `HKCU` 即可，降低杀软敏感度）。
   - 点击右键菜单时执行 `landrive-client.exe --inspect-lock "%1"`，通过本机命名管道/本地环回通知正在运行的托盘主进程：
     - 若路径不在当前挂载盘符下，提示「该文件不属于 LanDrive 挂载盘」。
     - 若在挂载盘符下，自动将其转换为相对路径并调用 `LIST_LOCKS`（或查看当前冲突信息），弹窗展示占用者；若当前为管理员账号，直接在弹窗中提供 **「强制解除占用」** 按钮。

## 5. 建议新增的目录文件

```text
landrive/
├── server/
│   ├── cmd/landrive-server-tray/    # 新增：服务端桌面托盘伴侣（接收本机 WS 冲突通知并弹窗）
│   └── internal/notify/             # 新增：冲突防抖器（5秒TTL）+ WebSocket/长连接双向广播器
└── packaging/
    └── tools/
        ├── lock_share_acl.ps1       # 新增：管理员可选手动收紧底层目录 NTFS 权限脚本
        └── restore_share_acl.ps1    # 新增：一键恢复目录默认 NTFS 权限脚本
```

## 6. 直接发给 Antigravity 的增量开发指令

> 请阅读新增的变更单 `LanDrive_CR01_LockNotify_And_HostMount.md`，在不破坏当前已完成架构的前提下，按以下顺序增量实现：
> 1. **协议与服务端通知**：在 `shared/protocol` 中新增 `OP_LOCK_CONFLICT_NOTIFY (0xF1)`、`LIST_LOCKS (0x30)`、`FORCE_UNLOCK (0x31)`；在服务端实现 5 秒防抖的锁冲突广播逻辑（同时通知占用方、请求方及本机 WS），并对 `0x30/0x31` 强制校验 `admin` 角色。
> 2. **服务端托盘伴侣**：新增 `server/cmd/landrive-server-tray`，连接 `ws://127.0.0.1:8443/ws/notifications` 并使用 `Shell_NotifyIconW` 弹出桌面通知。
> 3. **客户端通知与管理员解锁**：在 Go 1.20 客户端中接入 `OP_LOCK_CONFLICT_NOTIFY` 气泡弹窗；当登录账号为 `admin` 时开放「查看/解除文件占用」窗口与一键强解功能（带二次确认）；支持 `--inspect-lock "%1"` 参数并在 `client.iss` 中注册 `HKCU` 右键菜单。
> 4. **权限隔离脚本**：严禁在主程序或安装脚本中自动添加 NTFS Deny 权限，仅在 `packaging/tools/` 下生成手动执行的 `lock_share_acl.ps1` 与 `restore_share_acl.ps1`。
