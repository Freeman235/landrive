# LanDrive 局域网安全共享网盘技术规格书（SPEC）

本文档为 **LanDrive** 局域网宿主机共享网盘系统的完整架构与开发规格书，可直接作为上下文交由 Antigravity 分阶段实现。

## 1. 项目概述与核心目标

在 Windows 10 宿主机上部署服务端，直接将宿主机的真实 NTFS 文件夹通过局域网安全共享给其他 **Windows 7 / Windows 10 / Windows 11** 客户端，并在客户端挂载为本地网络盘符（如 `Z:` 盘）。

### 核心功能要求
1. **宿主机目录直通**：直接读写 Win10 宿主机真实目录，不建立虚拟文件索引库，避免网盘数据库与真实磁盘不同步。
2. **账号与目录权限管理**：支持多账号登录、多共享目录配置，细粒度控制 `read_write`（读写）、`read_only`（只读）、`deny`（禁止）权限。
3. **加密传输（方案 B）**：采用 **TLS 1.3 + 100 年超长期自签名证书 + 客户端公钥指纹校验（TOFU）**，无需公网域名与 CA 续签，换局域网 IP 不报错，且绕开 Win7 系统证书库限制。
4. **查看文件占用并强制解除占用**：
   - 实时查看局域网各客户端当前打开的文件句柄，支持管理员在 Web 后台一键强制关闭句柄释放占用。
   - 遇到宿主机本地应用占用时，调用 Windows Restart Manager API 反查并展示宿主机占用进程名与 PID。
5. **无传输大小限制**：采用按偏移量随机分块流式读写，支持 100GB+ 超大文件、视频直接拖动播放及 Office/CAD 直接编辑，客户端无整文件本地缓存限制。
6. **磁盘余量显示**：在 Windows 资源管理器中实时准确显示宿主机分区真实容量与剩余空间（支持叠加目录配额）。
7. **防同步异常**：服务端透传 Windows 原生 `CreateFileW` 共享锁与 `MoveFileExW` 原子替换，由 Win10 NTFS 内核统一仲裁宿主机与客户端的并发读写。
8. **双安装包交付**：分别提供 `LanDrive-Server-Setup.exe`（Win10 服务端一键安装）与 `LanDrive-Client-Setup.exe`（Win7/10/11 客户端一键安装），构建全程遵循防杀软误报规范。

## 2. 系统总体架构与性能分层

```mermaid
graph LR
    subgraph Client["客户端 (Win7 / Win10 / Win11)"]
        Explorer["Windows 资源管理器 (Z: 盘)"]
        WinFsp["WinFsp 虚拟文件系统驱动"]
        Tray["托盘 GUI 与挂载守护进程 (Go 1.20)"]
        Explorer <--> WinFsp
        WinFsp <--> Tray
    end

    subgraph Server["服务端 (Win10 宿主机)"]
        TLS["TLS 1.3 加密多路复用网关"]
        ACL["内存权限缓存 (ACL Cache)"]
        HandleMgr["内存文件句柄表 (HandleTable)"]
        FS["NTFS 直通层 (CreateFileW / Restart Manager)"]
        PG["PostgreSQL 16 (账号 / 权限 / 异步审计日志)"]
        WebUI["内嵌 Web 管理后台"]

        TLS <--> ACL
        TLS <--> HandleMgr
        HandleMgr <--> FS
        ACL <--> PG
        HandleMgr -. "异步批量写入" .-> PG
        WebUI <--> PG
        WebUI <--> HandleMgr
        WebUI <--> FS
    end

    Tray <== "TCP + TLS 1.3 (100年自签证书 + 指纹校验)" ==> TLS
```

### 三层高性能数据流设计
文件传输热路径严禁每次都查询数据库，数据按访问频率分为三层：
1. **PostgreSQL 16 持久层（冷/温数据）**：仅持久化账号（`users`）、共享目录（`shares`）、权限规则（`permissions`）与审计日志（`audit_logs`）；**绝不存储文件目录树或文件元数据**。
2. **服务端进程内存层（极热数据，微秒级）**：
   - `HandleTable`：使用分片读写锁（Sharded Map）维护所有打开的文件句柄，仅存在于内存中。
   - `ACLCache`：启动时全量加载用户与目录权限至内存，每次文件请求直接内存鉴权；Web 后台修改账号或权限时，先落库再同步刷新缓存。
3. **审计日志异步批量写入**：登录、删除、重命名、强制解锁等事件投递至带缓冲 Go `channel`（容量 4096），后台协程每满 **200 条** 或每隔 **500ms**，通过 `pgx.CopyFrom` 批量写入 PostgreSQL，不阻塞文件读写。

## 3. 技术栈与 Windows 7 兼容性硬性约束

| 模块 | 指定技术栈 | 关键约束与说明 |
| :--- | :--- | :--- |
| **服务端核心** | Go 1.22+ (`amd64`) | 运行在 Win10 宿主机，使用 `golang.org/x/sys/windows` 调用原生 Windows API。 |
| **持久化数据库** | PostgreSQL 16+ 驱动 `github.com/jackc/pgx/v5` | 使用 `pgxpool` 连接池，仅监听 `127.0.0.1:5432`。 |
| **Web 管理后台** | 轻量 SPA（Vue 3 / HTML + Alpine.js + Tailwind） | 编译后通过 `go:embed` 打包进 `landrive-server.exe`，单文件分发。 |
| **客户端核心** | **Go 1.20（严格锁定）** + `github.com/billziss-gh/cgofuse` | **硬性要求**：Go 1.21+ 已移除 Win7 支持，客户端必须使用 Go 1.20 编译，自带 TLS 1.3 协议栈，彻底规避 Win7 Schannel 兼容问题。 |
| **虚拟盘驱动** | WinFsp（官方最新稳定版 MSI） | 官方原生支持 Win7 SP1 / Win10 / Win11，自带官方数字签名。 |
| **客户端托盘 UI** | `getlantern/systray` + 轻量原生 Win32 配置窗口（或本地页面配置） | 严禁使用依赖 Edge WebView2 或新版 Electron 的方案，确保 Win7 开箱即用。 |
| **连接多路复用** | `github.com/hashicorp/yamux` | 在单条 TLS 1.3 长连接上复用并发文件读写流与服务端推送通知。 |
| **版本元数据嵌入** | `github.com/josephspurrier/goversioninfo` | 编译前生成 `.syso` 资源文件，嵌入完整图标、产品名、版本号与 UAC Manifest（防报毒）。 |
| **安装包打包** | Inno Setup 6 | 纯文本 `.iss` 脚本，原生兼容 Win7/Win10/Win11。 |

## 4. 加密传输设计（方案 B：100 年自签 TLS + 公钥指纹）

### 4.1 服务端证书自动生成
- 服务端首次启动时检查数据目录下是否存在 `server.crt` 与 `server.key`。
- 若不存在，使用 Go 标准库 `crypto/ecdsa`（P-256 曲线）与 `crypto/x509` 自动生成自签名证书：
  - `NotBefore`：`time.Now().Add(-24 * time.Hour)`（防局域网机器时钟偏差）
  - `NotAfter`：`time.Now().AddDate(100, 0, 0)`（**100 年有效期**）
- 计算证书公钥（SPKI）或整张叶子证书的 `SHA-256` 十六进制指纹，在启动日志及 Web 管理后台首页展示。

### 4.2 客户端无 CA 强校验（TOFU 模式）
- 客户端建立 TLS 连接时配置：`MinVersion: tls.VersionTLS12`（优先 TLS 1.3），`InsecureSkipVerify: true`（跳过系统 CA 链与 IP/域名校验，确保宿主机更换局域网 IP 后依然可用）。
- 必须实现自定义 `VerifyPeerCertificate` 回调：
  1. 提取服务端证书并计算其 `SHA-256` 指纹。
  2. **首次连接该服务器**：弹窗向用户展示指纹，经用户确认后将指纹持久化写入客户端本地配置（`trusted_fingerprint`）。
  3. **后续连接**：严格比对服务端指纹与本地已保存的 `trusted_fingerprint`，若不一致立即断开连接并向用户告警（防局域网中间人劫持）。

## 5. 防同步异常与双层文件锁管理机制

### 5.1 宿主机与客户端防并发冲突
1. **客户端关闭脏缓存**：WinFsp 挂载参数设置 `FileInfoTimeout=0`（或不超过 `500ms`），禁用客户端本地延迟回写，确保宿主机被其他软件修改的文件立即在客户端可见。
2. **透传 Windows 原生 `CreateFileW` 共享锁**：
   - 服务端打开宿主机文件时，直接调用 `windows.CreateFile`（而非标准库 `os.OpenFile`），严格透传客户端传入的 `dwDesiredAccess` 与 `dwShareMode`（`FILE_SHARE_READ`、`FILE_SHARE_WRITE`、`FILE_SHARE_DELETE`）。
   - 宿主机本地软件（如 Excel/WPS）以独占写打开文件时，Win10 内核会向服务端返回 `ERROR_SHARING_VIOLATION`；服务端将该错误码映射为标准 WinFsp/NTSTATUS 错误返回客户端，客户端软件会原生提示文件被占用，彻底防止并发写坏文件。
3. **原子重命名与刷盘**：
   - 服务端 `Rename` 必须调用 `windows.MoveFileEx` 并带上 `MOVEFILE_REPLACE_EXISTING`，完整兼容 Office/WPS「写临时文件 -> 原子替换原文件」的保存流程。
   - 服务端 `Flush` 必须调用 `windows.FlushFileBuffers`，保障数据落盘。
4. **严格路径穿越防护**：服务端所有相对路径必须先归一化，拼接 `host_path` 后校验是否仍以 `host_path` 为前缀，拒绝任何 `..` 越权访问与非法符号链接逃逸。

### 5.2 双层文件占用查看与强制解除
- **第一层：网络客户端占用（`HandleTable`）**
  - 结构字段：`HandleID (uint64)`、`SessionID`、`UserID`、`Username`、`ClientIP`、`ClientHostname`、`ShareID`、`RelPath`、`AccessMode`、`ShareMode`、`OpenedAt`、`LastActiveAt`、`OSHandle (windows.Handle)`。
  - **强制解除占用流程**：管理员在 Web 后台点击「解除占用」 -> 服务端从 `HandleTable` 移除该条目 -> 立即调用 `windows.CloseHandle(OSHandle)` 释放宿主机系统锁 -> 通过长连接向对应客户端推送 `OP_HANDLE_REVOKED(HandleID)` -> 记录 `FORCE_UNLOCK` 审计日志。
  - **僵尸句柄自动回收**：客户端每 10 秒发送 `Heartbeat`；服务端若连续 30 秒未收到某会话心跳或 TCP 断开，自动关闭并清理该会话名下所有 `HandleTable` 句柄，防止客户端异常断电导致永久死锁。
- **第二层：宿主机本地进程占用（Restart Manager API，只读排查）**
  - 当文件操作触发 `ERROR_SHARING_VIOLATION` 且该路径不在 `HandleTable` 中，或在管理后台手动点击「查询宿主机占用」时，服务端调用 `rstrtmgr.dll` 的 `RmStartSession` -> `RmRegisterResources` -> `RmGetList` -> `RmEndSession`。
  - 提取占用该文件的本地进程名称（如 `wps.exe`、`explorer.exe`）、PID 及应用类型，在 Web 管理后台展示。**默认仅做只读展示，不内置自动强杀本地进程代码**，避免引入 `TerminateProcess` 等高危 API 触发杀软主动防御误报。

## 6. 通信协议与无大小限制流式 I/O

### 6.1 二进制帧格式
在每条 `yamux` 流上传输长度前缀二进制帧（大端序）：

| 字段 | 长度 | 说明 |
| :--- | :--- | :--- |
| `Magic` | 2 Bytes | 固定值 `0x4C44`（ASCII `"LD"`） |
| `Version` | 1 Byte | 协议版本，当前为 `0x01` |
| `OpCode` | 1 Byte | 操作码（见下表） |
| `ReqID` | 4 Bytes | 请求唯一序号（用于关联请求与响应） |
| `PayloadLen` | 4 Bytes | 载荷字节长度（单帧最大允许 `4MB`） |
| `Payload` | 变长 | 结构体序列化数据（推荐使用二进制编码或 MessagePack / Protobuf） |

### 6.2 核心操作码（OpCode）定义

| OpCode | 名称 | 方向 | 说明 |
| :--- | :--- | :--- | :--- |
| `0x01` | `AUTH` | C -> S | 携带用户名、密码、客户端主机名、目标共享名；返回会话状态与权限级别 |
| `0x02` | `HEARTBEAT` | C -> S | 10 秒一次保活心跳 |
| `0x03` | `STAT_FS` | C -> S | 服务端调用 `GetDiskFreeSpaceExW`；若配置了 `quota_bytes`，返回 `min(HostFree, QuotaRemaining)` |
| `0x10` | `GET_ATTR` | C -> S | 获取文件/目录属性（大小、时间戳、只读/隐藏属性） |
| `0x11` | `READ_DIR` | C -> S | 列举目录项（支持分页或流式返回大目录） |
| `0x12` | `MKDIR` / `RMDIR` | C -> S | 创建或删除空目录 |
| `0x20` | `OPEN` / `CREATE` | C -> S | 透传 `DesiredAccess` 与 `ShareMode`，登记 `HandleTable` 并返回 `HandleID` |
| `0x21` | `CLOSE` | C -> S | 关闭 `OSHandle` 并从 `HandleTable` 移除 |
| `0x22` | `READ` | C -> S | 参数 `(HandleID, Offset, Length)`；按 `256KB`~`1MB` 分块随机读取，无文件大小上限 |
| `0x23` | `WRITE` | C -> S | 参数 `(HandleID, Offset, Data)`；按偏移量直接写入宿主机文件，无文件大小上限 |
| `0x24` | `FLUSH` | C -> S | 调用 `FlushFileBuffers` 落盘 |
| `0x25` | `TRUNCATE` | C -> S | 调整文件大小（`SetEndOfFile`） |
| `0x26` | `RENAME` | C -> S | 原子重命名/覆盖（`MoveFileExW`） |
| `0x27` | `UNLINK` | C -> S | 删除文件 |
| `0x28` | `SET_TIMES` | C -> S | 修改创建时间、访问时间、修改时间 |
| `0xF0` | `HANDLE_REVOKED` | S -> C | 服务端主动推送：指定 `HandleID` 已被管理员强制解除占用 |

## 7. PostgreSQL 数据库建表规范

```sql
CREATE TABLE users (
    id            BIGSERIAL PRIMARY KEY,
    username      VARCHAR(64) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role          VARCHAR(16) NOT NULL DEFAULT 'user', -- 'admin' | 'user'
    is_enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE shares (
    id          BIGSERIAL PRIMARY KEY,
    name        VARCHAR(128) UNIQUE NOT NULL,
    host_path   TEXT NOT NULL,
    quota_bytes BIGINT NOT NULL DEFAULT 0, -- 0 表示不限制，直接显示宿主机分区真实余量
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE permissions (
    user_id      BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    share_id     BIGINT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    access_level VARCHAR(16) NOT NULL, -- 'read_write' | 'read_only' | 'deny'
    PRIMARY KEY (user_id, share_id)
);

CREATE TABLE audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    user_id     BIGINT,
    username    VARCHAR(64),
    client_ip   INET,
    action      VARCHAR(32) NOT NULL, -- 'LOGIN' | 'FORCE_UNLOCK' | 'DELETE' | 'RENAME'
    target_path TEXT,
    detail      JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at DESC);
CREATE INDEX idx_audit_logs_action_user ON audit_logs (action, username);
```

## 8. Web 管理后台功能规格

内嵌于 `landrive-server.exe`，默认监听 `http://127.0.0.1:8443`（可在 `config.yaml` 中开启局域网 HTTPS 监听）。首次启动自动引导创建初始管理员账号。

1. **总览仪表盘**：当前在线客户端数、活跃文件句柄数、各共享目录宿主机磁盘已用/剩余容量进度条、服务端 100 年证书 SHA-256 指纹展示（支持一键复制）。
2. **账号管理**：新增/编辑/禁用账号、重置密码（后端使用 `bcrypt` 哈希）。
3. **共享目录与权限**：添加宿主机文件夹路径、配置可选配额、为账号勾选各目录的读写/只读/禁止权限。
4. **文件占用监控与强制解锁（核心页面）**：
   - 实时列表展示所有网络客户端占用的文件（文件路径、用户名、客户端 IP/主机名、打开模式、持续时间），支持按文件名/用户搜索，每行提供 **「强制解除占用」** 按钮。
   - 提供「输入路径查询宿主机本地进程占用」输入框，展示 Restart Manager 返回的本地进程名与 PID，方便宿主机人工关闭。
5. **审计日志**：按时间、操作类型、用户名分页筛选操作记录。

## 9. 双安装包打包与防误报构建规格（Inno Setup 6）

### 9.1 服务端安装包（`LanDrive-Server-Setup.exe`，Win10 宿主机）
- **打包内容**：`landrive-server.exe`、精简绿色版 PostgreSQL 16 二进制目录（`pgsql/`）、默认配置模板。
- **安装流程**：
  1. 允许选择「内置便携 PostgreSQL（默认一键部署）」或「连接已有 PostgreSQL」。
  2. 内置模式下自动调用 `initdb` 初始化数据目录、生成随机高强度数据库密码并写入 `config.yaml`，配置 PostgreSQL 仅监听 `127.0.0.1:5432`。
  3. 注册 `LanDrive-PG` 与 `LanDrive-Server` 为 Windows 系统服务（开机自启、失败自动重启，且 `LanDrive-Server` 依赖 `LanDrive-PG`）。
  4. 通过标准提权方式添加 Windows 防火墙入站规则，放行文件服务端口（默认 `9443`）。
  5. 创建桌面快捷方式「LanDrive 管理后台」（打开 `http://127.0.0.1:8443`）。
  6. **防误报约束**：安装完成页仅以文字提示管理员「建议手动将共享目录加入杀软白名单以防大文件扫描短暂锁死」，**严禁在安装脚本中通过 PowerShell 自动修改 Windows Defender 排除项**。

### 9.2 客户端安装包（`LanDrive-Client-Setup.exe`，Win7 / Win10 / Win11）
- **打包内容**：Go 1.20 编译的 `landrive-client.exe`、带官方数字签名的 WinFsp 安装包 `winfsp.msi`。
- **安装流程**：
  1. 检测目标机器是否已安装 WinFsp；若未安装，通过 Inno Setup 标准 UAC 提权调用 `msiexec /i winfsp.msi /qb`（带进度条的标准安装，避免隐藏窗口拉起触发杀软拦截）。
  2. 安装客户端主程序，由用户在向导页自主勾选是否「开机自动启动」。
  3. 卸载时自动安全断开并卸载已挂载的虚拟盘符，清理残留配置。
- **客户端托盘交互**：
  - 右下角系统托盘图标，右键菜单支持「配置连接 / 挂载 / 卸载 / 查看连接状态 / 退出」。
  - 配置界面包含：服务器 IP 与端口、共享名、用户名、密码（本地 DPAPI 加密保存）、挂载盘符下拉框（`D:`–`Z:`）、勾选「开机自动挂载」。
  - 断网后自动按指数退避重连并恢复挂载。

### 9.3 防杀软误报与合规构建硬性规范
所有交付给 Antigravity 的构建与打包脚本必须遵守以下 4 条规范：
1. **严禁加壳或混淆**：禁止使用 UPX 压缩 `.exe`，禁止使用任何代码混淆工具。
2. **强制注入完整 PE 资源元数据**：服务端与客户端编译前必须通过 `goversioninfo` 生成 `.syso` 文件，完整填写 `FileDescription`、`ProductName`、`CompanyName`、`LegalCopyright`、`FileVersion`、程序图标 `.ico` 以及标准 UAC `manifest`。
3. **收敛高危系统调用与脚本**：严禁使用隐藏窗口的 PowerShell 脚本修改系统安全设置、关闭防火墙或操作杀软白名单；本地占用反查保持只读，不默认调用跨进程强杀 API。
4. **局域网交付建议**：正式版定型后，在局域网内可将 `C:\Program Files\LanDrive\` 加入 360/火绒信任区；若 Windows Defender 出现单次误报，直接通过微软官方 Microsoft Security Intelligence 免费提交误报申诉即可放行。

## 10. 推荐仓库目录结构

```text
landrive/
├── shared/
│   └── protocol/           # 共享协议帧编解码、OpCode、错误码映射（兼容 Go 1.20）
├── server/                 # Win10 服务端（Go 1.22+）
│   ├── cmd/landrive-server/
│   │   └── versioninfo.json # goversioninfo 元数据与图标配置
│   ├── internal/
│   │   ├── config/         # config.yaml 加载
│   │   ├── cert/           # 100年自签 TLS 证书生成与指纹计算
│   │   ├── db/             # pgxpool、DDL 迁移、异步批量审计日志
│   │   ├── acl/            # 内存权限缓存与鉴权
│   │   ├── handle/         # 分片锁 HandleTable、心跳超时回收、强制解锁
│   │   ├── winfs/          # CreateFileW、MoveFileExW、GetDiskFreeSpaceExW、Restart Manager
│   │   ├── rpc/            # TLS + yamux 服务端处理器
│   │   └── admin/          # Web 管理后台 HTTP API 与 go:embed 静态资源
├── web/                    # Web 管理后台前端源码
├── client/                 # Win7/10/11 客户端（严格使用 Go 1.20）
│   ├── cmd/landrive-client/
│   │   └── versioninfo.json # goversioninfo 元数据与图标配置
│   ├── internal/
│   │   ├── transport/      # TLS 1.3 + TOFU 指纹校验 + yamux + 断线重连
│   │   ├── vfs/            # cgofuse / WinFsp 虚拟文件系统回调实现
│   │   └── ui/             # 系统托盘与轻量配置界面
└── packaging/
    ├── server.iss          # Inno Setup 服务端打包脚本
    ├── client.iss          # Inno Setup 客户端打包脚本
    └── build.ps1           # 一键生成 .syso、编译双端（禁用 UPX）并打包
```

## 11. 交给 Antigravity 的分阶段开发指令

建议按以下 4 个里程碑依次投喂给 Antigravity，每阶段验收后再推进下一阶段：

### 阶段一：通信协议 + 100 年 TLS + WinFsp 挂载（MVP）
> 请阅读 `LanDrive_SPEC.md`。先完成阶段一：`shared/protocol` 协议帧编解码、`server` 的 100 年自签 TLS 证书生成 + `yamux` 服务端 + 基于 Windows `CreateFileW` / `MoveFileExW` / `GetDiskFreeSpaceExW` 的宿主机目录直通，以及 `client`（严格兼容 Go 1.20）基于 `cgofuse`/WinFsp 的命令行挂载与 TOFU 指纹校验。验收标准：支持 Win7/Win10 挂载为 `Z:` 盘，能无限制读写超大文件，且资源管理器准确显示宿主机磁盘余量。

### 阶段二：PostgreSQL 持久化 + 内存权限缓存 + Web 管理后台
> 在阶段一基础上完成阶段二：接入 PostgreSQL 16（`pgx/v5`）并执行 `SPEC.md` 中的 4 张表初始化；实现 `ACLCache` 内存鉴权、`AUTH` 登录校验和异步批量 `audit_logs` 写入；实现 `web/` 管理后台并通过 `go:embed` 嵌入服务端，支持账号管理、共享目录与权限配置、证书指纹展示。

### 阶段三：双层文件占用监控与强制解除占用
> 在阶段二基础上完成阶段三：完善服务端分片锁 `HandleTable` 和 30 秒心跳超时回收机制；实现管理员在 Web 后台实时查看所有网络客户端占用句柄，并支持一键「强制解除占用」（立即 `CloseHandle` 并推送 `OP_HANDLE_REVOKED`）；封装 Windows `rstrtmgr.dll`（Restart Manager API）实现只读反查宿主机本地占用进程并在后台展示。

### 阶段四：客户端托盘 GUI、防误报构建与 Inno Setup 双安装包
> 在阶段三基础上完成阶段四：为 `client` 增加兼容 Win7 的系统托盘图标与轻量配置窗口（支持 DPAPI 加密保存密码、盘符选择、开机自启、断线自动重连、首次连接指纹确认弹窗）；按第 9.3 节规范配置 `goversioninfo` 嵌入完整版本元数据与图标（严禁 UPX 加壳）；编写 `packaging/server.iss`（集成绿色版 PostgreSQL 自动初始化、Windows 服务注册、防火墙规则，严禁自动修改 Defender 排除项）、`packaging/client.iss`（标准提权集成 `winfsp.msi`）和 `packaging/build.ps1` 一键构建脚本。
