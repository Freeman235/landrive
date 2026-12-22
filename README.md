# LanDrive — 局域网安全共享与多协议虚拟磁盘系统

LanDrive 是一套面向 Windows 局域网与混合办公环境的高性能虚拟网络磁盘系统，由 **Win10/11 宿主机服务端** 与 **Win7 SP1 / Win10 / Win11 通用多协议客户端** 组成，基于 **WinFsp** 将远端存储无缝挂载为本地盘符（如 `Z:`、`Y:` 盘）。

---

## 核心特性

### 1. 多协议统一挂载客户端（支持 Windows 7 SP1 / 10 / 11 x64）
- **四协议原生支持**：
  - **LanDrive 原生协议**：TLS 1.3 + 100 年自签证书 + TOFU 公钥指纹绑定，绕过 Win7 Schannel 限制，换 IP 不报错、强防中间人劫持。
  - **SMB2 / SMB3 聚合挂载**：支持将同一 NAS 下多个共享目录或任意深度的**子目录自由组合并聚合挂载为单个盘符**，内置在线目录浏览选择器，自动复用同共享 Tree Connect。
  - **SFTP**：支持密码 / SSH 私钥认证。
  - **WebDAV**：兼容群晖、威联通、绿联、Nextcloud、AList 等标准 WebDAV 服务。
- **二级智能读缓存与并发去重**：
  - L1 内存 64 KB 分块 LRU 缓存 + **Singleflight 同块并发去重** + `sync.Pool` 池化零二次拷贝；
  - L2 本地 SSD 持久化版本校验缓存（`sha256(drive|path|mtime|size)`），彻底杜绝脏读与 PPTX/ZIP 随机读放大；
  - 短 TTL 元数据与负缓存（`MetaCache`），采用过期优先软淘汰防止大目录缓存雪崩。
- **异步 SSD 暂存与后台上传**：大文件（> 256 KB）写入先落本地 SSD 暂存区、资源管理器秒完，后台流式上传并实时展示进度/速率/取消/重试；路径级 `stageCommitTracker` 与 `RenamePending` 完美兼容 Files App / Office / WPS 的原子临时文件写入与重命名。
- **断网 / 挂载失效自动重连守护（Watchdog）**：集成 Windows 原生 ICMP Ping + TCP 探测、全协议 `HealthCheck()` 与 WinFsp 异常退出监听，断网恢复后自动重建挂载。
- **灵活的挂载与桌面交互**：支持全局及单盘独立切换「网络磁盘 / 本地磁盘」模式；内置 WebView2 现代化控制面板（Win7 自动回退浏览器）、原生 Win32 系统托盘、单实例互斥锁与 DPAPI 凭据加密。

### 2. 高安全 NTFS 原生直通服务端（Windows 10 / 11 / Server x64）
- **NTFS 原生直通**：不建虚拟文件索引库，直接透传 Windows `CreateFileW` 共享锁、`SetFileInformationByHandle` 原子截断、`MoveFileExW` 原子替换与 `FindFirstFileExW` 大缓冲目录扫描。
- **实时权限与安全边界**：内存 `ACLCache` 实时鉴权（读/写/刷盘/锁管理全路径生效），禁用用户、修改密码或调整权限后即时撤销活跃会话与句柄；内置未认证连接超时、登录/认证限流、敏感路径 ACL 保护与 PostgreSQL 16 异步批量审计日志（90 天自动滚动清理）。
- **双层文件占用监控与一键强制解锁**：实时展示所有局域网打开句柄并支持管理员一键「强制解除占用」；集成 `rstrtmgr.dll` 只读反查宿主机本地占用进程，冲突时双向推送桌面气泡通知。
- **合规交付与防误报**：全程禁用 UPX 加壳，通过 `goversioninfo` 嵌入完整 PE 元数据、高清图标与标准 UAC Manifest。

---

## 下载与安装

请前往本仓库 [**Releases**](../../releases) 页面下载最新正式版：

| 文件 | 适用系统 | 说明 |
| :--- | :--- | :--- |
| `LanDrive-Client-Setup.exe` | Win7 SP1 / Win10 / Win11 (x64) | 客户端安装包（内置官方签名 WinFsp，无需重启即可挂载） |
| `landrive-client.exe` | Win7 SP1 / Win10 / Win11 (x64) | 客户端绿色单文件版（需已安装 WinFsp） |
| `LanDrive-Server-Setup.exe` | Windows 10 / 11 / Server (x64) | 服务端安装包（内置便携版 PostgreSQL 16、系统服务与托盘） |
| `landrive-server.exe` | Windows 10 / 11 / Server (x64) | 服务端主程序 |
| `landrive-server-tray.exe` | Windows 10 / 11 / Server (x64) | 服务端托盘伴侣程序 |
| `SHA256SUMS.txt` | 全平台 | 发布产物 SHA-256 校验值 |

---

## 目录结构

- `shared/protocol`：双端共享二进制帧协议编解码与错误码映射（兼容 Go 1.20）
- `server/`：Windows 10/11 服务端与系统托盘程序（Go 1.22+）
- `web/`：服务端内嵌 Web 管理后台前端源码
- `client/`：Win7/10/11 多协议虚拟磁盘客户端（严格锁定 **Go 1.20.14**, `CGO_ENABLED=0`）
- `packaging/`：Inno Setup 6 双端打包脚本（`server.iss` / `client.iss`）与一键构建脚本 `build.ps1`
- `.github/workflows/build.yml`：GitHub Actions 全自动测试、双版本 Go 编译与 Tag 自动发布工作流

---

## 从源码构建

本项目通过 `.github/workflows/build.yml` 在 `windows-latest` Runner 上全自动完成测试与打包：

- **客户端（严格锁定 Go 1.20.14 以支持 Windows 7 SP1）**：
  ```powershell
  cd client
  $env:CGO_ENABLED = "0"
  go test -v ./internal/vfs/... ./internal/config/...
  ```
- **服务端（Go 1.22+）**：
  ```powershell
  cd server
  go test -v ./internal/winfs/... ./internal/notify/... ./internal/handle/...
  ```
- **打包双端安装包**：
  ```powershell
  .\packaging\build.ps1 -ServerGoExe <go1.22.exe> -ClientGoExe <go1.20.14.exe> -GoversioninfoExe <goversioninfo.exe>
  ```

---

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源。
