# LanDrive 局域网安全共享网盘系统

将 Windows 10 宿主机的真实 NTFS 目录通过 **TLS 1.3 + 100 年超长期自签证书 + TOFU 公钥指纹绑定** 安全共享给局域网内的 **Windows 7 SP1 / Windows 10 / Windows 11** 客户端，并基于 **WinFsp** 直接挂载为本地盘符（如 `Z:` 盘）。

## 核心特性

- **宿主机 NTFS 原生直通**：不建立虚拟文件索引库，直接透传 Windows `CreateFileW` 共享锁、`MoveFileExW` 原子替换（完美兼容 Office/WPS 临时文件原子保存）与 `GetDiskFreeSpaceExW` 真实分区容量/目录配额显示。
- **无大小限制随机流式读写**：基于 `yamux` 多路复用流池与 `Overlapped` 64 位偏移量读写，支持 100GB+ 大文件、视频随意拖动播放与 CAD/Office 原地编辑，客户端零脏缓存（`FileInfoTimeout=0`）。
- **100 年自签 TLS 1.3 + TOFU 指纹校验**：客户端内置 Go 1.20 标准库 TLS 1.3 协议栈，彻底绕过 Windows 7 系统 Schannel 与证书库限制，换局域网 IP 不报错，首次连接弹窗确认指纹，后续连接强防中间人劫持。
- **双层文件占用监控与一键强制解锁**：
  - Web 管理后台实时展示所有局域网客户端打开的文件句柄，支持管理员一键 **「强制解除占用」**（立即释放宿主机系统句柄并向客户端推送 `OP_HANDLE_REVOKED`）。
  - 集成 Windows `rstrtmgr.dll`（Restart Manager API）只读反查宿主机本地占用进程名与 PID。
- **三层高性能数据流**：内存 `ACLCache` 微秒级鉴权 + 32 分片内存 `HandleTable`（30 秒心跳超时自动回收僵尸锁）+ PostgreSQL 16 `pgx.CopyFrom` 异步批量审计日志。
- **合规防误报双安装包交付**：
  - `LanDrive-Server-Setup.exe`（Win10/11 宿主机：集成精简便携版 PostgreSQL 16 自动初始化、注册系统服务与防火墙规则、内嵌零外链 Web 管理后台）。
  - `LanDrive-Client-Setup.exe`（Win7 SP1 / Win10 / Win11 客户端：严格使用 **Go 1.20** 编译，集成官方数字签名 `winfsp.msi`、原生 Win32 托盘与配置窗口、本地 DPAPI 密码加密、断线指数退避自动重连）。
  - 全程禁用 UPX 加壳，通过 `goversioninfo` 嵌入完整 PE 版本元数据、图标与标准 UAC Manifest。

## 目录结构

- `shared/protocol`：双端共享二进制帧协议编解码与错误码映射（兼容 Go 1.20）
- `server/`：Win10 服务端（Go 1.22+）
- `web/`：内嵌 Web 管理后台单页前端源码
- `client/`：Win7/10/11 客户端（严格锁定 Go 1.20）
- `packaging/`：Inno Setup 6 双端打包脚本（`server.iss` / `client.iss`）与一键构建脚本 `build.ps1`
- `.github/workflows/build.yml`：GitHub Actions 全自动云端测试、双版本 Go 编译与安装包构建工作流
