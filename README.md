# Surge

- `Rule/`：自定义规则集
- `Profiles/`：iCloud Drive 中 Surge 配置的脱敏结构快照（不可直接导入）

## Mac 自动备份（仅 iCloud → GitHub）

脚本需要 Git 和 Python 3.8+，macOS 的 launchd 环境也必须能找到 `python3`。
它递归扫描 `.conf` / `.dconf` / `.sgmodule` / `.list` / `.txt` / `.js`，
只提交经过安全结构化脱敏的文件。它不把 GitHub 的文件写回 iCloud，
也不会改变 Surge 的当前配置或保证 iPhone/Mac 已经完成 iCloud 同步。

```bash
git clone git@github.com:1999cyberkiller/surge.git ~/Surge
cd ~/Surge

# 只读：跟已提交的 HEAD 比较结构快照，不改 Profiles、Git 索引/引用或 iCloud
SURGE_DRY_RUN=1 ./scripts/surge-sync.sh
./scripts/surge-sync.sh --diagnose

# 正式启用（请先核对脱敏策略、预演及诊断）
./scripts/install-launchd.sh
tail -f ~/Library/Logs/surge-sync.log
launchctl kickstart gui/$(id -u)/com.github.surge-sync
./scripts/install-launchd.sh uninstall
```

不要使用 kickstart -k 来强行杀掉正在运行的备份。脚本通过 Git common
directory 内的 flock 防止同一仓库手动执行与 launchd 同时写入。
程序退出（含 SIGKILL）会释放锁；锁文件本身故意保留，不要删除。
不要同时手工操作该仓库的 Git 索引或工作树。

### 只读诊断

```bash
./scripts/surge-sync.sh --diagnose
./scripts/surge-sync.sh --diagnose --profile '𝕏.conf' --compare "$HOME/Downloads/iPhone-export.conf"
launchctl print "gui/$(id -u)/com.github.surge-sync" | grep -E '^[[:space:]]*(state|last exit code) ='
```

第一条只枚举 Mac 所见的本地文件名、大小、修改时间，以及占位文件、
备份缺失项和缓存的 upstream ahead/behind（不会 fetch）。
第二条需要一个已经下载的 iPhone 导出原文件：仅在内存中比较原始字节，
只输出 IDENTICAL/DIFFERENT，不显示哈希、节点、链接或配置内容。
退出码：0 正常；1 运行错误；2 本地源或备份有缺失/阻塞；3 原始文件不同。
诊断不调用 brctl，不主动下载或写文件；系统自身仍可能自动改变云端缓存，
也无法依据 Mac 本地文件证明 iPhone 已加载同一份配置。请在两台设备确认
当前选中的配置文件名称、iCloud Drive 和 Surge 同步开关，以及重新载入后的规则/策略组。
诊断含文件名与时间，请勿公开原样转发。
如果未导出 iPhone 原文件，不可宣称两端字节一致。

### 安全与恢复

- 有云端占位文件、dataless 标记、枚举/读取失败、空文件、非 UTF-8、
  超过 32 MiB 单文件/128 MiB 总大小、符号链接、路径冲突、源目录变化或
  旧备份文件缺失时，默认中止整个快照，不覆盖旧备份。可疑源文件先在 Finder
  手动确认已下载；本脚本不主动 materialize。检查前后元数据只能发现可观测变化，
  不能保证 iCloud 已与服务器或其他设备完全一致。首次备份没有旧文件清单，建议使用
  `SURGE_REQUIRED_PROFILE=𝕏.conf` 强制验证关键配置存在。
- 删除默认拒绝。确认确为主动删除后，用 `SURGE_ALLOW_DELETE=1` 单次执行。
  该选项不绕过占位、读取、完整性或其他保护。
- 默认只允许固定的节名、协议、策略组/规则类型及少量固定配置键；其余字段、
  节点/组名、域名、URL、注释与任意 JS 内容不输出。文件名、路径、结构、行数仍可见。
  相同结构中值发生变化可能不会产生提交；因此这不是原始配置备份，也不可用于恢复。
  不支持 `SURGE_REDACT=0`；如需完整可恢复备份，应另行使用经过审核的本地/端到端加密备份。
  更新不会清除既有 Git 历史；旧版本潜在泄露的订阅/令牌等需单独审查、轮换。
- 写入要求 Git 工作树和暂存区干净，目标文件全部受管理，无隐藏的未跟踪文件。
  启用 push 时从 upstream 获取远端 HEAD 并要求完全一致，不自动 pull/rebase/autostash。
  本地仅提交（SURGE_PUSH=0）或 push 失败留下的提交必须人工检查后再推送。
  不 force push、不跨分支推送。正常 Git hooks 和签名设置生效。
- 在 Git 目录同文件系统暂存新的安全快照，交换目录并校验索引，提交失败回滚。
  提交后再校验提交树；若出现并发 Git 变化则停止推送。
  SIGKILL/断电或回滚失败可能保留 Git 目录中的 `surge-sync-txn-*`：
  先停止任务，查看其中 `previous` 和 `new` 的状态、检查 HEAD 与索引；
  由人工恢复，不要盲删或 reset。脚本发现残留事务会拒绝再次写入。
- 预演比较结构快照与 HEAD，而不是与 iPhone 或未提交的工作树比较。
  预演和诊断不加锁、不创建快照目录、不暂存、不 pull/fetch/push、不调用 brctl。
  文件读取可能由操作系统更新访问时间；不会主动修改内容或 iCloud 设置。

### 可选环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| SURGE_SRC | ~/Library/Mobile Documents/iCloud~com~nssurge~inc/Documents | 源目录 |
| SURGE_DEST | Profiles | 仅 Profiles 或 Profiles-名称，防止覆盖仓库其他内容 |
| SURGE_REDACT | 1 | 只能为 1，0 会安全中止 |
| SURGE_PUSH | 1 | 1 远端一致时自动非强制推送；0 仅本地 commit |
| SURGE_DRY_RUN | 0 | 1 只读预演 |
| SURGE_REQUIRED_PROFILE | 空 | 可指定必须存在的源文件相对路径，例如 𝕏.conf |
| SURGE_ALLOW_DELETE | 0 | 默认拒绝删除旧备份文件；1 表示本次明确允许 |

### 常见问题

- **Operation not permitted**：检查系统设置中的文件访问权限；不要关闭安全保护。
- **Python 不存在**：安装 Python 3.8+ 并核对 launchd 的 PATH。
- **push 失败**：检查 Git 凭据、SSH agent、upstream 和远端分支，
  审查待推送提交后再手工处理，避免自动强制覆盖。
