# WCDuoGlass

在**非 iPhone Duo 的直板机**上，用数据层方式打开微信 8.0.81 的液态玻璃（Liquid Glass）界面。
**不注入 dylib、不重签微信、不越狱** —— 只改微信自己留在本地的实验缓存文件。

> [!CAUTION]
> **当前设备测试记录：项目维护者报告，带 hotd0g 后备路径的最新构建在 iPhone 13 Pro / iOS 27.3.1 上可用。**
> 这是一台设备的测试记录，不代表其他机型、iOS 构建、签名方式或微信版本都可用；实验缓存格式按微信 8.0.81 逆向分析。
> 本工具使用两条公开披露的 iOS 沙盒逃逸 PoC（`worse_query` 与 `hotd0g`），并会读写微信私有数据文件。
> **使用本项目造成的任何后果（设备异常、微信数据损坏、账号风险、失去保修等）由使用者自行承担，作者不承担任何责任。**
> 详见文末「风险与免责声明」。

---

## 它做什么

微信 8.0.81 的液态玻璃由一个 AB 实验开关控制：

```objc
+[WCUIConfig isLiquidGlassRedesignEnabled]
  = [DeviceInfo isiPhoneDuo]  ||  [[WCLiquidGlassRedesignState sharedState] enabled]
                                  ↑ 直板机走这一支
```

`enabled` 在**每次冷启动进入主界面**时由 `-[CAppViewControllerManager openMainFrameFirstStep:]`
调用 `+[WCUIConfig updateLiquidGlassRedesignForAccountLogin:]` 读取，值来自实验 key
`clicfg_ios26_redesign_enabled`：

```objc
[[WCExpt externalIMP] getExpt:@"clicfg_ios26_redesign_enabled" withBoolDef:NO]
  → [ExptService getStringExpt:] → [ExptService getAppExpt:] → MMExptItem.exptArgs
```

这个 key 在未灰度的账号上**根本不在本地缓存里**，所以只改写已有值没用 —— 必须能插入新条目。
本工具往下面两个文件各插一条，让微信读到自己「被下发」了这个实验：

```
<微信 Data 容器>/Library/WechatPrivate/<MD5(用户名)>/mmexpt/
  exptappkey.cache    key -> exptId           ← 两个 map 都要写
  exptappitem.cache   exptId -> MMExptItem
```

> 路径里的 `WechatPrivate` 来自微信的 `+[CUtility GetLibraryCachePath]` ——
> 这个方法名字里带 Cache，实际用的是 `NSLibraryDirectory` 并追加 `/WechatPrivate`，
> 所以**不在** `Library/Caches` 下。1.0.2 的设备日志实测确认了这一点。

### 关键实现：PBCoder 容器格式

微信自研的 PBCoder 序列化，底层是 protobuf 线格式，但**字典容器不是普通 protobuf message**，
格式全部由反汇编微信 8.0.81 确认（注释里带地址，可自行复核）：

```
[varint 容器长度头]                      ← 必须存在，解码时其值被忽略
  [varint klen][key][varint vsize][value]  ← 重复直到文件尾
```

`MMExptItem` 本身是标准 protobuf（13 个字段，field 6 = `exptArgs`）。
`startTimeSec = 0` / `endTimeSec = 0` 满足 `isReady` 且永不过期。

> 社区里没有现成的 PBCoder 插入实现，这部分编码器是本工程自己写的。
> 详细的逆向推导过程见 `Sources/ExptInsert.h` 顶部注释和 `docs/CONVERSATION.md`。

### 为什么不需要处理 Duo 布局

竖排（右侧）标签栏需要两个条件同时成立：

```objc
if (![WCUIConfig supportVerticalBar])          return;  // = [DeviceInfo isiPhoneDuo]
if (![WCUIConfig isLiquidGlassRedesignEnabled]) return;
```

直板机上 `supportVerticalBar` 是 `NO`，第一行就返回底部横排模式 ——
正好是「iPhone Duo 内屏竖立」时的那套布局。所以打开实验开关后布局自动就是直板机形态。

---

## 运行环境

| 项 | 要求 | 说明 |
|---|---|---|
| **iOS** | 按授权路径分别判断 | 版本号只是上游/社区 PoC 的范围记录，不保证本工程、签名或设备组合必然可用；运行诊断并确认目标确实打开 |
| **微信** | **8.0.81** | key 名与判定链都是这个版本逆向出来的，其他版本未验证 |
| **设备** | 未越狱的直板 iPhone | 依赖侧载，不需要越狱 |
| **签名** | 保留 **App Groups** 能力 | `worse_query` 需要 App Group；侧载签名、系统服务和 FileProvider carrier 仍可能影响实际结果 |
| **账号** | 微信已登录过至少一次 | 否则没有 `mmexpt` 目录 |

### 沙盒授权路径与适用范围

WCDuoGlass 先试 `worse_query`；若不能取得并验证本次访问所需的权限，才回退到 `hotd0g`。两者都是绕过 iOS App 沙盒隔离的公开 PoC 路径，不是 Apple 提供的文件访问 API。

1. **`worse_query`：`container_query` / App Group 路径。** 它临时把自身 App Group 的 `Library/Caches` 换成指向目标的符号链接，再通过私有 `containermanagerd` `container_query` 请求 sandbox extension token；此路需要签名中有 App Group entitlement。上游 PoC README 当前列出 iOS 26.0–26.7.2 与 iOS 27.2；WQ Files 的当前路由表列出 iOS 26.0–26.7.3 与 iOS 27.0–27.3 beta 1，并记载 Apple 在 iOS 27.3 beta 2（24C5049d）修补此路。不同项目的版本矩阵略有差异，实际系统构建与签名会影响结果；本工程收到 `-6 no token` 时会继续尝试后备路径。[`worse_query` 上游](https://github.com/forcequitOS/worse_query) · [WQ Files 路由与版本说明](https://github.com/kolbicz/WQFiles)

2. **`hotd0g`：VoiceShortcuts + `PhotosFileProvider` 路径穿越。** 上游分析称 `siriactionsd` 的 VoiceShortcuts `resolveBookmarkData:` 未执行同一接口其他方法所用的文件书签权限检查，再与 `PhotosFileProvider` 的路径穿越组合，获得指向移动数据容器的 sandbox extension。上游 hotd0g README 声明的 PoC 范围为 iOS 15.0–27.3 RC；WQ Files 记录在 worse_query 被修补后的 iOS 27.3 beta 2+ 使用 hotd0g，并列出 27.3/27.3.1 用户报告。项目维护者报告本工程最新构建在一台 iPhone 13 Pro / iOS 27.3.1 上可用；这不是对其他设备或版本的兼容承诺。[hotd0g 上游说明](https://github.com/lostfnm/hotd0g) · [WQ Files 路由与版本说明](https://github.com/kolbicz/WQFiles)

本工程的 `Hotd0gShim` 连接 `com.apple.siri.VoiceShortcuts.xpc`，跳过受权限门控的 `getVoiceShortcutsWithCompletion:`，并从 CloudDocs bookmark 构造 FileProvider carrier；VoiceShortcuts 服务和 carrier 必须能在设备上正常取得。工程的 deployment target `iOS 17.0` 是构建最低版本，不代表任一漏洞路径都在 iOS 17+ 可用。

### hotd0g 目标范围与校验

WCDuoGlass 只尝试当前定位到的微信 Data UUID 根目录及其子树，不接受任意 App 的 Data UUID。
仅当 `PhotosFileProvider` 返回路径与请求路径精确匹配、新 `read-write` scope 首次使目标可打开，且已打开目录 FD 的 `F_GETPATH` 确认物理路径仍位于当前 UUID 根内时，才继续；路径若经祖先符号链接越界则拒绝。目录枚举与文件读取只需验证目标可读；改写缓存时，旧路径与 hotd0g 路径都必须通过
一个随机命名的 1 字节临时文件创建、写入并立即删除的探测。hotd0g 在同一个已验证目录 FD 上完成探测，
避免再次解析路径；只保留目标主 scope，promise/original 辅助 scope 会立即释放。已缓存的祖先授权可复用，
但目标目录仍按当前操作模式和物理路径边界验证。诊断页会显示路径和结果；如果临时文件无法清理，会显示遗留文件路径。

WCDuoGlass 对 hotd0g shim 作了最小生命周期调整：验证失败时释放已消费的 scope；仅把验证通过的
新 read-write 授权保留到应用进程退出，辅助 scope 立即释放，强制退出应用后进程级授权结束。当前设备测试报告只覆盖一台 iPhone 13 Pro / iOS 27.3.1；若系统不支持 `F_GETPATH`、VoiceShortcuts 或无法取得 CloudDocs carrier，该授权会失败关闭。

Apple 的 [iOS 27.3.1 安全内容说明](https://support.apple.com/en-us/150281)没有点名 hotd0g；公开公告未提及本身不能证明漏洞仍未修补。请以设备上的诊断结果为准，不要把上游 PoC 声明当成兼容保证。

### 构建依赖

- **macOS** + **Xcode**（作者用 Xcode 26.5；Intel Mac 无法安装 Xcode 27，但 26.5 足以构建并侧载到 iOS 27）
- **XcodeGen** —— `project.yml` 生成 `.xcodeproj`，工程文件不入库
- 无第三方 CocoaPods / SPM 依赖，全部代码在 `Sources/` 里

```bash
brew install xcodegen
cd WCDuoGlass
# 编辑 project.yml，把 DEVELOPMENT_TEAM 改成你自己的 Team ID
xcodegen generate
open WCDuoGlass.xcodeproj
```

命令行构建并打包（无签名，交给侧载工具重签）：

```bash
xcodebuild -project WCDuoGlass.xcodeproj -scheme WCDuoGlass \
  -sdk iphoneos -configuration Debug \
  -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build
```

仓库中的 GitHub Actions 工作流 `.github/workflows/ios-ipa.yml` 会在推送到 `main` 或手动运行时，
使用 macOS runner 和 XcodeGen 构建 Release，并发布 `WCDuoGlass-unsigned-IPA` 工件。
这是未签名 IPA；安装前需在 KSign 中签名。工件保留 14 天。

---

## 使用步骤

1. **完全退出微信**（上滑清掉后台）。
   微信运行时会把内存里的实验表写回磁盘，覆盖你的修改 —— 这一步不能省。
2. 「诊断」页 →「检测沙盒能力」，确认微信 Data 根目录显示「已实际打开」。单有 `handle ≥ 0`
   只说明令牌请求返回成功，不作为目录访问成功的证明。
3. 「诊断」页 →「定位实验目录」，应该能看到 `mmexpt` 目录。
4. 「开关」页 → 打开开关。**开 = 写入并设为 1，关 = 还原到修改前的状态**。
5. **冷启动微信**。

### 开关行为

- **开**：key 不存在就插入；已存在就覆盖它的 item。反复开关不会堆积重复条目。
- **关**：还原到**第一次修改前**的状态。
  原本不存在 → 从两个 map 里删掉，文件逐字节回到修改前；
  原本存在 → 把 item 恢复成原始字节。
  原始状态在第一次开之前自动记录在 UserDefaults（`wcduoglass.toggle.<dir>.<key>`）。
  记录丢失时降级为「把值写成 0」，日志会写明。
- **多账号要分别操作**：每个账号一份独立的 `mmexpt` 缓存。

### 诊断工具

- **字节级诊断（hexdump）** —— 完整 hexdump + 逐偏移试解析，写入被拒时自动触发。
  用来确认缓存文件的真实结构。
- **写入验证** —— 写入成功后自动运行：把我们的 item 与文件中真实下发的条目逐字段对比，
  并按微信的判定条件（exptId 非 0 / isReady / exptArgs 存在 / exptId 一致性）逐项核对。
- **扫描** —— 只读，列出目标 key 在哪些缓存文件里出现。

### mmexpt 目录定位（v1.0.2 改进）

「定位实验目录」分两阶段，常见情况毫秒级返回：

1. **Phase 0 直接定位** —— 按微信已知布局直接 `stat` 5 条候选路径，主路径是
   `Library/WechatPrivate/<账号>/mmexpt`（`+[CUtility GetLibraryCachePath]` 实际落点），
   其余为兼容兜底：`Library/WechatPrivate/mmexpt`、`Library/Caches/<账号>/mmexpt`、
   `Library/Caches/mmexpt`、`Library/Caches/com.tencent.xin/<账号>/mmexpt`。
   命中即返回，**完全不进入全树扫描**。日志会注明 `exptappkey.cache` / `exptappitem.cache` 是否在位。
2. **全树 DFS 兜底** —— Phase 0 未命中时才走原有的优先级遍历
   （`Library/WechatPrivate` 优先、重型媒体目录延后、总预算 2,000,000 条目 / 40 秒）。

**日志诚实度修复**：以往在预算耗尽或超时时会写「整棵容器树里没有名为 mmexpt 的目录」，
这是假阴性 —— 扫描没跑完，不能断定不存在。现在改为「扫描未完成，无法断定 mmexpt 不存在」，
并提示直接定位的 5 条候选路径也未命中、建议冷启动微信后重试。
只有「扫描完整跑完且直接定位也未命中」时，才会给出可信的「不存在」结论。

> 背景：Issue #12 的根因是全树 DFS 在 `Documents/.../Img` 这类重型目录里耗尽预算，
> 导致 `Library/WechatPrivate/<MD5>/mmexpt` 被漏掉。
> 感谢 [@xianfei](https://github.com/xianfei) 的 PR #18（优先级排序 + 延后重型目录 + 预算提升）。

---

## 安全设计

- **结构校验闸门**：写入前必须能完整解析原文件（带头 / 无头两种形态都试，且恰好用完所有字节），
  否则拒绝操作，不会写坏文件。
- **自动备份**：每次改写前把原文件存到 `Documents/Backups/<时间戳>/`，最多保留 10 份。
  可用「文件」App 或 Finder / iTunes 导出到电脑。
- **写后回读校验**：写入后重新读取比对，不一致则自动从备份还原。
- **诊断全只读**：hexdump、验证、扫描都不写任何数据。

---

## 已知限制

- **服务端同步可能覆盖**。`checkToGetSvrAppExpt` 每次 `getAppExpt:` 都会触发向服务器拉列表；
  `asyncOnGotAppExptList:` 里的 `safeRemoveObjectForKey:` 只删服务器明确下发的 `deleteExptIds`，
  常规同步不会抹掉插入的条目 —— 但**只要微信在运行，内存表写回就可能覆盖磁盘**。
  失效时重新走一遍开关即可。
- **退出登录会强制关闭**。`-[MicroMessengerAppDelegate closeMainFrameWithoutReset]` 会以
  `arg = 0` 调用同一方法，无条件把 `enabled` 置 `NO` 并重置 `initialized`。
  必须在**已登录状态**下冷启动才生效。
- **`isLargeNavigationItem` 改不了**。它是派生值
  `isiPhoneDuo || (isiOS26plus && !isLiquidGlassRedesignEnabled)`，没有 setter，
  液态玻璃打开后自动变 `NO`。
- **微信版本升级后大概率失效**。key 名、判定链、目录结构、PBCoder 容器格式都是 8.0.81 的实现。
  升级后先跑「扫描」和「字节级诊断」确认结构还认不认。建议关闭微信自动更新。
- **液态玻璃是全局 UI 改动**（1674 处引用）。官方既然对非 Duo 机型做了实验开关，
  说明它还在灰度，UI 上有瑕疵是正常的 —— 不是你的改动坏了。

---

## 风险与免责声明

**请在完全理解以下内容后再决定是否使用。**

1. **依赖两条 iOS 沙盒逃逸路径。** `worse_query` 借助 App Group 与 `container_query` 申请目标路径的 sandbox extension；上游项目报告该路径在 iOS 27.3 beta 2 修补。`hotd0g` 将 VoiceShortcuts bookmark 权限检查遗漏与 `PhotosFileProvider` 路径穿越组合；上游声明范围为 iOS 15.0–27.3 RC，后续版本的状态应按具体构建和实测判断。两条路径都会绕过系统原有 App 沙盒隔离。[`worse_query`](https://github.com/forcequitOS/worse_query) · [hotd0g](https://github.com/lostfnm/hotd0g) · [WQ Files 版本记录](https://github.com/kolbicz/WQFiles)
   使用它可能违反设备使用条款，**可能导致设备被 Apple 限制、失去保修或出现其他不可预期后果**。
2. **会改写微信的私有数据文件。** 虽然本工具做了结构校验、自动备份和回读校验，
   但**任何写入第三方 App 私有数据的操作都有风险**。微信可能因此异常、丢失数据，
   也可能触发账号风控。**操作前请务必确认微信数据已备份。**
3. **设备测试范围有限。** 目前记录的是项目维护者在一台 iPhone 13 Pro / iOS 27.3.1 上使用最新构建成功；机型、iOS 构建、微信版本、账号灰度状态或签名不同，都可能导致结果不同或完全无效。
4. **没有代码签名保证。** 本工程默认用 ad-hoc 签名打包，需要你自己用侧载工具重签。
   侧载工具会用自己的证书重签，App Group 会被自动改名 —— 工具内部已做适配，
   但**自签名的 App 不受 Apple 的安全审查**。
5. **可能随时失效。** 微信服务端同步、版本更新、iOS 更新都可能让改动失效。
   失效后需要重新操作。
6. **开源许可传染。** `worse_query` 与 hotd0g shim 均为 GPL-3.0，本工程保留其许可和署名，
   因此**本工程整体按 GPL-3.0 授权**。如果你要闭源分发或二次开发，请注意 GPL 的约束。

> **作者不对本软件的适用性、可靠性、正确性作任何明示或暗示的保证。
> 使用者自行判断并承担全部风险。作者不对任何直接、间接、偶然、特殊或后果性损害负责，
> 包括但不限于设备损坏、数据丢失、账号封禁。**
>
> **如果你不接受这些风险，请不要使用本项目。**

本项目仅用于**技术研究与学习**，请勿用于任何非法用途。

---

## 基于哪些开源项目

| 项目 | 用途 | 许可 | 说明 |
|---|---|---|---|
| [forcequitOS/worse_query](https://github.com/forcequitOS/worse_query) | 沙盒扩展获取 | **GPL-3.0** | `Sources/worse_query.{h,m}` **原样引用，未做修改**。作者 Taj C (forcequit) |
| [huami1314/splork](https://github.com/huami1314/splork) / [lostfnm/hotd0g](https://github.com/lostfnm/hotd0g) | 实验性 PhotosFileProvider 容器授权后备 | **GPL-3.0** | `Sources/Hotd0gShim.{h,m}` 保留 hotd0g 原始版权与许可声明；WCDuoGlass 的接入与目标限制为本项目修改 |
| [kolbicz/WQFiles](https://github.com/kolbicz/WQFiles) | 参考实现 | — | 文件浏览器，证明了 `worse_query` 可用于遍历 App 容器。**未引用其代码** |
| [ForceDuoApp](https://github.com/)（社区实现） | 思路参考 | — | 改 LaunchServices csstore 的 SDK 三元组。**该方案对微信 8.0.81 无效**（微信已是 iOS 27.1 SDK，且该字段不控制微信内部 UI），仅作为「数据层方案」思路的起点。**未引用其代码** |

### 逆向分析用的工具（不随工程分发）

作者用 Python + capstone 对 `WeChat_8.0.81.ipa` 做了静态分析，脚本见工作区根目录的
`wc_objc.py` / `wc_dis.py` / `dis*.py` / `probe*.py`。
`verify_*.py` 是把 ObjC 的字节逻辑镜像成 Python 做往返验证的测试脚本（`verify_toggle.py`、
`verify_diag.py`、`verify_write.py` 全部通过）。

---

## 目录结构

```
WCDuoGlass/
├── project.yml                  XcodeGen 配置
├── WCDuoGlass.entitlements      App Group 能力
├── Sources/
│   ├── worse_query.{h,m}        沙盒扩展（GPL-3.0，原样引用）
│   ├── Hotd0gShim.{h,m}         hotd0g PhotosFileProvider grant（GPL-3.0，Splork 版本）
│   ├── WCSandbox.{h,m}          容器探测 / 双授权路径 / inode 反查 / 递归遍历定位 mmexpt
│   ├── PBWire.{h,m}             protobuf 线格式解析与重编码
│   ├── ExptStore.{h,m}          扫描、改写、备份、还原、校验
│   ├── ExptInsert.{h,m}         插入 / 幂等写入 / 还原 / hexdump 诊断 / 写入验证
│   ├── AppModel.swift           状态与业务逻辑
│   ├── ContentView.swift        UI
│   ├── App.swift
│   └── Bridge.h                 ObjC 桥接头
└── docs/
    ├── CONVERSATION.md          完整推导与排查过程
    └── MEMORY-2026-12-05.md     关键结论速查
```

## 许可

本工程整体按 **GPL-3.0** 授权（引用了 GPL-3.0 的 `worse_query` 和 hotd0g 派生实现）。
见 [LICENSE](LICENSE)。

`Sources/worse_query.{h,m}` 版权归 Taj C (forcequit) 所有，原样引用未做修改。
`Sources/Hotd0gShim.{h,m}` 保留 Simon Münch (lostfnm) 的 hotd0g GPL-3.0 版权声明；该文件来自
Splork 的二次开发版本。两组第三方文件均保留各自声明，其余代码为本工程新写或修改。
