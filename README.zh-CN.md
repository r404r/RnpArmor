# RnpArmor

[English](README.md) | 简体中文

<p><img src="assets/icons/rnparmor-256.png" alt="RnpArmor 图标" width="88" height="88" /></p>

RnpArmor 是基于 MyGo 原生窗口与 `librnp v0.18.1` 的 OpenPGP 图形工具，提供 Windows 10/11 便携版与安装版（`rnparmor.exe` + `rnp.dll`）、macOS Apple Silicon（`arm64`）`.app`/`.dmg` 应用包以及 Linux 便携构建与测试链路。

桌面界面使用 MyGo `v1.0.0-beta.4`（`12323e4996822ab48ca39cf56a5913c7936841aa`）。密码学仍钉在 `librnp v0.18.1` 与 Botan `3.10.0`。Linux 开窗需要 GTK 4.14 或更新。有 GPU 的 Vulkan 驱动时 MyGo 用 Vulkan 绘制，否则走 CPU。这次迁移在 Linux arm64（GTK 4.14.5）上实际运行。2026-12-07 这台没有 `/dev/dri` 的 arm64 上，主窗口在 openbox 下以 `MYGO_GPU=0` 打开，尺寸 1120×775，进程映射 `libgtk-4`。这次绘制走 CPU。Linux amd64、Windows amd64 与 macOS arm64 只做了交叉编译，没有运行。正式构建会复制这份 MyGo，并套用 `third_party/patches/mygo-v1.0.0-beta.4-*.patch`（`scripts/prepare-mygo.sh`、`scripts/prepare-mygo.ps1`）。模块缓存里还没有这个版本时，这两个脚本下载 `github.com/egoist/mygo@v1.0.0-beta.4`，核对提交 `12323e4996822ab48ca39cf56a5913c7936841aa` 和 `go.sum`，并且只给构建目录里的副本打补丁。v0.10.0 的悬停补丁仍留在树里，只作为旧版 MyGo 的历史记录，不再套用。beta.4 补丁避免 Linux 窗口在首次布局时崩溃，在 GTK 4 上恢复 X11 直接保存和 Wayland KIO 拖出，并把 Linux、Windows、macOS 的悬停文件名传给邮件输入框。放下时仍按当次路径重新检查。这个 GTK 4 进程不会打开 `libgtk-3.so.0`。v0.1.4 / MyGo v0.10.0 的 Thunar、Dolphin、Explorer 和 Finder 实窗记录仍只属于那一版。2026-12-07 这台 arm64 X11 上，在 f5eb574 与 d2bca41，Thunar 4.18.8 收到 report.txt（34 字节，SHA-256 5753715a4b0207be84507cc2e5cda5ae8916c0585e32f2303114ea5c1012d5f8）；拖动中按 Esc 后取消目录仍为空；同名投放没有改写原有 35 字节文件（SHA-256 b3befd75f5ce88f4a586deff285ff14f4f4de788d6276d039e297837034164f8）。本机没有 weston 和 dolphin，所以没有做 Wayland Dolphin。Explorer 和 Finder 没有运行。交叉编译产物不当成拖放验收。钥匙页工具栏和详情按钮内边距为 4×8，详情列间距为 2，这样在 MyGo 1.0 的尺寸下最后一个操作仍留在卡片内。

> 选择**帮助 → 用户指南**，即可在默认浏览器中查看安装、校验、五大工作区的使用步骤和故障排查。 [简体中文指南](docs/USER_GUIDE.zh-CN.md)
>
> 许可证：**Apache License, Version 2.0**（[`LICENSE`](LICENSE)）。第三方声明与许可文本见 [`third_party/NOTICES.md`](third_party/NOTICES.md) 及各平台分发包（Windows 与 Linux 位于 `LICENSE` 与 `licenses/`，macOS 位于 `RnpArmor.app/Contents/Resources/LICENSE` 与 `licenses/`）。

用户名认证写入之后，可以关闭的完成页会导出这把目标钥匙的整把公钥，并且不会覆盖已有文件。持有人用**查看并合并收到的认证**预览文件，并合并到工作区里已经存在的对应主钥。这些预览规则只用于这一次查看，这一步也不会上传。见[用户指南](docs/USER_GUIDE.zh-CN.md)。

在**文件加解密与签名 → OpenPGP 邮件**中选择或拖入一个 `.eml` 或 `.msg`，使用当前工作区钥匙圈离线解密和验签。结果区分别显示解密与验签状态，解码显示邮件头，并标出包含在签名数据中的字段。缺少签名者公钥时，可预览随信公钥或打开本地公钥文件。确认匹配的公钥后，程序将其写入当前工作区并重新验签。这次 beta.4 的附件拖出核对包括单元测试、GDK 格式回读、KIO 总线，以及上面记下的 2026-12-07 Thunar 4.18.8 投放。Dolphin、资源管理器、Finder 和经典 Outlook 在这一版仍没有实窗拖放记录。 [邮件指南](docs/USER_GUIDE.zh-CN.md#openpgp-mail) · [原生交付说明](docs/openpgp-mail-native-delivery.md)

## 界面截图

Linux 运行时主窗口实机截图（`1120×780`，融合式 `文件 / 工作区 / 语言 / 帮助` 菜单栏、浅色 Fluent 双层卡片与底部固定状态栏 `librnp 0.18.1`、`3 把密钥 · 就绪`），通过 [`.github/workflows/linux-screenshot.yml`](.github/workflows/linux-screenshot.yml)、`cmd/seeddemo`（仅截图 CI 使用，不打入发布产物，写入 `Alice Chen` 含 2 把子密钥、`Carol Smith` 与仅公钥 `Bob Tanaka` 3 把演示密钥）及 [`scripts/capture-linux-screenshots.sh`](scripts/capture-linux-screenshots.sh) 自动采集：

![RnpArmor 主窗口（简体中文，Linux 运行时）](docs/screenshots/rnparmor-linux-zh.png)

<details>
<summary>英文界面截图</summary>

![RnpArmor 主窗口（英文，Linux 运行时）](docs/screenshots/rnparmor-linux-en.png)

</details>

<details>
<summary>日文界面截图</summary>

![RnpArmor 主窗口（日文，Linux 运行时）](docs/screenshots/rnparmor-linux-ja.png)

</details>

<details>
<summary>更多工作区与独立 About 子窗口截图（简体中文）</summary>

**文本工作区**（`② 文本加解密与签名`，展示四个任务标签与左右输入、结果分栏）：

![RnpArmor 文本工作区（简体中文，Linux 运行时）](docs/screenshots/rnparmor-linux-text-zh.png)

**文件工作区**（`③ 文件加解密与签名`，展示四个文件任务标签与左右任务、摘要分栏；截图早于 OpenPGP 邮件标签）：

![RnpArmor 文件工作区（简体中文，Linux 运行时）](docs/screenshots/rnparmor-linux-file-zh.png)

**Packet 与特性**（`④ Packet 检视与算法特性`，展示演示签名文件 `demo-signed.asc` 的真实 JSON Packet 解析结果与 `librnp 0.18.1` 算法支持矩阵）：

![RnpArmor Packet 与特性（简体中文，Linux 运行时）](docs/screenshots/rnparmor-linux-packet-zh.png)

**独立无菜单非模态 About 子窗口**（`帮助 → 关于`，`580×520`，展示 `v0.0.7` 版本、作者、仓库地址、`librnp 0.18.1` 及本地动态库路径）：

![RnpArmor About 子窗口（简体中文，Linux 运行时）](docs/screenshots/rnparmor-linux-about-zh.png)

</details>

## 功能总览

1. **浅色 Fluent 与磨砂玻璃视觉壳 + MyGo 五大工作区 GUI + 4 组菜单栏 + 独立 About 子窗口**
   - **浅色 Fluent 主题与双层景深（`cmd/rnparmor/style_ui.go`）**：
     - 专注浅色外观（`rnpLightTheme`），同时遵循系统高对比度、字号缩放与强调色偏好。
     - 双层景深布局：浅冷灰画布（`#edf1f7`，Windows 11 下开启原生 **Mica** 透底材质，Windows 10 与 Linux 自动降级为浅冷灰）托起各工作区与子窗口的纯白（`#ffffff`）圆角阴影卡片（`rnpCard`）。
     - 克制立体质感按钮（`rnpButton` / `rnpPrimaryButton` / `rnpDangerButton`）：主/次/危险按钮采用细腻垂直渐变、顶部高光与底部折边、悬停微浮阴影以及按下微沉 `1 DIP` 反馈。
     - 应用内下拉选择框、右键菜单、菜单面板与 Toast 轻提示统一接入 `mygo/plugins/glass` 磨砂玻璃与圆角投影效果。
   - 工作区：
     - 钥匙圈与生成（主从双栏密钥管理视图）
     - 文本加解密与签名验签
     - 文件加解密与签名验签
     - Packet 检视与算法特性
     - 便携钥匙圈存储
   - 三语词典位于 `cmd/rnparmor/i18n.go`，零外部依赖。
   - 应用图标（通过 `assets/icons/icons.go` 内嵌透明 `256×256` PNG `assets/icons/rnparmor-256.png`，即 `icons.AppIconPNG`）在运行时通过 `w.SetIcon(...)` 设置到主窗口及子窗口（**关于**、**新建密钥**、**粘贴导入密钥**），并在 macOS 上通过 `mygo.App.Dock.SetIcon(...)` 设置 Dock 图标。
   - 适配三平台的顶部菜单栏（含文件 / 工作区 / 语言 / 帮助 4 组三语菜单，macOS 额外在最前挂载标准原生应用菜单）：
     - **Windows**：隐藏传统标题栏（`TitleBarHidden`，`40 DIP` 顶栏配 Mica 材质）并在窗口内顶部启用自绘融合式菜单栏（留出右上角系统窗口控制按钮安全区，标题与空白区域可直接拖动窗口）；**Linux**：保留窗口管理器标题栏并内嵌同款现代菜单栏；**macOS**：保持顶部原生系统菜单栏（首位为应用菜单，包含`关于`、`服务`、`隐藏 / 隐藏其他 / 全部显示`及绑定 `Cmd+Q` 的`退出`，随后依次为文件 / 工作区 / 语言 / 帮助）。
     - 文件：选择文件夹...、打开会话、加载钥匙圈、保存钥匙圈、退出（各平台通过菜单`文件 → 退出`，以及 macOS 上通过 `Cmd+Q`、应用菜单`退出`或 Dock 右键`退出`时，均先弹出三语退出确认对话框，并在当前有 `librnp` 操作执行时额外提示；系统关机/注销 `SessionEnding` 与直接点击主窗口关闭按钮 `×` 不受二次弹窗阻塞）。
     - 工作区：5 个单选菜单项，与工作区 Tab 双向联动。
     - 语言：三语单选项（`English`、`中文`、`日本語`），切换后实时刷新菜单栏、主窗口与已打开的子窗口（**关于**、**新建密钥**、**粘贴导入密钥**）。
     - 帮助：打开独立 About 子窗口（关于）。
   - 语言可由 `--lang en|zh|ja`、`RNPARMOR_LANG`、`LANG` 预设。
   - **底部固定状态栏与分级通知反馈**：
     - 主窗口最下方固定显示单行状态栏（精简移除原顶部堆叠的版本/路径/状态文字，释放工作区高度），展示 `librnp <版本>`、单行自动省略的 `librnp` / `rnp.dll` 库路径（悬停查看完整路径，点击一键复制并弹出**`已复制库路径`**轻提示）、当前主密钥数量，以及 **`就绪`** / **`忙碌 · <操作>`** 状态；
     - 采用分级结果反馈（方案 A）：常规操作成功在状态栏正上方弹出 4 秒自动收起的轻提示（悬停可暂停计时、可手动点击 **`×`** 关闭且不遮挡状态栏）；文本/文件验签结果与主窗口失败弹出应用内圆角 **`AlertDialog`**（点击 **`确定`** 关闭）；打开中的子窗口内联报错保留在子窗口本地；启动自动加载保持静默，且所有提示自动脱敏口令与私钥内容。
   - **独立无菜单非模态 About 子窗口（`580×520`）**：
     - 单实例聚焦、固定尺寸、无菜单栏（非 macOS 平台调用 `SetMenu(nil)`）、带关闭按钮。
     - 关闭 About 窗口不影响主窗口；主窗口关闭时联动关闭 **关于**、**新建密钥** 与 **粘贴导入密钥** 子窗口；语言切换时窗口标题与内容同步刷新。
     - 展示应用版本（`appVersion`，如 `v0.0.4` 或 `dev`）、作者（`r404r (https://github.com/r404r)`）、仓库地址（`https://github.com/r404r/RnpArmor`）、RNP 上游地址与 `librnp` 版本、本地动态库路径（`rnp.dll` / `librnp.so`）、密钥库目录（便携工作区路径及 `pubring.gpg`/`secring.gpg` 存在状态）与 GUI 框架/运行时栈（MyGo / purego / Botan 版本）。

2. **`internal/rnp` 能力扩展**
   - 补齐密钥迭代/定位（主密钥摘要内嵌子密钥 `Subkeys` 与受保护状态 `IsProtected`）、密钥导入（`ImportKeys`）、公私钥/吊销证书导出（`ExportRevocation`）、完整子密钥生命周期管理（`AddSubkey`、`SetKeyExpiration`、`RevokeKey`、`DeleteSubkey`，含用途算法合法性校验 `UsageAllowsAlg` 与拒绝误删主密钥保护）、删除、JSON 导出。
   - 支持无口令仅公钥/只读会话（`OpenOptionalPass`），以及仅 `pubring.gpg`（无 `secring.gpg`）的独立加载与保存。
   - 基于 `rnp_op_generate_*` 操作接口（`GenerateKeyWithSpec`）的多算法密钥生成、精确有效期设置（`0` 为永不过期，支持 `1`/`2`/`5` 年并写入 `rnp_op_generate_set_expiration`），以及可选 OpenPGP RFC 4880 无口令保护私钥生成（`Unprotected: true`）。
   - 文本能力：加密/解密、clearsign/detached/inline 签名与验签。
   - 文件能力：带选项的加解密与签名验签。
   - Packet 文本/JSON 检视与算法特性查询。
   - 验签结果扩展：状态、哈希、签名者、时间戳等。

3. **安全边界（portable 优先）**
   - 加载动态库前校验 `SHA256SUMS`。
   - Windows 端使用 `LoadLibraryEx` 约束搜索路径。
   - 仅支持显式路径钥匙圈读写，不依赖默认钥匙圈；启动默认空口令（不预填明文默认口令）、口令输入掩码化、私钥复制采用隐秘剪贴板标记，导出私钥与吊销证书使用 `0600` 权限。
   - 只读操作不改写磁盘钥匙圈，文件发布遵循防覆盖语义。

4. **Windows portable 构建、GUI 子系统与 smoke 流程加固**
   - Windows 构建使用 `-H=windowsgui`（Windows GUI 子系统），双击启动不弹出黑色控制台窗口。
   - `cmd/genwinres` 在构建期基于 `assets/icons/rnparmor.ico` 生成临时 AMD64 COFF `.syso` 资源文件，使 `rnparmor.exe` 内嵌 `.rsrc` 图标资源；`packaging/windows/rnparmor.iss` 配置 `SetupIconFile` 为安装程序设置图标。
   - `scripts/build-windows.ps1` 通过 `dumpbin /headers` 同时校验 `Windows GUI` PE 子系统与 `.rsrc` 资源节，通过 `dumpbin /imports` 审计 `rnparmor.exe` 与随包全部 DLL 的 PE 导入表（仅允许系统 DLL 白名单与同目录随包 DLL），并将子系统信息记录于 `windows-report.txt`。
   - `rnparmor.exe --smoke-test` 支持 `--smoke-out <path>` 将冒烟结果写入文件，便于 `-H=windowsgui` 产物在 CI 中进行确定性校验。
   - Windows 脚本将 `PATH` 收窄至 `System32` 后先执行 `--smoke-test --smoke-out`，再做有超时保护的 GUI 进程探针。
   - Windows CI（`smoke.yml` / `release.yml`）默认缓存并下载复用钉扎的 `r404r/rnp@v0.18.1-win.2` 预编译 zip（`-Stage prebuilt-rnp`）；Linux/macOS CI 及 Windows 源码回退阶段继续使用 `out/deps` 依赖缓存。

5. **自动多平台打包发布工作流**
   - `.github/workflows/release.yml` 在 `v*` Tag 推送或手动触发时执行。
   - 同时构建 macOS Apple Silicon（`arm64`）、Linux（`amd64`）与 Windows（`amd64`）产物并附带各平台图标（macOS `RnpArmor.app` 内置 `RnpArmor.icns`、Linux 便携包附带 `rnparmor.png`、Windows 含 `.rsrc` 与 `SetupIconFile`）。
   - 三平台通过后创建/更新 GitHub Release，并上传：
     - `rnparmor-macos-arm64.dmg`（内含 ad-hoc 签名的 `RnpArmor.app`，最低 macOS 13.0）
     - `rnparmor-linux-amd64.tar.gz`
     - `rnparmor-windows-amd64-setup.exe`（Inno Setup 6 当前用户免管理员安装程序）
     - `rnparmor-windows-amd64.zip`（Windows 便携包）
     - `windows-report.txt`
     - `rnparmor-${TAG}-SHA256SUMS.txt`

## 架构与目录

- `assets/icons/`
  - `rnparmor.png`、`rnparmor-256.png`、`rnparmor.ico`、`RnpArmor.icns`：多平台透明应用图标资产。
  - `icons.go`、`icons_test.go`：内嵌 `rnparmor-256.png`（`icons.AppIconPNG`）供运行时窗口与 Dock 图标使用。
- `cmd/rnparmor/`
  - `main.go`：MyGo 主程序、分平台窗口外观策略（`mainWindowOptions`：Windows 隐藏标题栏并启用 Mica，Linux/macOS 保留默认标题栏）、运行时窗口/Dock 图标设置、分平台菜单栏模板（`menuTemplateForOS`：在 macOS 首位挂载含`关于`、`服务`、`隐藏`/`隐藏其他`/`全部显示`与绑定 `Cmd+Q` `RoleQuit` 的原生应用菜单 `darwinApplicationMenu`，各平台保留`文件 → 选择文件夹...` 及经由 `requestQuit` 的`文件 → 退出`）、退出确认守护（`OnBeforeQuit` / `OnQuitCanceled` 与 `shouldInterceptQuit`，仅在 macOS 主窗口存活且非系统注销 `SessionEnding` 时拦截并弹出带忙碌状态感知的三语退出确认框，放行 `SessionEnding`、直接点 `×` 关闭与非 Darwin `SIGTERM`）、浅色 Fluent 画布/卡片与按钮适配（`prepareSurface` / `rnpCard` / `rnpButton`）、主窗口底部固定状态栏与 `AlertDialog` 宿主、启动静默自动加载钥匙圈（`runSilent`）、默认空口令与 `OpenOptionalPass`、5 工作区切换（在文本与文件工作区集成共享收件人/签名者下拉选择器、通过 `passphraseRow` 提供带独立显隐状态 `showTextEncPass`/`showFileEncPass` 的对称口令输入框，并在文件与 Packet 页嵌入原生文件选择按钮）、`580×520` 非模态 About 子窗口、`+ 新建密钥` 口令明文开关与提交校验状态（`newKeyShowPass`、`newKeyShowPass2`、`newKeyChecked`）、便携页 `passphraseRow` 解锁口令与 `showUnlockPass` 显隐开关、子密钥弹窗显隐状态（`subShowPass`、`expiryShowPass`、`revokeShowPass`，并在 `applyResult` 提交成功关闭时调用对应 `reset*PassUI`）、异步会话操作、`--smoke-out` 及构建注入 `appVersion` 展示/输出。
  - `style_ui.go`：浅色 Fluent 与局部磨砂玻璃视觉实现层（遵循系统高对比度/字号/强调色偏好的 `rnpLightTheme`、`#edf1f7` 画布与 Windows 11 原生 Mica 透底兼容、`rnpCard` 纯白圆角阴影卡片、带垂直渐变/高光/折边/1 DIP 按压下沉的 `rnpButton` / `rnpPrimaryButton` / `rnpDangerButton`、带 `passEyeIcon`/`passEyeOffIcon` SVG 图标与 `flipPassVisible` 的口令显隐切换按钮 `rnpPassEye`、`useIntegratedMenuBar` / `viewIntegratedMenuBar` 可拖动融合菜单栏并将`文件 → 退出`路由到 `requestQuit`、`ui.PopoverMenus` + `mygo/plugins/glass` `menuGlass` / `glassMenuPanel` 下拉与右键磨砂浮层，以及 `toastGlass` 磨砂轻提示样式）。
  - `feedback_ui.go`：主窗口底部固定状态栏（`viewStatusBar`：半透明浅色底栏展示 `librnp` 版本、单行省略可悬停看全路径并点击复制的动态库路径、主密钥数量计数与 `就绪` / `忙碌 · <操作>` 状态）、位于状态栏正上方的 `toastGlass` 磨砂玻璃轻提示视口（`viewToastViewport`，`toastLifetime = 4s`、悬停暂停、手动 `×` 关闭）、方案 A 分级路由（`noteActionFeedback` / `feedbackRoute`：成功 Toast、验签结果与主窗口错误 `AlertDialog`、未关闭子窗口内联报错保留、启动静默加载）与 `safeNotice` 脱敏（口令替换 `••••` 并隐藏 `BEGIN PGP PRIVATE` / `BEGIN PGP SECRET` 区块）。
  - `keys_ui.go`：Phase 1 `rnpCard` 双栏钥匙圈管理工作区（`+ 新建密钥`、`导入文件...`、`粘贴导入...`、`刷新`、只读工作目录 + 原生`选择文件夹...`）、所有权分段过滤（`全部` / `我的密钥` / `公钥`）、`密钥 ID (16)` ↔ `指纹 (40)` 切换、实时搜索（覆盖主密钥与子密钥）、带子密钥计数和展开按钮的可排序主密钥列表、右侧详情检视栏（4 字符分组指纹复制并触发 `copyFingerprintText` 轻提示、徽章含主密钥`认证`与`无口令保护`、内嵌子密钥操作卡片与 `+ 添加子密钥...`、带确认提示/隐秘剪贴板/`0600` 落盘的公钥/私钥/吊销证书导出、原生二次确认 `删除密钥...`、可折叠 `原始密钥 JSON`）、脱敏异步错误弹窗（`reportAsyncErr`）、`validateNewKey`、`resetNewKeyPassUI`（在新建密钥弹窗打开、关闭及 `OnClosed` 回调时复位口令显示开关与校验报错），以及 `rnpCard` 样式的`粘贴导入密钥`独立子窗口。
  - `subkey_ui.go`：左侧树形可折叠子密钥行构建与选中高亮联动（默认展开的 `  └ 子密钥` 缩进行，联动 16/40 位 ID 展示）以及基于 `rnpCard` 的完整子密钥生命周期弹窗（`添加子密钥` `560×680` 按用途约束算法与曲线/位宽联动、`修改子密钥有效期` `480×420`、`吊销子密钥` `500×460` + 二次确认、警告确认`删除...`、子密钥`无口令保护`徽章、子密钥指纹复制轻提示、3 个子密钥弹窗的 `passphraseRow` + `rnpPassEye` 显隐开关与打开/关闭/`OnClosed`/提交自动复位函数 `resetAddSubPassUI`/`resetExpiryPassUI`/`resetRevokePassUI`，以及对无口令主密钥免填会话口令的支持——主动填写口令时仍可单独加密新子密钥）。
  - `keygen_ui.go`：采用 `rnpCard` 布局的可滚动 `560×640` `+ 新建密钥` 弹窗，提供 5 档算法预设（`现代推荐（Ed25519 + Curve25519）` 默认推荐、`RSA 4096 + RSA 4096`、`RSA 3072 + RSA 3072`、`NIST P-256（合规）` 与自动展开高级区的`自定义`）、预设偏离自动切回自定义逻辑、随所选主密钥/加密子密钥算法联动的有效曲线或位数选择器、`passphraseRow` 附带 `rnpPassEye` 口令显隐开关（打开/关闭/提交后自动复位隐藏）、口令不一致实时字段高亮与自动清除（`passMismatchVisible` / `syncNewKeyPassError`）、`submitNewKey` 拦截提交并显示红色内联错误框（覆盖单侧留空）、实时加密/未加密保存提示（双口令均留空时生成 RFC 4880 无口令私钥；`takeNewKeyPassphrase` 只把填写的口令用于这一把钥匙，不留成下一次的默认口令），以及三语动态说明与悬停 Tooltip 提示。
  - `studio_ui.go`：Phase 2 共享主密钥收件人下拉选择器（`+ 添加` 忽略大小写与空格去重、`清除` 及手动编辑列表）、含私钥主密钥签名者下拉框（`使用当前选中密钥（默认）` + 手动指纹覆盖）以及文件工作区与 Packet 页的 Fluent 按钮与原生 `浏览...` / `另存为...` 文件对话窗封装。
  - `i18n.go`：EN/ZH/JA 三语词典（中文统一使用「主密钥 / 子密钥」，英文 `Primary Key / Subkey`，日文 `主鍵 / 副鍵`）、状态栏/轻提示/弹窗词条、三语退出确认与忙碌提示词条（`dlg.quit_title`、`dlg.quit_msg`、`dlg.quit_busy_msg`、`btn.quit`）、新建密钥预设、口令显隐悬停提示（`tip.show_passphrase` / `tip.hide_passphrase`）、无口令保护徽章/未加密提示与子密钥管理说明/悬停提示、语言解析与完整性校验。
  - `main_test.go`：冒烟输出与文件写入、菜单模板结构（`TestMenuTemplateLayoutAndRadioLanguage`、校验 Linux/Windows 4 组菜单 vs macOS 含标准应用菜单及单点 `Cmd+Q` 绑定的 `TestMenuTemplateForOS`）、`TestQuitConfirmState`（校验退出拦截、`SessionEnding`/`mainClosed`/非 Darwin 放行、取消恢复与三语空闲/忙碌退出提示）、`TestFluentGlassChrome`（Windows 隐藏标题栏+Mica vs Linux/macOS 默认标题栏、融合菜单栏开关、浅色画布与高对比度/字号偏好、主/次/危险按钮外观及 `menuGlass` / `toastGlass` 校验）、`TestPassphraseEyeEverywhere`（验证全部 6 处工作区/子密钥显隐开关默认隐藏、`flipPassVisible` 空指针保护、彼此独立切换、关闭/`reset*PassUI`/`applyResult` 成功路径复位与失败报错保留、三语眼睛提示校验及 `.Password(` 仅存于 `keygen_ui.go` `passphraseRow` 的回归守卫）、状态联动、`TestKeyManagerFilterSearchSortAndForms`（钥匙圈筛选/搜索/排序/ID 切换、设口令与空口令校验、眼睛显隐切换与关闭复位、口令不一致实时字段提示/提交拦截不改动会话口令及修改一致后自动清除）、`TestKeygenPresetsSyncAndTips`、`TestSubkeyTableExpiryUsageAndCatalog`、`TestStudioKeyPickersAndFileDialogPaths`、`TestI18nComplete`、`TestStatusBarAndFeedback`、文本解密/验签输入解析、收件人留空回退规则单元测试，以及基于真实 `librnp` 的端到端 GUI 动作回归单测（`TestUIStateActionsEndToEnd` 与 `TestUIStateEmptyPassphraseLifecycle`）。
- `cmd/genwinres/`
  - `main.go`：零第三方依赖的纯 Go AMD64 COFF `.syso` 资源生成器，构建时将 `rnparmor.ico` 临时嵌入 `rnparmor.exe`。
- `cmd/seeddemo/`
  - `main.go`、`main_test.go`：仅用于截图 CI 的临时演示数据初始化工具（`--dir`），写入 3 把演示主密钥（`Alice Chen` 含口令及额外签名子密钥、`Carol Smith` 无口令保护、`Bob Tanaka` 仅公钥）及 `demo-note.txt`、`demo-signed.asc`、`demo-encrypted.pgp` 演示文件，不进入发布包。
- `internal/loadlib/`
  - `open.go`：绝对路径解析 `librnp` 并于加载前校验 `SHA256SUMS`，针对 macOS `.app` 包结构支持从 `Contents/MacOS/SHA256SUMS` 回退至 `Contents/Resources/SHA256SUMS`。
- `internal/rnp/`
  - `api.go`：purego 对 librnp 的 FFI 绑定（含 `rnp_key_is_protected` 及 `rnp_op_generate_*` 密钥/子密钥生成操作接口）。
  - `session.go`：会话生命周期（`Open`、`OpenOptionalPass`）、口令回调控制、数据模型（含 `KeySummary.Subkeys`、`IsSub`、`IsProtected`、`CanAuth`、`KeyGenRequest.Unprotected`、`SubkeyGenRequest.Unprotected`）。
  - `ops.go`：密钥管理（`GenerateKeyWithSpec` 改用 `librnp` `rnp_op_generate_*` 操作接口直接写入 `ExpirationSec`，避免 `librnp 0.18.1` 中 `rnp_generate_key_json` 忽略 `"expiration"` 并默认回落 2 年，从而让 `0` 永不过期与 `1`/`2`/`5` 年同时作用于主密钥与加密子密钥；并包含主密钥内嵌子密钥摘要、`UsageAllowsAlg`、`AddSubkey`、`SetKeyExpiration`、`RevokeKey`、带防误删主密钥保护的 `DeleteSubkey`、RFC 4880 无口令保护私钥与子密钥生成、仅公钥 `SaveTo`/`LoadFrom`、吊销证书导出）、文本/文件加解密签名验签、Packet/特性接口。
  - `session_test.go`：兼容测试 + 扩展测试（含 `TestSubkeyLifecycle`、`TestEmptyPassphraseKeyLifecycle`、`TestGenerateKeyExpiration` 实测 `Never`/指定年限对主密钥与子密钥的生效校验及仅公钥钥匙圈测试）。
- `scripts/build-windows.ps1`：Windows 构建脚本，CI 默认运行 `-Stage prebuilt-rnp`（读取 `deps/pins.json` 复用并 SHA-256 校验 `r404r/rnp@v0.18.1-win.2` 预编译包，将 `rnp.dll` 与必需同级运行时 DLL 及许可证写入 `out/lib` 与 `out/prebuilt-rnp`），同时保留原有 `fetch-deps`/`botan`/`small-deps`/`deps`/`rnp`/`all` 源码自编译阶段作为可选回退能力；打包阶段调用 `cmd/genwinres` 嵌入临时 `.syso` 图标、编译 `-H=windowsgui` 便携包与 Inno Setup 6 安装包（`rnparmor-windows-amd64-setup.exe`）、生成覆盖全包文件的 `SHA256SUMS`、校验 PE 子系统/`.rsrc` 节及 `rnparmor.exe` 与全部同级 DLL 的递归 PE 导入表，并运行测试、`--smoke-out` 冒烟与 GUI 探针。
- `scripts/build-macos.sh`：macOS Apple Silicon（`arm64`）构建脚本，编译静态依赖（`Botan 3.10.0` + `json-c 0.19`）与 `librnp.dylib`，组装 `RnpArmor.app`（写入 `Contents/Resources/RnpArmor.icns` 与 `Info.plist` 的 `CFBundleIconFile`），执行 ad-hoc `codesign --verify --deep --strict`、`go test`、`--smoke-test`，最终打包 `rnparmor-macos-arm64.dmg`。
- `scripts/capture-linux-screenshots.sh`：通过 `--seeder` 初始化演示钥匙圈后，在无头 X11（`Xvfb` + `openbox`）下结合 `--lang en|zh|ja` 与 `RNPARMOR_DEMO_SCENE` 依次截取并校验全部 11 张聚焦窗口 PNG（分辨率与非空白像素方差）。
- `packaging/windows/rnparmor.iss`：Windows 安装程序（`rnparmor-windows-amd64-setup.exe`）的 Inno Setup 6 脚本（含 `SetupIconFile`，并显式打包 `rnparmor.exe`、`*.dll`、`SHA256SUMS`、`LICENSE`、`PORTABLE.txt`、`DEPENDENCIES.txt` 与 `licenses\*`）。
- `docs/`
  - `USER_GUIDE.md` / `USER_GUIDE.zh-CN.md`：中英文双语终端用户安装、工作区操作与排查指南。
  - `screenshots/`：Linux 演示钥匙圈 11 张实机截图（主窗口 `rnparmor-linux-{en,zh,ja}.png` 及文本/文件/Packet/About `rnparmor-linux-{text,file,packet,about}-{en,zh}.png`）。
- `.github/workflows/smoke.yml`：`linux`、`windows-portable`（预编译 `rnp_windows_portable` 缓存与快速打包）与 `macos-arm64` 三平台 CI（含缓存与同分支并发自动取消）。
- `.github/workflows/release.yml`：Tag/手动触发的多平台自动打包发布。
- `.github/workflows/linux-screenshot.yml`：编译 `librnp.so`、`rnparmor` 与 `seeddemo` 并调用 `scripts/capture-linux-screenshots.sh` 采集 11 张 Linux 实机截图（含 `cmd/rnparmor/**`、`cmd/seeddemo/**`、`scripts/capture-linux-screenshots.sh`、`.github/workflows/linux-screenshot.yml` 或 `assets/icons/**` PR 变更触发），上传 `rnparmor-linux-screenshots` artifact，并可在非 `main` 分支将更新后的 11 张 PNG 提交至 `docs/screenshots/`。

## 五大工作区说明

### 1）钥匙圈与生成

在**全部**、**我的密钥**和**公钥**中，已过期或已吊销的密钥行使用灰底，带子密钥的有效主密钥行使用浅紫底。私钥组里没有私钥材料的公钥子密钥行保持原来的底色。选中时加描边，状态仍清晰可见。高对比模式使用主题配色，并在已过期或已吊销的密钥行顶部加横线。

- 主从双栏密钥管理视图，顶部工具栏集成 `+ 新建密钥`、`导入文件...`、`粘贴导入...`、`刷新` 与只读工作目录 + 原生`选择文件夹...` 选择器。
- 密钥列表的**算法**列和详情都显示主密钥与子密钥的曲线、位数，例如 `EdDSA · Ed25519 · 255` 或 `RSA · 3072`。两把密钥都有曲线时，详情顶部显示主密钥与 librnp 默认加密子密钥的曲线组合。
- 滚动时，密钥工作区的工具栏、工作目录、筛选和搜索框固定可见。密钥表格和详情栏随窗高调整，各自纵向滚动。表格纵向滚动时保留列标题，列较宽时仍可横向滚动。名称 / 邮箱默认使用其余列剩下的宽度。拖动表头右缘可以手动调节，最窄为 120 个逻辑像素。本次运行期间保留手调列宽，表格仍铺满列表栏。
- 完整工具栏放不下表头和一整行密钥时，**新建密钥**保留在工具栏，其余工具栏命令收进**更多操作**。工作目录、筛选、密钥 ID 模式和搜索仍可直接使用。窗高足够时会恢复完整工具栏。
- **导入文件...** 可在同一次原生对话框里选择一个或几个密钥文件，Windows、macOS 与 Linux 均走现有系统对话框。每个文件单独检查。通过的文件一起导入，并在对话框关闭时的工作目录上只写一次。不是密钥的文件会跳过并写出文件名，空文件和没有密钥内容的装甲文件也一样。取消、读不出的文件、不是普通文件、超过导入大小限制，以及工作目录已更换，都不会写入。**粘贴导入...** 仍是一块文本。邮件里的公钥复核仍是一个文件。自动化测试在 Linux 上用 librnp 覆盖这些规则，没有打开原生对话框，也没有在 Windows 或 macOS 上运行。
- 当前工作区页签使用实心蓝底，`全部` / `我的密钥` / `公钥` 的选中项使用浅蓝描边。两处均有独立的键盘焦点环，并适配高对比设置。
- 密钥组默认展开，箭头旁显示子密钥总数。悬停在 `99+` 可查看实际数量。手动展开或收起的状态在会话内随筛选和排序保留。按 UID、Key ID、指纹或算法搜索时，匹配子密钥会临时展开其所在组。清空搜索后恢复手动状态，选中的子密钥若被收起则选回主密钥。同一表格支持 `密钥 ID (16)` ↔ `指纹 (40)` 切换及子密钥详情联动。
- 右侧详情栏展示 4 字符分组完整指纹与一键复制、所有权/状态/`无口令保护`/能力徽章（含主密钥`认证`徽章）、`子密钥`卡片列表与含私钥主密钥下的完整子密钥生命周期操作（`+ 添加子密钥...` `560×680` 按用途校验允许算法、`续期 / 改有效期...` `480×420`、`吊销...` `500×460` + 二次确认，以及带保护提示且拒绝误删主密钥的`删除...`；三个子密钥弹窗口令框均统一采用 `passphraseRow` / `rnpPassEye` 显隐开关并在打开、关闭及提交后自动复位隐藏）、`复制公钥` / `导出公钥 (.asc)...`、私钥专属的确认弹窗`导出私钥 (.asc)...` / 隐秘剪贴板`复制私钥` / `吊销证书...`（`.rev.asc`）、原生二次确认`删除密钥...` 及可折叠`原始密钥 JSON`。对`无口令保护`主密钥执行添加子密钥、续期、吊销、删除及后续加解密、签名验签时均允许留空口令（若在`+ 添加子密钥...`中主动填写口令，新建子密钥仍会单独加密保护）。
- 独立 `+ 新建密钥` 弹窗（`560×640`）支持名称/邮箱、可选掩码`口令` + `确认口令`（两侧均配有 `rnpPassEye` 眼睛图标显隐开关及三语 `显示口令`/`隐藏口令` 悬停提示，打开、关闭及提交后自动复位隐藏）、口令不一致时即时触发红色字段高亮并在点击提交后弹出红色内联错误框通过 `submitNewKey` 拦截生成（含单侧留空，修正一致后由 `syncNewKeyPassError` 自动清除）、有效期（`永不` / `1 年` / `2 年` / `5 年` 底层改由 `rnp_op_generate_*` 操作接口写入，确保 `永不` 即 `0` 秒真正永不过期而不再受 `librnp 0.18.1` 默认 2 年回落影响），提供 5 档算法预设（`现代推荐（Ed25519 + Curve25519）` 默认推荐、`RSA 4096 + RSA 4096`、`RSA 3072 + RSA 3072`、`NIST P-256（合规）` 与`自定义`）以及可折叠高级算法选项（按主密钥/加密子密钥算法联动有效曲线与位数，并提供三语动态说明与悬停提示）。两项口令均留空时，下方明确提示将以未加密形式保存并生成 OpenPGP RFC 4880 无口令保护私钥；启动默认空口令状态下即可浏览与导入仅公钥钥匙圈（仅 `pubring.gpg`）。
- 只读操作不改写磁盘钥匙圈，空会话显式保存受保护报错，删除最后一把密钥会清理空文件。

### 2）文本工作区

- 在加密、解密、签名、验签四个互斥任务间切换；左侧输入，右侧展示结果，初始分栏比例为 54% / 46%。
- 加密方式二选一：密码或收件人公钥。没有可用公钥时默认密码，有公钥时默认公钥；手动选择后保持选择，不会静默回退到当前选中密钥。
- 密码加密需填写密码和确认密码，均可通过眼睛按钮显隐；确认框非空且不一致时实时提示，空密码或不一致会阻止提交。公钥模式需要收件人。未启用混合加密时只提交所选方式的凭证。
- 默认折叠的高级选项包括加密算法、压缩、加密同时签名及混合加密。混合加密默认关闭；公钥或密码任一方式都能解密，并非双重加锁。
- 签名仍在本页留有钥匙口令框。已经填写就用填的，不再弹窗。框是空的且私钥有口令时，会再问一次。没设口令的私钥不问。解密会先判断 OpenPGP 输入，并在输入下方给出**解密方式**。默认使用私钥。自动匹配只看当前工作区：只有一组匹配时直接使用，有多组时请你选择。指定私钥时，本次只使用这把主钥及其子钥。选错会提示重选，不会改试另一把。匿名收件人不会靠扫遍工作区钥匙来匹配。只有密文确实带有密码包时才出现**消息密码**。纯密码只显示这一路。混合密文默认私钥，只有你主动切换才改用密码，一路失败也不会自动改走另一路。私钥口令只问这次实际要解锁的那一把。口令和密码在操作结束后清除。结果写出确认到的主钥和完整指纹；只有确认到子钥才列出子钥。密码结果不显示密码。带签名的文本用密码解密时，只用工作区公钥验签，不读取私钥圈。成功判据与**解密文本**和私钥路对同一段文本一致：缺少签名公钥或签名无效时不返回明文。未加密的已签名文本使用**验签文本**。单独的分离签名使用**前往验签**，不会自行提取原文。结果可复制或清空，加密和签名结果可分别送去解密或验签测试。已吊销的加密子钥仍可按完整指纹选中，吊销前写给它的密文仍能解密。会话密钥已被接受但完整性失败时，这是完整性错误，不是密码错误，也不是选错钥匙，并且不保留明文。既不能证明口令被拒、又不是选错钥匙、也不是完整性失败时，仍留在当前方式里重选。同一份密文里还有匿名收件人时，手选的那一组不会被具名匹配换掉；已经能确定具名收件人时，自动匹配仍只使用这些具名组。ASCII 铠甲会先由函数库完整解码一次，成功后才整理外层包。校验行被截断或过短、缺少结束行、结束标签不匹配时，本次直接停止，不产出明文，也不当成口令错误。函数库仍接受的校验数值错误会继续解密。第一次不带口令的尝试只检查公钥会话包。标准 PGP Marker 出现在加密正文之前的任何位置都会先被验证并忽略，不限于开头。密码包不参与私钥口令对错的判断。整次都不能解开才询问口令。选错的私钥即使口令正确，也只提示重选，不会再说口令错误。错误的消息密码不会改试私钥，选错的私钥也不会借用消息密码。选择子钥时先聚焦筛选，按完整指纹过滤，确认按钮是「解锁这把子钥」。筛选里有没有字，按一次 Esc 都会关闭并回到选钥按钮。

### 3）文件工作区

- 文件页使用相同的四任务分栏、加密方式、密码确认、高级选项及签名口令。解密与文本页使用同一套选钥和消息密码规则。加密输入需要新的目标文件，且不覆盖已有文件。仍带原文的未加密清晰签名或内嵌签名，主按钮仍是**前往验签**，旁边提供**提取原文**，并标明原文未经签名验证。目标为空时不能提取，已有文件不覆盖。成功只报告保存位置和这条未验证说明，不涉及私钥、密码，也不表示签名有效。分离签名不能提取，也不写目标：该文件进入签名路径，来源留空，保留已经填写的目标但先隐藏另存，直到再次出现可解密的输入。验签不写该目标。提取原文，以及要显示签名结果的密码解密，只载入工作区公钥，不读私钥圈。缺少签名钥和签名无效分开显示；提取失败会显示错误且不写文件。明文完成暂存后、最终决定发布前，会再核对源文件的真实身份和摘要。有变化就不发布。若发布先完成，随后的取消只保留这一条成功回执。用文件选择器换来源或目标，或者在路径框里键入或粘贴，都在同一动作里作废还在进行的发布。晚到的成功回执只在仍是同一次请求时保留。把路径改走再改回来、在私钥和消息密码之间切换，或是另选一把钥匙，都不会把旧回执写回来。
- 原生文件对话框用于选择源文件、目标文件和签名路径。右侧展示任务摘要与输出或验签报告；文件操作仍要求绝对路径并防止覆盖已有文件。

### 4）Packet 与特性

- `Packet 输入文件`支持原生`浏览...` 文件打开对话窗（默认优先 OpenPGP 扩展名），支持 OpenPGP Packet 文本或 JSON 解析。
- 全局或 `type:name` 的特性查询。

### 5）便携钥匙圈存储

- 只读**工作目录**展示 + 原生**选择文件夹...** 选择器，支持显式`打开并加载`、`保存`与`刷新密钥`（兼容仅 `pubring.gpg` 与完整 `pubring.gpg` + `secring.gpg`）。启动默认为启动工作目录；若该目录是文件系统根（macOS 从访达或程序坞打开时为 `/`），则使用当前用户的主目录。偏好保存在配置文件中（用户配置目录下的 `RnpArmor/config.json`；仅当可执行文件旁有 `PORTABLE.txt` 时，写在其旁的 `config.json`）。口令不会写入该文件。这一页没有口令，有口令的私钥在复制、导出或签名时再问。解密只问实际要解锁的那一把。
- 可将选中的公钥发布到 `keys.openpgp.org`（默认；确认信留在邮箱里）或 `keyserver.ubuntu.com`（不核验邮箱，且发布后不能撤销），也可在这两台服务器上搜索并把选中的结果导入当前工作目录，导入后不会自动标成可信任。搜索用模态窗口打开，结果放在标为「搜索结果」的线框里。
- 可在钥匙详情里用自己能认证的私钥给别人的主钥用户名签名：先逐字核对双方完整指纹，签名写入当前工作目录的那把公钥，不会把对方标成可信任，也不会改私钥或上传。
- 可在别人的主钥详情里，对选中的用户名记下「已核对」。确认页展示这把主钥的完整指纹，必须勾选后才写入。记录在该工作目录的 `rnparmor-identity-checks.json`（Unix 权限为 `0600`，Windows 继承工作目录权限）。复制整个文件夹会把记录一起带走；换一个目录就看不到。它不是认证签名，也不是信任。公钥导出、发布、`pubring.gpg` / `secring.gpg` 和验签都不会带上或使用它。详情里的状态用浅色文字。
- 钥匙详情会读出别人用户名上已经存在的认证撤回。每一行分开显示签名是否通过校验，以及这条认证当前是否仍有效。期限是签名创建之后的秒数，零表示没有期限；没能读出期限时不当成当前有效。同一行还显示现在是否被撤回，包括同一秒先后不能确定、不允许撤回、没有签发人、外人、另一个用户名、没有核验的签名目标，以及撤回状态未确定。验签得到的完整指纹只在签名通过校验后显示。认证按精确的原始用户名字节分组，没有签名的用户名也保留。只有两个用户名去掉末尾空字节后看起来一样时，才标出原始字节，平常不编号。原认证的 Revocable 子包读失败时，即使没有撤回，这条认证也保持待判，不确认撤回；有匹配撤回时双方都待判。已校验但还不能确认的委托撤回，只让指定了该撤回人的那条认证待判，包括撤回带有未核验签名目标的情况；它不会把这条认证判成已撤回。同一用户名上没有指定该撤回人的另一条认证、另一个用户名，以及不是指定撤回人的签名，不会因此改判。librnp 的顶层“已过期”状态也会出现在签名尚未到生效时间的读取上。签名的错误明细用来区分尚未生效、真正到期，以及读不出明细。这三种都不写成校验失败，也都不会点亮浅绿色徽章。尚未生效时，校验一行和验签指纹都保留，效果一行写尚未到生效时间。真正到期时，校验一行和验签指纹都保留，效果一行写已到期。读不出签名时间时，校验一行保留，不写成已到期。原签发人明确较晚的撤回仍然优先。这一版不能创建撤回。
- 浅绿色的**由我的钥匙签发**只出现在同时满足这些条件的一条第三方认证上：签名通过校验、验签指纹完整、工作区里匹配的主钥有真实私钥（`None`、`Encrypted` 或 `Encrypted-Hashed`，含已用口令锁定的私钥；不含 `GPG-None`、`GPG-Smartcard` 或 `Unknown`）、签名主钥和目标主钥都还在 64 位有效期末尾之前（没有期限可以；期末之后库仍报告有效、从未有效、或读不出期末的不可以）、认证未到期，并且撤回既没有确认也没有待判。换到另一个工作目录时，这些徽章会立刻暂停，不必等新目录读完。只有仍是当前工作目录的那次刷新成功，徽章才回来。更早的工作目录晚到的结果不会恢复徽章，也不会换掉钥匙列表。另一项操作还在跑、因此这次点击被丢掉时，不会改工作目录，也不会取消暂停。工作区已经保存但钥匙列表没能重新读出时，列表还在，这些徽章先暂停，直到这次刷新成功。这不会把钥匙标成可信任。
- 有口令的私钥在复制、导出或签名时，用一次性的掩码窗口再问。这次口令不保存，也不留给下一次。没设口令的私钥不问。解密只在这次尝试确实要解锁某一把私钥时才问，并且先做一次不带口令的尝试。无关的受保护私钥不会被问到。消息密码单独填写，也不保存。

### 6）分平台菜单栏、退出确认、磨砂浮层与独立 About 子窗口

- 窗口外观与菜单栏（文件 / 工作区 / 语言 / 帮助，macOS 另在首位前置标准应用菜单）：
  - **Windows**：隐藏传统标题栏（`40 DIP` 顶栏，Windows 11 开启原生 Mica 透底，Windows 10 自动降级浅冷灰画布），在窗口顶部自绘融合式菜单栏并留出右上角系统窗口按钮区，应用标题与菜单空白区支持直接拖动窗口。
  - **Linux**：保留窗口管理器原生标题栏与控制按钮，同时在窗口顶部内嵌同款融合式菜单栏。
  - **macOS**：保持顶部原生系统菜单栏，以 **RnpArmor** 原生应用菜单打头（含`关于`、`服务`、`隐藏`、`隐藏其他`、`全部显示`与绑定 `Cmd+Q` 的`退出`），随后依次为`文件`、`工作区`、`语言`、`帮助`，并在选项卡上方显示应用标题。
- **退出确认对话框**：在各平台点击菜单`文件 → 退出`，或在 macOS 上按下 `Cmd+Q`、点击应用菜单`退出`或 Dock 右键`退出`时，会聚焦主窗口并弹出中/英/日三语确认对话框（若当前有 `librnp` 操作正在执行，额外提示`当前有操作正在执行中`）；点击**退出**确认后关闭应用，点击**取消**或按 `Esc` 则取消退出并继续运行。系统关机/注销（`SessionEnding`）以及直接点击主窗口关闭按钮（`×`）触发退出不会被二次弹窗卡住。
- 各工作区与独立子窗口内容均置于浅冷灰/Mica 背景上的纯白 `#ffffff` 圆角卡片（`rnpCard`）中，搭配渐变高光按压微沉按钮以及基于 `mygo/plugins/glass` 的磨砂下拉框、右键菜单与轻提示。
- 点击「帮助 → 关于」打开 `580×520` 固定尺寸、非模态的独立无菜单子窗口（单实例聚焦、无菜单栏、带关闭按钮）。
- 关闭 About 子窗口不影响主窗口；主窗口关闭时联动关闭 About 子窗口；切换语言时其标题与内容同步更新。
- 仅展示只读信息（应用版本、作者、仓库、RNP 上游、本地动态库路径、便携密钥库目录及 `pubring.gpg`/`secring.gpg` 存在状态、运行时栈），并明确提示不读取系统默认钥匙圈。

### 7）底部固定状态栏与分级通知反馈

- 原顶部堆叠的版本、库路径与状态文字已精简移除，改为主窗口最底部固定状态栏（`RoleStatus`），释放主工作区纵向空间。
- 底部状态栏集中展示：`librnp <版本>`、单行省略的 `librnp` / `rnp.dll` 库路径（悬停查看完整路径，点击一键复制并触发**`已复制库路径`**轻提示）、当前主密钥数量（`<N> 把密钥`）及实时状态（**`就绪`** 或 **`忙碌 · <操作>`**）。
- 操作结果按重要程度分级展示：
  - 常规操作成功（生成、导入、导出、复制公钥/私钥/指纹/库路径、删除、加解密、签名、解析数据包、查询特性、钥匙圈加载/保存、子密钥管理等）在状态栏正上方弹出 4 秒自动收起的轻提示（悬停可暂停计时、可手动点 **`×`** 关闭且不遮挡状态栏）。
  - 文本/文件验签结果与主窗口操作失败弹出圆角应用内 **`AlertDialog`**（点击 **`确定`** 关闭）。
  - 打开状态的**新建密钥**、**粘贴导入密钥**、**添加子密钥**、**修改子密钥有效期**、**吊销子密钥**等子窗口内发生的错误保留在子窗口内联红字提示；启动自动加载保持静默，且所有提示均经过脱敏处理。

## 验签语义

界面刻意区分两类信号：

- **数学有效**：签名与内容/密钥在密码学上匹配。
- **身份可信**：签名者是否被策略信任。

RnpArmor 默认只报告前者，不会自动推断后者。

## 命令行

```bash
# 探测 librnp + 校验三语词典，不进入 GUI 循环
rnparmor --smoke-test

# 将冒烟输出写入指定文件（用于 Windows -H=windowsgui 构建的 CI 确定性校验）
rnparmor --smoke-test --smoke-out out/smoke-out.txt

# 强制界面语言
rnparmor --lang en
rnparmor --lang zh
rnparmor --lang ja
```

预期 smoke 输出含：

```text
status=ok
app_version=dev
library=...
version=...
i18n=ok
```

语言预设优先级：

1. `--lang`
2. `RNPARMOR_LANG`
3. `LANG`
4. 默认 `en`

## 构建与测试

### Linux

```bash
bash scripts/build-librnp.sh
bash scripts/prepare-mygo.sh
export RNPARMOR_LIBRNP="$PWD/out/lib/librnp.so"
export GOFLAGS="-mod=readonly -modfile=$PWD/out/go.mod"
go test ./...
CGO_ENABLED=1 go test -race -gcflags=all=-d=checkptr=0 ./...
CGO_ENABLED=0 go build -o rnparmor ./cmd/rnparmor
```

### macOS（Apple Silicon / arm64）

```bash
# 一键执行：按序执行 deps -> rnp -> package（默认 --stage all）
bash scripts/build-macos.sh

# 分阶段模式（便于本地迭代与 CI 缓存）
bash scripts/build-macos.sh --stage deps
bash scripts/build-macos.sh --stage rnp
bash scripts/build-macos.sh --stage package

# 注入版本号到 Info.plist 与二进制元数据
bash scripts/build-macos.sh --stage package --version v0.0.1
```

`scripts/build-macos.sh` 面向 Apple Silicon（`arm64`），最低系统要求 `MACOSX_DEPLOYMENT_TARGET=13.0`（`LSMinimumSystemVersion=13.0`）：

- `deps`：按 `scripts/windows/botan3-modules.txt` 的 57 个模块清单编译静态 `Botan 3.10.0`（写入 `.modules-sha256` 校验印记）与静态 `json-c 0.19` 到 `out/deps`。
- `rnp`：构建 `librnp.dylib`（install name 为 `@loader_path/librnp.dylib`），静态链接 Botan 与 `json-c`，动态链接 macOS 系统自带 `/usr/lib/libz` 与 `/usr/lib/libbz2` 以及 `-framework Security`（通过 `otool -L` 校验无外部 Homebrew 等非系统路径依赖）。
- `package`：构建 `CGO_ENABLED=0 GOOS=darwin GOARCH=arm64` 的 `rnparmor`，组装 `out/dist/RnpArmor.app`（`Contents/MacOS/rnparmor`、`Contents/MacOS/librnp.dylib`、`Contents/Resources/RnpArmor.icns`、`Contents/Resources/LICENSE`、`Contents/Resources/SHA256SUMS` 与 `Contents/Resources/licenses/`，并在 `Info.plist` 写入 `CFBundleIconFile`），在严格签名校验前检查图标完备性，执行 ad-hoc 签名与 `codesign --verify --deep --strict`，运行 `go test` 与 `--smoke-test`，最终通过 `hdiutil create` 生成 `out/rnparmor-macos-arm64.dmg`。

> macOS Gatekeeper 提示：`RnpArmor.app` 仅作 ad-hoc 签名且**未经过 Apple 公证**。首次在访达中打开可能触发 Gatekeeper 安全提示（如遇提示，可通过右键 → 打开或在「系统设置 → 隐私与安全性」中放行）。

### Windows（portable 与安装版）

```powershell
# CI 默认快速路径：下载校验钉扎预编译 rnp.dll 及同级运行时 DLL，再打包
pwsh -File .\scripts\build-windows.ps1 -Stage prebuilt-rnp
pwsh -File .\scripts\build-windows.ps1 -Stage package

# 可选源码回退一键构建：按序执行 deps -> rnp -> package（默认 -Stage all）
pwsh -File .\scripts\build-windows.ps1

# 可选源码回退粗粒度分阶段模式
pwsh -File .\scripts\build-windows.ps1 -Stage deps
pwsh -File .\scripts\build-windows.ps1 -Stage rnp
pwsh -File .\scripts\build-windows.ps1 -Stage package

# 可选源码回退细粒度依赖阶段（需要 Python 3 与 Ninja）
pwsh -File .\scripts\build-windows.ps1 -Stage fetch-deps
pwsh -File .\scripts\build-windows.ps1 -Stage botan
pwsh -File .\scripts\build-windows.ps1 -Stage small-deps

# 注入应用版本（用于 --smoke-test / About 显示）
pwsh -File .\scripts\build-windows.ps1 -Version v0.0.1

# 分阶段 + 版本注入
pwsh -File .\scripts\build-windows.ps1 -Stage package -Version v0.0.1
```

Windows 依赖准备支持两条路径：

- **默认 CI 预编译路径（`-Stage prebuilt-rnp`，钉扎于 `deps/pins.json` 的 `rnp_windows_portable`）**：
  - 下载并按 SHA-256 严格校验 `r404r/rnp@v0.18.1-win.2`（`rnp-windows-x64-portable.zip`，提交 `5ede42bfd49c4992550d3c642d5d1b2286c1da9a`，SHA-256 `5886bf2bcd17ca2f0ed1e959c9e08a21865fc9c4a8bbf42d4dc691a53414361b`，`4,328,958` 字节）。
  - 将 `rnp.dll` 与 6 个必需同级运行时 DLL（`botan-3.dll`、`bz2.dll`、`libz.dll`、`MSVCP140.dll`、`VCRUNTIME140.dll`、`VCRUNTIME140_1.dll`）发布至 `out/lib`；不打入 `rnp.exe`、`rnpkeys.exe`、`README.txt` 及当前未被导入的 `getopt.dll`（仅当 `rnp.dll` 导入表引用 `getopt.dll` 时才会带入），并将全部对应第三方许可证（`RNP-LICENSE.md`、`RNP-LICENSE-OCB.md`、`sexpp-LICENSE.md`、`vcpkg-botan.txt`、`vcpkg-bzip2.txt`、`vcpkg-zlib.txt`、`vcpkg-dirent.txt`、`vcpkg-getopt-win32.txt`、`nlohmann-json-MIT.txt`、`msvc-runtime-license.txt`、`mygo-MIT.txt`、`purego-Apache-2.0.txt`）一并打入便携版与安装版的 `licenses/`。
  - 由于三个 MSVC VC143 运行时 DLL 随包紧邻 `rnp.dll` 存放，且打包阶段会对 `rnparmor.exe` 与全包 DLL 做递归 PE 导入表审计，目标 Windows 裸机无需预先安装 VC++ 运行库即可运行；同时 `SHA256SUMS` 覆盖 `rnp.dll` 与全部随包同级 DLL。
- **可选源码自编译回退（`-Stage fetch-deps` / `botan` / `small-deps` / `deps` / `rnp` / `all`）**：
  - 保留在 `scripts/build-windows.ps1` 中（需具备 Python 3 与 `ninja.exe`）。按 `scripts/windows/botan3-modules.txt` 的 57 模块清单编译精简静态 `Botan 3.10.0`，编译静态 `json-c 0.19`、`zlib 1.4`、`bzip2 1.0.8` 与 `dirent 1.24`（`dirent.h`），从源码构建静态链接版 `rnp.dll`；执行 `-Stage rnp` 会自动清理 `out/prebuilt-rnp` 印记以避免与预编译 DLL 混放，并将静态构建许可文本写入 `licenses/`。

`scripts/build-windows.ps1` 支持以下 `-Stage` 阶段参数：

1. `prebuilt-rnp`：下载并按 SHA-256 校验钉扎的 `r404r/rnp@v0.18.1-win.2`（`rnp_windows_portable`），检查 `dumpbin /imports rnp.dll`，将 `rnp.dll` 与必需同级运行时 DLL 发布至 `out/lib` 并把预编译包许可文本暂存至 `out/prebuilt-rnp/licenses`
2. `fetch-deps`：（源码回退）下载、校验并解压 `Botan 3.10.0`、`json-c 0.19`、`zlib 1.4`、`bzip2 1.0.8` 与 `dirent 1.24` 源码到 `out/src`（若 `out/deps` 热缓存已完整则自动跳过）
3. `botan`：（源码回退）编译并安装精简静态 `Botan 3.10.0` 到 `out/deps/botan`（写入 `.modules-sha256` 校验印记）
4. `small-deps`：（源码回退）编译并安装静态 `json-c`、`zlib`、`bzip2` 到 `out/deps`，准备 `dirent.h` 并将依赖许可证缓存至 `out/deps/licenses`
5. `deps`：（源码回退）依次执行 `fetch-deps -> botan -> small-deps`
6. `rnp`：（源码回退）清理 `out/prebuilt-rnp` 标记，基于缓存依赖从源码编译静态链接 `rnp.dll` 至 `out/win-build/rnp-dll/rnp.dll` 并发布到 `out/lib`
7. `package`：调用 `cmd/genwinres` 基于 `assets/icons/rnparmor.ico` 生成临时 `cmd/rnparmor/rsrc_windows_amd64.syso`，使用 `-H=windowsgui` 构建 `rnparmor.exe` 并清理临时 `.syso`，从 `out/lib` 复制全部 `*.dll` 连同 `LICENSE` 与 `licenses/`，校验 `Windows GUI` PE 子系统、`.rsrc` 资源节（`dumpbin /headers`）及 `rnparmor.exe` 与全包同级 DLL 的递归导入表（`DEPENDENCIES.txt`），生成 `PORTABLE.txt` 与覆盖全部打包文件的 `SHA256SUMS`，在将 `PATH` 收窄至 `System32` 后对打包 `rnp.dll` 执行 `go test`，运行 `--smoke-test --smoke-out` 与 GUI 探针，并产出便携 zip、Inno Setup 6 安装包（`SetupIconFile=..\..\assets\icons\rnparmor.ico`）与报告
8. `all`：（源码回退默认）依次执行 `deps -> rnp -> package`

`package` 阶段会生成 `out\dist\rnparmor-windows-amd64`，使用 `packaging/windows/rnparmor.iss`（显式包含 `rnparmor.exe`、`*.dll`、`SHA256SUMS`、`LICENSE`、`PORTABLE.txt`、`DEPENDENCIES.txt` 与 `licenses\*`）与 Inno Setup 6（`ISCC.exe`）打包安装程序，并执行：

1. `dumpbin /headers` 校验，确认 `rnparmor.exe` 为 `Windows GUI` 子系统（记录至 `out\windows-report.txt`）且包含 `.rsrc` 图标资源节
2. 将 `RNPARMOR_LIBRNP` 指向打包目录内的 `rnp.dll`、并将 `PATH` 收窄到 `System32` 后运行 `go test -count=1 -timeout 20m ./internal/loadlib/ ./internal/rnp/ ./cmd/rnparmor/`
3. 执行 `rnparmor.exe --smoke-test --smoke-out <path>`（核对 `status=ok`、`app_version=<Version>` 与 `i18n=ok`）
4. 执行带超时保护的 GUI 进程探针

输出产物：`out\rnparmor-windows-amd64.zip`、`out\rnparmor-windows-amd64-setup.exe`（默认当前用户免管理员安装 `PrivilegesRequired=lowest`，支持开始菜单快捷方式、可选桌面快捷方式与标准卸载）与 `out\windows-report.txt`。

## CI

工作流文件：`.github/workflows/smoke.yml`

- `linux` 作业：
  - `out/deps` 缓存
  - pinned `librnp` 构建 + `go test -race` + `CGO_ENABLED=0` 构建
- `windows-portable` 作业：
  - 使用 `actions/cache@v4` 缓存 `out/cache/rnp-windows-x64-portable.zip`，缓存键为 `${{ runner.os }}-rnp-windows-portable-v1-${{ hashFiles('deps/pins.json') }}`
  - CI 默认执行 `-Stage prebuilt-rnp`（SHA-256 校验复用 `r404r/rnp@v0.18.1-win.2`）后衔接 `-Stage package`（原有源码阶段仍保留于 `scripts/build-windows.ps1` 作为可选回退）
  - 上传 `out/rnparmor-windows-amd64.zip`、`out/rnparmor-windows-amd64-setup.exe` 与 `out/windows-report.txt`
- `macos-arm64` 作业（`runs-on: macos-15`）：
  - 使用 `out/deps` 缓存，缓存键 `${{ runner.os }}-arm64-deps-v1-${{ hashFiles('deps/pins.json', 'scripts/windows/botan3-modules.txt', 'scripts/build-macos.sh') }}`
  - 分阶段流程：`deps -> save cache -> rnp -> package`
  - 上传 `out/rnparmor-macos-arm64.dmg`

发布文件：`.github/workflows/release.yml`

- 触发条件：
  - 推送 `v*` Tag
  - 手动触发（可选 `tag` 输入）
- 作业：
  - `linux-portable`：构建/测试/打包 `rnparmor-linux-amd64.tar.gz`（随包附带 `assets/icons/rnparmor.png` 即 `rnparmor.png`）
  - `windows-portable`：通过 `actions/cache@v4` 缓存 `out/cache/rnp-windows-x64-portable.zip`（键为 `${{ runner.os }}-rnp-windows-portable-v1-${{ hashFiles('deps/pins.json') }}`），默认运行 `-Stage prebuilt-rnp` 后衔接 `-Stage package -Version "${{ steps.tag.outputs.value }}"`（`scripts/build-windows.ps1` 仍保留源码回退阶段），产出 `rnparmor-windows-amd64.zip`、`rnparmor-windows-amd64-setup.exe` 与 `windows-report.txt`
  - `macos-arm64`（`runs-on: macos-15`）：沿用相同的 `arm64-deps-v1` 缓存键与分段流水线（`deps -> save cache -> rnp -> package --version "${{ steps.tag.outputs.value }}"`），产出 `rnparmor-macos-arm64.dmg`
  - `publish-release`：三平台均通过后创建/更新 GitHub Release，上传 `rnparmor-macos-arm64.dmg`、`rnparmor-linux-amd64.tar.gz`、`rnparmor-windows-amd64-setup.exe`、`rnparmor-windows-amd64.zip`、`windows-report.txt` 与统一校验文件 `rnparmor-${TAG}-SHA256SUMS.txt`

截图工作流：`.github/workflows/linux-screenshot.yml`

- 触发条件：
  - `workflow_dispatch`（可选 `commit_screenshots` 布尔输入，仅限非 `main` 分支）
  - 修改 `scripts/capture-linux-screenshots.sh`、`.github/workflows/linux-screenshot.yml`、`assets/icons/**`、`cmd/rnparmor/**` 或 `cmd/seeddemo/**` 的 `pull_request`
- `linux-screenshot` 作业（`runs-on: ubuntu-latest`）：
  - 构建 pinned `librnp.so`、`rnparmor` 与 `seeddemo`，在 `Xvfb` + `openbox` 下运行 `scripts/capture-linux-screenshots.sh`，上传 `rnparmor-linux-screenshots`（`out/screenshots/*.png`），并按条件在非 `main` 分支提交全部 11 张 `docs/screenshots/rnparmor-linux-*.png` 截图

## 安全边界与注意事项

- 动态库加载路径受控并做完整性校验。
- 不读写默认钥匙圈，必须显式目录。
- 口令回调重入被设计性阻断；启动默认空口令（不再预填明文默认口令），界面中的密码与口令输入框均默认做掩码遮蔽并配有 `rnpPassEye` 显隐开关（弹窗打开、关闭及提交后自动复位隐藏），私钥复制采用隐秘剪贴板标记；所有通知与报错均经过 `safeNotice` 自动脱敏，将内存口令替换为 `••••` 并隐去私钥区块明细（`详情已隐藏，因为其中可能包含密钥材料。`）。若刻意在 `+ 新建密钥` 中双项留空口令以生成`无口令保护`私钥，磁盘私钥将按 OpenPGP RFC 4880 未加密保存（虽保留 Unix `0600` 文件权限，但文件泄露即可直接使用），建议仅用于本地隔离、自动化测试或明确可接受磁盘明文风险的场景，日常主力密钥仍建议设置高强度口令。
- 内存路径有输入/输出体积上限。
- 当前阶段仍建议避免在测试环境使用真实生产密钥与口令。

## 仓库状态说明

- `v0.1.14` 修复密钥表格的**名称 / 邮箱**列缩窄后回弹的问题。拖动表头右缘可将列缩窄到 120 个逻辑像素，手调宽度在本次运行期间保持。手调前该列自动使用其余列剩下的宽度，表格始终铺满列表区域。 [PR #59](https://github.com/r404r/RnpArmor/pull/59)
- `v0.1.13` 在密钥列表和详情中显示主密钥及子密钥的算法、曲线与位数。两把密钥都有曲线时，详情展示主密钥和 librnp 默认加密子密钥的曲线组合。较长文字会换行，默认分栏仍可完整显示状态和选中框。 [PR #58](https://github.com/r404r/RnpArmor/pull/58)
- `v0.1.12` 让密钥列表随分隔条扩展，新增宽度优先分配给**名称 / 邮箱**。分隔条拉到最右后缩小窗口，只要列宽放得下，选中框仍完整可见。Linux 独立实窗验收覆盖中、日、英三语及窄栏横向滚动。 [PR #57](https://github.com/r404r/RnpArmor/pull/57)
- `v0.1.11` 在**帮助**菜单的**关于**上方添加**用户指南**。默认浏览器会打开指南正文，简中界面打开中文版，英文和日文界面打开英文版。便携钥匙圈的 **?** 仍会跳到该章节。Linux 独立实窗验收覆盖中、日、英三语。 [PR #56](https://github.com/r404r/RnpArmor/pull/56)
- `v0.1.10` 在文本和文件工作区加入自动匹配与手动选择私钥，支持消息密码的密文可单独选择密码解密。仅在需要解锁主钥或子钥时询问口令。截断密文不输出明文，保存文件时保留已有目标。Linux 独立实窗覆盖两个工作区的三语操作和取消流程。 [PR #55](https://github.com/r404r/RnpArmor/pull/55)
- `v0.1.9` 固定新建密钥、工作目录选择、筛选和搜索。密钥列表和详情随窗高调整，各自按需滚动。空间不足时，次要命令收进**更多操作**。Linux 独立实窗验收覆盖中、日、英三语，以及日文 200% 字号和高对比布局。 [PR #54](https://github.com/r404r/RnpArmor/pull/54)
- `v0.1.8` 强化当前工作区页签和密钥筛选的选中态。子密钥组默认全部展开，各组显示数量并可单独收起。搜索命中子密钥时临时展开，清空后恢复手动折叠状态。三个筛选视图统一使用灰底标记失效密钥、浅紫底标记带子密钥的有效主密钥，选中时加描边并保留行底色。私钥组中没有私钥材料的公钥子密钥仍保留原底色。 放大系统文字时，密钥名称仍保持单行，表格可横向滚动。 [PR #52](https://github.com/r404r/RnpArmor/pull/52) · [PR #53](https://github.com/r404r/RnpArmor/pull/53)
- `v0.1.7` 在**我的密钥**中为已过期或已吊销的私钥显示灰底，为带子密钥的有效主密钥显示浅紫底。选中描边保留行底色，高对比模式用上沿线标出过期和吊销的私钥。短密钥 ID 模式在默认分栏下可读到完整状态。Linux 原生界面已通过中、日、英三语独立验收。 [PR #51](https://github.com/r404r/RnpArmor/pull/51)
- `v0.1.6` 支持在原生导入对话框中一次选择多个 OpenPGP 密钥文件。通过检查的文件一起保存，空文件或无效密钥文件会被跳过并点名。取消或文件读取失败时钥匙圈保持原样。Linux 原生选择和导入流程已通过独立验收。 [PR #50](https://github.com/r404r/RnpArmor/pull/50)
- `v0.1.5` 解码 Outlook MSG 的折行邮件头，分别显示解密与验签结果，并支持预览当前邮件层或本地文件中的匹配公钥，导入后就地复验。经典 Outlook 导出流程仍待原生复测。 [PR #48](https://github.com/r404r/RnpArmor/pull/48)
- `v0.1.4` 在文件工作区加入 `.eml` 和 `.msg` 的离线 OpenPGP 解密与验签，支持选择密钥、取消处理、保存及拖出附件。Linux 实窗覆盖 Thunar 和 Dolphin。经典 Outlook、资源管理器和 Finder 的原生验收仍列在待办中。 [PR #46](https://github.com/r404r/RnpArmor/pull/46) · [原生验收 TODO](docs/FEATURE_TODO.md#待补原生环境手动验收)

- `v0.1.3`（[PR #43](https://github.com/r404r/RnpArmor/pull/43)）支持在签发用户名认证后导出带认证的公钥。持有人可预览新增认证和附带变化，再确认合并到工作区内已有的对应主钥。合并只更新当前工作区的公钥圈。

- `v0.1.2`（[PR #39](https://github.com/r404r/RnpArmor/pull/39)）支持在核对主钥完整指纹后，为选定的用户名记录或清除「本工作区已核对」。记录保存在当前工作目录，不随公钥导出，也不影响验签。

- `v0.1.1`（[PR #40](https://github.com/r404r/RnpArmor/pull/40)）在钥匙详情读取已有的用户名认证撤回，并给符合条件的第三方认证显示浅绿色 **由我的钥匙签发** 徽章。详情区分有效、已撤回、已过期和待确认等状态。到期会自动更新，工作区刷新失败时隐藏旧徽章。

- `v0.1.0`（[PR #38](https://github.com/r404r/RnpArmor/pull/38)）新增[功能调研与 TODO](docs/FEATURE_TODO.md)，并将延期事项登记、实现后复查和发版时填写实际版本号写入项目维护规则。桌面功能与 `v0.0.15` 相同。

- `v0.0.1`–`v0.0.15` 多平台版本均已发布（覆盖 macOS `arm64`、Linux `amd64` 与 Windows `amd64`）：`v0.0.2` 合入 Apache-2.0 许可证（[`LICENSE`](LICENSE)）、Linux 实机截图、三端应用图标与双语用户指南（[`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) / [`docs/USER_GUIDE.zh-CN.md`](docs/USER_GUIDE.zh-CN.md)），`v0.0.3` 修复了 GUI 操作重入死锁与钥匙圈持久化边界问题，`v0.0.4` 合并发布 Phase 1（主从双栏 Keys 管理页、16/40 位 ID 切换、掩码双口令新建密钥弹窗、空口令公钥只读打开与原生文件夹选择器）、Phase 2（`cmd/rnparmor/studio_ui.go` 共享收件人/签名者下拉、掩码对称口令与文件/Packet 原生文件对话窗）及 Release 发布重试与取消草稿加固，`v0.0.5` 合入 PR #14（`+ 新建密钥` 5 档算法预设、动态参数联动、统一`主密钥 / 子密钥`术语、三语动态说明与悬停提示及 `TestKeygenPresetsSyncAndTips`）和 PR #15（`cmd/rnparmor/subkey_ui.go`、左侧树形可折叠子密钥列表、完整子密钥生命周期接口 `AddSubkey`/`SetKeyExpiration`/`RevokeKey`/`DeleteSubkey`、`TestSubkeyLifecycle`、`TestSubkeyTableExpiryUsageAndCatalog` 及扩展 `TestUIStateActionsEndToEnd`），`v0.0.6` 合入 PR #16（双空口令 RFC 4880 无口令保护私钥生成、`无口令保护`徽章、无口令主密钥下子密钥与加解密免口令支持、`TestEmptyPassphraseKeyLifecycle` 及 `TestUIStateEmptyPassphraseLifecycle`），`v0.0.7` 发布 PR #17（`cmd/rnparmor/feedback_ui.go`、底部固定状态栏、点击库路径复制轻提示、方案 A 分级通知反馈、`TestI18nComplete`、`TestStatusBarAndFeedback`）与 PR #18（`cmd/rnparmor/style_ui.go` 浅色 Fluent 主题、#edf1f7 / Windows 11 Mica 与纯白 `rnpCard` 双层景深、渐变高光 1 DIP 按压立体按钮、Windows/Linux 融合式菜单栏与 macOS 系统菜单栏、`mygo/plugins/glass` 磨砂下拉/右键/Toast 浮层及 `TestFluentGlassChrome`），`v0.0.8` 发布 PR #19（`cmd/seeddemo` 与 `docs/screenshots/` 11 张 Linux 演示截图刷新并图文同步至双语文档）与 PR #20（`+ 新建密钥` `rnpPassEye` 显隐开关、口令不一致实时高亮与强阻断、`GenerateKeyWithSpec` 改用 `rnp_op_generate_*` 修复永不过期与年限生效、`TestGenerateKeyExpiration` 及扩展 `TestKeyManagerFilterSearchSortAndForms`），`v0.0.9` 发布 PR #21（全应用全部 8 处密码输入框覆盖 `passphraseRow`/`rnpPassEye` 显隐开关与 `TestPassphraseEyeEverywhere`）、PR #22（Windows CI 默认通过 `-Stage prebuilt-rnp` 复用 `r404r/rnp@v0.18.1-win.2` 预编译包及同级运行时 DLL、全套许可、`SHA256SUMS` 与递归 PE 导入表审计）与 PR #23（`v0.0.9` Linux 演示截图与双语文档图文刷新），`v0.0.10` 发布 PR #24（macOS 标准原生应用菜单：含`关于`、`服务`、`隐藏`/`隐藏其他`/`全部显示`与绑定 `Cmd+Q` 的`退出`，以及面向 macOS `Cmd+Q` / 应用菜单`退出` / Dock 右键`退出`与各平台`文件 → 退出`的带正在执行操作警告三语退出确认对话框，不阻塞 `SessionEnding` 关机/注销、直接点击 `×` 关闭或非 Darwin `SIGTERM`，配套 `TestMenuTemplateForOS` 与 `TestQuitConfirmState`），`v0.0.11` 发布 PR #26（文本页与文件页改为加密、解密、签名、验签四个互斥任务，密码与公钥加密互斥并带确认密码，解密和签名可在本页填写口令，混合加密收在高级选项且默认关闭，中、日、英界面同步，并刷新 Linux 演示截图）。`v0.0.12` 发布 PR #28（启动目录为文件系统根时，包括 macOS 从访达或程序坞打开时的 `/`，便携钥匙圈工作目录改用当前用户主目录，否则仍用启动目录；工作目录、界面语言、上次分页、分栏比例、加密算法、压缩和 Packet 的 JSON 开关写入配置文件，口令不写入）。`v0.0.13` 发布 PR #30（把公钥发到 `keys.openpgp.org`，只给未公开的邮箱请服务器发确认信，或在确认不能撤销后发到 `keyserver.ubuntu.com`；按邮箱、16 位密钥编号或完整指纹搜索，确认后导入且不标成可信任）和 PR #31（在钥匙详情给别人的用户名做认证，默认等级为普通，须逐字核对完整指纹，不把钥匙标成可信任，也不上传）。`v0.0.14` 发布 PR #33（从公钥服务器搜索改为模态窗口，输入框约三行高，搜索按钮在标为「搜索结果」的线框上方，关闭在右下角）。`v0.0.15` 发布 PR #35（便携钥匙圈不再保留口令框；有口令的私钥在复制、导出、导出吊销证书、签名或解密时再问一次；这一页右上角的 ? 打开该节用户指南）。

- 桌面端人工交互体验（Windows 10/11 中文输入法、高 DPI 与安装程序流程，以及 macOS Apple Silicon 首次启动未公证 Gatekeeper 提示）仍依赖真实桌面环境，需在专门手工测试中确认。

## 许可证

- RnpArmor 本身采用 **Apache License, Version 2.0**（`Copyright 2026 r404r`），全文见 [`LICENSE`](LICENSE)。
- 各平台分发包内许可证路径：
  - Windows（`rnparmor-windows-amd64.zip`、`rnparmor-windows-amd64-setup.exe`）与 Linux（`rnparmor-linux-amd64.tar.gz`）：包根目录下的 `LICENSE` 与 `licenses/`。
  - macOS（`rnparmor-macos-arm64.dmg` / `RnpArmor.app`）：`RnpArmor.app/Contents/Resources/LICENSE` 与 `RnpArmor.app/Contents/Resources/licenses/`。

## 第三方依赖与钉扎

详见：

- `deps/pins.json`
- `third_party/NOTICES.md`
- 分发包内 `LICENSE` 与 `licenses/`
