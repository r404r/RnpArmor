# RnpArmor 功能调研与 TODO

这里记录已调研但尚未实现或未完整发布的功能。发现新资料时更新对应条目，功能完成和发版时按 [项目规则](../AGENTS.md#6-功能调研与-todo) 核对实际实现范围与版本。

## 文本和文件解密的私钥选择与口令

- **状态**：本地已实现，尚未推送，未发布。**基线**：[v0.1.9](https://github.com/r404r/RnpArmor/releases/tag/v0.1.9)。**实现版本**：待定，当前在 `feat/studio-decrypt-key-selection`，待架构终审和独立测试验收。
- **场景与已核实行为**：v0.1.9 的文本和文件解密没有私钥选择，提交时只要工作区里有受保护私钥就可能提前问口令，同一个字段兼作私钥口令和消息密码。本分支在两页输入下方共用解密方式。默认私钥，并按当前工作区里实际能解密的主钥组自动匹配；唯一组直接使用，多组由用户选择。指定私钥按完整主钥指纹限制这一组及其子钥，选错时提示重选，不会改用另一组。匿名收件人不扫描全部钥匙。消息密码只在密文确实带有密码包时出现；纯密码只有这一路，混合默认私钥，失败不自动换路。只有实际要解锁的那把主钥或子钥才问口令。
- **建议**：保持上述行为。结果显示确认到的主钥和完整指纹；只有确认到子钥才列子钥。密码结果不显示密码。带签名的文本用密码解密时只用工作区公钥验签，不读私钥圈，成功判据与解密文本和私钥路一致。一次尝试没有成功，且 librnp 实际问过至少两把仍锁定的加密子钥时，才列出这些子钥供选择；列表没有名字，也没有“匹配”标记。仍带原文的未加密清晰签名和内嵌签名保留前往验签，并提供提取原文，标明原文未经签名验证。目标为空不能提取，已有文件不覆盖。成功只报告保存位置和未验证说明。分离签名不提取、不写目标。文本纯签名仍只走验签，不在解密里提取。
- **实现与依赖**：分类在执行前按外层会话密钥包完成，不依赖 librnp 在执行前给出的收件人计数。尝试分成只观察、指定私钥和纯密码三条，密码回调与私钥回调互不放行。文本和文件的公开解密入口及邮件解密保持原样。文件结果仍在成功后写入，目标已存在则不覆盖。发布保持同卷且不替换已有文件：Linux 使用 `renameat2` 的 `RENAME_NOREPLACE`，macOS 使用 `renameatx_np` 的 `RENAME_EXCL`，Windows 使用 `MoveFileEx` 且不带 `REPLACE_EXISTING` 和 `COPY_ALLOWED`。冲突和跨盘按错误码判断，不看本地化文本。其他系统拒绝复制。解密暂存、独占发布和清理改走打开时的目录句柄和文件句柄，不再按路径删除临时文件。Windows 暂存文件带 DELETE 权限，清理失败会返回；长路径读取和目录身份使用 `\\?\` 前缀。文件检查绑定已读字节的 SHA-256、同一打开句柄上的文件身份和目标父目录身份。明文完成暂存后、最终决定发布前，在同一把锁里再核对源文件身份和摘要。执行、重试和发布前再核对。
- **待验收**：本地已用固定 librnp 0.18.1 覆盖两把主钥错选、同组子钥、无关受保护钥不进入本次尝试、匿名、混合与纯密码、坏私钥圈上的纯密码、取消、输入替换、目标已存在和关闭后不发布、签名分流，以及损坏密文不产出明文。无窗表单覆盖 1120×780 与 680×780、125% 字号和三语中的上述状态。v0.1.9 的文件解密对明文签名和内嵌签名会写出未验签内容，分离签名会失败。本界面对这两种仍带原文的文件保留显式提取，并标明未经签名验证；分离签名仍不写目标。文本密码路与解密文本对照了有签名公钥、缺少签名公钥和坏签名。同名等长更换、恢复修改时间、发布前取消和目标竞争使用测试自己创建的文件。本轮用真实生成、加密、吊销确认已吊销加密子钥仍按指纹解密，并覆盖两条隐藏收件人子钥的两种顺序、提取只载入公钥且失败可见、密码文件验签区分缺钥和坏签名、口令清空、暂存后同 inode 改写、发布先完成时取消只留成功回执，以及目录句柄清理不碰替换目录里的同名文件。本机用 Zig 0.17.1 的 `cc` 对重绘和发布相关测试跑了 `go test -race`，没有报告数据竞争；没有对整个模块跑 `-race`。Windows、macOS 实窗、系统读屏、原生文件对话框，以及这两端的独占发布、长路径、UNC 和目录改名没有在本机执行。已交叉编译 windows/amd64 与 darwin/arm64 的测试和主程序。
- **来源**：[解密表单](https://github.com/r404r/RnpArmor/blob/v0.1.9/cmd/rnparmor/studio_views.go#L64-L74)、[两个解密入口的口令预判](https://github.com/r404r/RnpArmor/blob/v0.1.9/cmd/rnparmor/studio_state.go#L185-L193)、[邮件解密隔离会话](https://github.com/r404r/RnpArmor/blob/v0.1.9/internal/mailpgp/process.go#L438-L470)、[librnp 收件人接口](https://github.com/rnpgp/rnp/blob/v0.18.1/include/rnp/rnp.h#L3026-L3066)。

## 公钥互签后续

基线为 [v0.0.15](https://github.com/r404r/RnpArmor/releases/tag/v0.0.15)。认证签名和详情列表已随 [v0.0.13](https://github.com/r404r/RnpArmor/releases/tag/v0.0.13) 发布（[PR #31](https://github.com/r404r/RnpArmor/pull/31)）。钥匙详情按用户名（UID，通常包含姓名和邮箱）列出认证。签名校验结果反映这条签名，身份是否可信还取决于用户的核对和信任策略。

### 撤回自己签发的认证

- **状态**：读取已有撤回已实现，创建撤回待实现。**读取实现版本**：`v0.1.1`（[PR #40](https://github.com/r404r/RnpArmor/pull/40)）。**创建实现版本**：待定。
- **场景**：原认证已经发给别人，需要撤回对某个用户名的背书。
- **已核实**：认证撤回是 OpenPGP 的 `0x30` 签名，使用原签名私钥针对原认证的数据签发，时间应晚于原认证。GnuPG 可按目标主钥、签名主钥及用户名撤回。固定 librnp 已用隔离的 GnuPG 样本验证导入、枚举、校验和重新导出。RnpArmor 按原始 UID、验签指纹和时间判断撤回，无法确认覆盖范围时显示待确认。固定 librnp 0.18.1 和 Windows 便携构建源码仍缺少公开创建接口，现有吊销接口处理主钥或子钥。
- **创建方案**：补齐 librnp 创建接口，优先向上游提交，并更新各平台构建。钥匙详情显示目标主钥、用户名和签名人，用原签名私钥确认撤回，保留原认证并标记「已撤回」。导出更新后的公钥交给持有人。
- **验收**：双向互导，验证其他签名人、其他 UID 和对方主钥状态保持原值。覆盖无效撤回、缺少签名人公钥、无可用私钥、重复导入、较新的重新认证、保存失败和三语实窗。
- **来源**：[RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.1.13)、[GnuPG 手册](https://gnupg.org/documentation/manuals/gnupg26/gpg.1.html)、[librnp 固定源码](https://github.com/rnpgp/rnp/blob/aad1892e4d8423398a0b973bd0a7e4544c359afc/src/lib/rnp.cpp#L5998-L6031)、[Windows 固定源码](https://github.com/r404r/rnp/blob/5ede42bfd49c4992550d3c642d5d1b2286c1da9a/src/lib/rnp.cpp#L6304-L6341)、[RnpArmor 现有列表](https://github.com/r404r/RnpArmor/blob/v0.0.15/internal/rnp/certify.go#L168-L179)。

### 本工作区的「已核对」记录

- **状态**：已发布（[PR #39](https://github.com/r404r/RnpArmor/pull/39)）。**实现版本**：[v0.1.2](https://github.com/r404r/RnpArmor/releases/tag/v0.1.2)。
- **场景与方案**：用户亲自核对完整指纹后，可在详情确认或清除对某个 UID 的记录，以主钥完整指纹和具体 UID 匹配。记录放在便携工作目录的应用数据中，随目录备份。界面明示「本工作区已核对」，公钥导出、钥匙圈导出和服务器发布均不携带记录。
- **验收**：重启、目录切换、清除、同名不同指纹、失效或已移除的 UID、导出隔离和三语实窗。确认现有的文件与文本验签结论不因记录改变。
- **验收记录**：Linux 上核对了三语入口、完整指纹和勾选确认。确认期间换目录可安全退出；独立窗口测试核对了重启恢复、目录隔离、清除以及记录前后导出的公钥完全相同。Windows 与 macOS 已构建，实窗验收环境为 Linux。
- **设计参考**：[Sequoia 区分直接确认与委托担保](https://sequoia-pgp.gitlab.io/sequoia-sq/man/sq-pki-link-add.1.html)。

### 标准的不可导出认证签名

- **状态**：延期。**实现版本**：待定。
- **已核实**：GnuPG 的 `--lsign-key` 创建带不可导出标记的 OpenPGP 认证。RFC 9580 要求此标记为关键子包，普通外部导入和导出要过滤这类签名。项目固定 librnp 缺少设置这个标记的公开接口。「已核对」是单独的应用记录。
- **方案和验收**：有跨工具需求时补齐底层创建与读取，区分内部钥匙圈保存和对外导出。验证复制公钥、文件导出、外部导入、服务器发布时的过滤，以及 GnuPG 正常导出与显式导出本地签名的行为。
- **来源**：[RFC 9580 不可导出认证](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.19)、[GnuPG 本地签名](https://gnupg.org/documentation/manuals/gnupg26/gpg.1.html)、[librnp 固定 API](https://github.com/rnpgp/rnp/blob/aad1892e4d8423398a0b973bd0a7e4544c359afc/include/rnp/rnp.h)。

### 信任网、信任路径和自动判定

- **状态**：延期，单独立项。**实现版本**：待定。
- **已核实**：librnp 能校验签名，信任网还需要本地信任来源和策略。GnuPG 区分持有人替别人认证的资格与某个 UID 是否获得足够认证。Sequoia 可以解释从信任起点到目标身份的路径。
- **方案和验收**：信任起点由用户明确指定。按本工作区有效认证计算具体 UID 的路径，展示谁担保谁以及依据。过期或撤回后重算。覆盖无信任起点、环、重复或非独立路径、部分信任与工作区隔离。导入公钥不会自动授予担保资格。
- **来源**：[GnuPG 信任模型](https://gnupg.org/documentation/manuals/gnupg26/gpg.1.html)、[Sequoia 信任路径](https://sequoia-pgp.gitlab.io/sequoia-sq/man/sq-pki.1.html)。

### Trust Signature（委托他人担保）

- **状态**：延期，依赖信任模型。**实现版本**：待定。
- **已核实**：OpenPGP 的 Trust Signature 子包表达担保传递的深度和额度，另一个子包可限制用户名范围。librnp 有设置和读取深度与额度的接口，范围表达仍需验证。
- **方案和验收**：作为独立高级操作，明确委托对象、可担保范围、传播深度和是否导出。测试接收方如何解释这些字段，以及委托过期或撤回后的状态。
- **来源**：[RFC 9580 信任签名](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.21)、[librnp 固定 API](https://github.com/rnpgp/rnp/blob/aad1892e4d8423398a0b973bd0a7e4544c359afc/include/rnp/rnp.h)。

### 签名聚会、批量名单与二维码

- **状态**：延期，按使用需求排期。**实现版本**：待定。
- **已核实**：Debian 的聚会流程要求核对身份及完整指纹，再认证指定 UID。现有工具可用二维码传递指纹，也可按 UID 分别交付认证。
- **方案和验收**：先做离线指纹二维码和待核对名单。扫码只带入完整指纹，逐人逐 UID 核对后才可签。批量签发和邮件交付后做。测试错指纹、重复候选、格式错误、不同 UID 选择和取消。
- **来源**：[Debian 签名聚会](https://www.debian.org/events/keysigning)、[GNOME Keysign 手册](https://manpages.debian.org/unstable/gnome-keysign/gnome-keysign.1.en.html)、[Debian pcaff 工作流](https://manpages.debian.org/unstable/pcaff/pcaff.1.en.html)。

### Debian 与 Ubuntu 上传者资格

- **状态**：延期，产品内以官方文档链接为候选。**实现版本**：待定。
- **已核实与方案**：两项目都有各自的审核和上传权限管理。若用户指南新增贡献者说明，链接到官方申请和权限规则。资格由各项目方审批。
- **来源**：[Debian 成员流程](https://wiki.debian.org/DebianDeveloper/JoinTheProject/NewMember)、[Ubuntu 上传权限规则](https://documentation.ubuntu.com/project/who-makes-ubuntu/councils/dmb-rules/)。

### 互签的服务器分发

- **状态**：签后导出与接收预览合并已发布（[PR #43](https://github.com/r404r/RnpArmor/pull/43)）。**实现版本**：[v0.1.3](https://github.com/r404r/RnpArmor/releases/tag/v0.1.3)。持有人认可、定向加密交付和服务器专项分发仍待办。现有公钥发布已随 `v0.0.13` 交付（[PR #30](https://github.com/r404r/RnpArmor/pull/30)）。
- **推荐流程**：通过可信渠道向本人核对主钥完整指纹及准备认证的用户名（UID），用自己的认证私钥签发普通第三方认证。私下把带认证的公钥文件交给持有人，由其核对签名人并合并到自己的钥匙圈，再按意愿公开。双方互签时各自签发和交付。只需自己留档时可用「本工作区已核对」。委托他人替第三方担保的 Trust Signature 是独立功能。
- **通用入口**：签发后在目标钥匙详情用「导出公钥 (.asc)...」交付。导出范围是该把公钥，可能包含其他 UID、子钥和既有认证。对方在自己的工作区「导入文件...」，按同一个主钥指纹合并。缺少签名人公钥时，先取得并核对该公钥，再查看认证的验签状态。
- **服务器规则**：`keys.openpgp.org` 默认过滤第三方认证。持有人须在支持的客户端里明确认可指定认证后，再上传含认可记录的公钥。邮箱验证是独立操作。仅由持有人重新上传，无法触发第三方认证分发。Ubuntu 提供公开提交入口。2026-11-30 按 Debian 官方 Debian 13 归档签名钥匙指纹只读下载，固定 librnp 在返回的公钥内读到 5 个不同的第三方签发者标识。本次未上传或验证所有签名。直接公开交付应先得持有人同意。服务器回执、重新下载时是否带回认证、客户端是否保留认证需分别检查，GnuPG 的常见默认服务器导入选项会过滤非自签。
- **已实现的第一轮**：签发后增加「导出带认证的公钥」，复用 librnp 现有公钥导出，显示目标 UID、双方完整指纹和整把公钥的导出范围。接收侧增加「查看并合并收到的认证」，用隔离会话预览目标指纹、新增认证，以及附带的 UID、子钥或状态变化。仅在本工作区已有匹配钥匙且用户确认后合并。两端由用户主动操作，合并后保留公钥发布为独立入口。中英日界面和两份用户指南均已更新。完成页只在认证写入成功后出现，导出绑定当时的工作区和目标主钥，且不覆盖已有路径；接收预览不写盘，确认后只用同目录临时文件替换公钥环并保持原权限，预览和合并写入不读取私钥环，只有随后的钥匙列表刷新可能会读取。目前只接受 v4 主钥、v4 子密钥、v4 签名和文本用户名。Windows 上的替换不承诺保留原来的访问控制列表，也不表示通用的原子替换。文件必须是一份完整公钥，预览说不清的变化不会写入。普通导入和发布不变，这个流程不连接服务器。这些保证只适用于这次查看。
- **验收范围**：以合成钥匙覆盖签发、导出、持有人合并、重启、重复导入、多个 UID、指纹不匹配及缺少签名人公钥。验证目标与签名人完整指纹，确认该认证可由另一份钥匙圈和外部测试工具读回。持有人已有私钥、子钥和认证记录应完整保留。覆盖错选工作区与取消，拒绝含私钥数据的文件，确认整个流程没有自动上传。
- **后续候选**：参照 Debian `caff` 增加逐 UID 裁剪和定向加密交付。另行评估持有人认可指定认证，以及获同意后的公开发布和下载回读核对。固定 librnp 已提供 UID 和签名筛选接口，可先在隔离副本上验证裁剪与互操作。创建撤回后可复用交付入口。外部工具用于互操作对照。
- **来源**：[RFC 9580 公钥结构](https://www.rfc-editor.org/rfc/rfc9580.html#section-10.1.5)、[Debian 签钥与交付](https://www.debian.org/events/keysigning)、[Debian caff 手册](https://manpages.debian.org/unstable/signing-party/caff.1.en.html)、[keys.openpgp.org FAQ](https://keys.openpgp.org/about/faq/#do-you-distribute-third-party-signatures)、[Sequoia 认可认证](https://sequoia-pgp.gitlab.io/sequoia-sq/man/sq-key-approvals.1.html)、[Ubuntu 公钥服务器](https://keyserver.ubuntu.com/)、[Debian 官方公开样本](https://ftp-master.debian.org/keys.html)、[Ubuntu 返回的样本](https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x04B54C3CDCA79751B16BC6B5225629DF75B188BD)、[GnuPG 服务器导入选项](https://gnupg.org/documentation/manuals/gnupg26/gpg.1.html)、[RnpArmor 发布实现](https://github.com/r404r/RnpArmor/blob/v0.1.2/cmd/rnparmor/keyserver_ui.go#L272-L320)。

### 钥匙详情的认证状态样式

- **状态**：单条认证徽章已实现。**实现版本**：`v0.1.1`（[PR #40](https://github.com/r404r/RnpArmor/pull/40)）。
- **已核实**：认证按 UID 分组。现有画面把普通认证和自签的状态放在等级及日期之后，两者都可能显示「签名校验通过」。整张卡片着色会让单条签名状态看起来像钥匙整体状态。
- **方案**：浅绿色徽章仅用于由「我的钥匙」签发、校验通过且未撤回的第三方认证。在这条记录旁显示勾号和「由我的钥匙签发」。其他签名人校验通过时显示「签名校验通过」，使用普通底色。自签、签名人公钥缺失、已撤回或失效分别显示状态。「本工作区已核对」放在 UID 上，使用独立的中性色标签。长文本可换行，指纹保持可读。
- **已验证**：启用徽章前核对真实私钥、校验结果、认证期限、主钥期限及撤回状态。Linux 实窗覆盖中英日、窄窗、GTK 高对比、混合状态、到期自动消绿和工作区切换。高对比模式使用文字、勾号和粗描边。
- **后续候选**：如需在滚动前看到认证摘要，可调研详情顶部的中性色计数「由我的钥匙签发：N 条」及定位到认证区的操作。
- **来源**：[现有认证状态实现](https://github.com/r404r/RnpArmor/blob/v0.0.15/cmd/rnparmor/certify_ui.go#L160-L183)、[W3C 色彩使用](https://www.w3.org/WAI/WCAG22/Understanding/use-of-color.html)、[W3C 文字对比度](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html)。

### 邮件文件拖放解密与验签 v4

- 邮件处理和桌面交互已随 `v0.1.4` 发布。下面的原生环境验收及邮件层标签改进仍待完成。 [v0.1.4](https://github.com/r404r/RnpArmor/releases/tag/v0.1.4) · [PR #46](https://github.com/r404r/RnpArmor/pull/46)
- **范围**：第一期同时支持 `.eml` 和经典 Outlook 的 `.msg`，包括离线解密与验签、按密钥匹配和重试、可取消的后台进度，以及系统级附件拖出和单个、所选、全部保存。
- **方案**：保留签名覆盖的 MIME 字节，MSG 通过 CFB/MAPI 提取可无损取得的内容。密码学沿用固定 librnp，附件明文只在用户主动保存或完成外部拖放时写出。参见[实现方案](openpgp-mail-v4-design.md)。
- **验收**：按原版样本 README 的预期运行 8 封邮件，补充异常与跨平台交互用例，逐条记录 v4 全部 14 项的预期、实际和结果。
- Linux 已在 X11 的 Thunar 和 Wayland 的 Dolphin 实测附件拖出，以及同名冲突和取消。Wayland 拖入及撤离已有原生事件证据。 [原生交付说明](openpgp-mail-native-delivery.md)

#### 待补原生环境手动验收

- [ ] **经典 Outlook（Windows）**。从经典 Outlook 分别另存一封合成的 PGP/MIME 加密邮件和一封签名邮件为 `.msg`。用当前发布包验证解密、验签、正文和附件散列，记录 Outlook 版本与导出路径。另核对未保留原始签名实体时的明确提示。目前已覆盖构造的 CFB/MAPI 样本。
- [ ] **Explorer（Windows）**。用当前发布包验证有效及无效文件的拖入、悬停、撤离，附件正常复制、重名、取消、接收失败和传输中关窗。核对实际落盘文件的散列和中断后的清理。
- [ ] **Finder（macOS Apple Silicon）**。用当前发布包验证有效及无效文件的拖入、悬停、撤离，以及文件承诺回调驱动的附件复制、重名、取消、接收失败和关窗。核对实际落盘文件的散列和中断后的清理。
- [ ] **Dolphin（Linux Wayland）**。补拍文件悬停期间的高亮状态，核对提示文字和颜色。已有真实的拖入、撤离、放下和拒收记录。

#### 邮件层选择器

- [ ] 当 MSG 内外层主题相同，选择器目前用序号区分。为选项增加明确的外层、内层或加密状态提示，并在三语界面复验。

#### Outlook MSG 邮件头与验签体验

- **现象**：Windows 11 上从 Microsoft 365 的 Outlook 拖出的 `.msg`，已有用户截图显示自动选钥、解密成功且日文正文可读，但主题和发件人显示 RFC 2047 的 `=?utf-8?B?…?=`／`=?utf-8?Q?…?=`，验签缺公钥。这个反馈补充了 Outlook 解密证据，仍需用可分享的原生样本复验验签、附件和导出后的字节保留情况。
- [x] **邮件头解码**。v0.1.4 的 MSG 路径逐行读取 MAPI 传输头，未展开续行或解码编码词；EML 路径已有 RFC 2047 解析。共享邮件头解析，按地址结构解码显示名，保留邮件地址。传输头缺失或坏字段时按字段回退到 MAPI Unicode 属性，对旧 String8 属性按声明代码页转换。将已解密内层头、外层传输头和 Outlook 属性的来源保留到显示端，按照实际覆盖范围标记保护状态。保留原始验签字节，显示解码不得改写验签输入。用折行、相邻 B/Q 编码词、中日混排、普通 UTF-8、异常头与 MAPI 回退做回归，Linux 已用合成 MSG 完成这些回归。经典 Outlook 拖出的合成邮件仍待原生复测。
- [x] **邮件公钥预览导入**。在当前邮件层识别 `application/pgp-keys`、实际含公钥的附件和适用的 `Autocrypt` 邮件头。通过 librnp 在隔离会话中解析并尝试验签。显示公钥来源、UID、主钥和签名子钥完整指纹、是否能验证当前签名及适用的邮件层。签名包里的指纹或 Key ID 仅用于定位。仅明确确认后将公钥导入当前工作区，随后重新验签。导入和指纹核对保持为独立动作。没有随信公钥时提供从文件导入并复验的入口。覆盖无公钥、多候选、同邮箱不同钥、主钥与签名子钥匹配、损坏或混含私钥的输入、重复导入、导入取消及工作区切换，默认保持离线。
  - 预览与确认绑定当前邮件、所选邮件层、候选公钥字节和工作区。重新打开邮件或切换工作区后旧预览失效。确认前不改钥匙圈；确认后只保存公钥环，验签重新处理同一封邮件的同一层。分别显示写入结果和复验结果，复验失败时保留已导入的状态。现有通用导入会同时处理公钥与私钥，邮件入口应复用公钥专用路径。
- [x] **结果区整理**。顶部并列显示解密和验签状态，缺公钥时在相邻位置放导入与复验动作。成功后折叠重选私钥，保留遇到失败时的明显重试入口。把长主题放在邮件信息全宽位置，指纹可完整复制，统一邮件时间与签名时间的时区表达。Linux 实窗已验收滚动、窄窗、三语和键盘操作，绘制定向测试覆盖常用缩放比例和高对比模式。Windows 系统缩放与原生 Outlook 流程仍待复测。
- **来源**：[RFC 2047 邮件头编码](https://www.rfc-editor.org/rfc/rfc2047.html)、[Microsoft MAPI 传输头](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/28f67517-0f35-4b87-a78d-8d5029141db0)、[MAPI 消息代码页](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/9199035b-d1c6-4404-9418-c971ead604c2)、[RFC 9788 邮件头保护](https://www.rfc-editor.org/rfc/rfc9788.html#section-1.5)、[RFC 3156 随信公钥](https://www.rfc-editor.org/rfc/rfc3156.html#section-7)、[Autocrypt Level 1](https://docs.autocrypt.org/level1.html)。
