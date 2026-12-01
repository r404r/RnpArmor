# OpenPGP 邮件 v4 独立验收

保留用户提供的 01–08 邮件和样本目录 README 原样。以下补充夹具用隔离的合成钥匙生成。它们验证输入具备预期属性，最终应用仍须逐项填写实际结果和通过状态。

## 生成与核验

从 QA 工作树执行。宿主当前为 Linux，Go 与固定 librnp 路径按本机配置。生成器需要约 400 MB 临时空间。随机生成的钥匙和密文每次不同，样本结构、时间边界和内容预期保持一致。不要把临时目录纳入提交或发布包。

```bash
qa_root="/data/OpenBot/Shared/RnpArmor/worktrees"
qa_go="/tmp/go-sdk/go/bin/go"
qa_original="$qa_root/qa-openpgp-mail-v4-fixtures"
qa_lib="$qa_root/qa-fixed-librnp-v011/out/lib"
qa_tmp="$(mktemp -d /tmp/rnparmor-mail-v4.XXXXXX)"
trap 'test -n "$qa_tmp" && rm -rf -- "$qa_tmp"' EXIT
export RNPARMOR_LIBRNP="$qa_lib/librnp.so"
export XDG_CONFIG_HOME="$qa_tmp/config"
export GNUPGHOME="$qa_tmp/gnupg"
install -d -m 700 "$GNUPGHOME"

(
  cd "$qa_lib" && sha256sum -c SHA256SUMS
) && CGO_ENABLED=0 "$qa_go" build -o "$qa_tmp/generate" ./scripts/qa-mail-v4
```

为两个收件人中的加锁钥匙选择临时口令，8 到 128 字节。终端不回显，生成器不保存口令。实窗用例 14 需要记住本次临时值。使用完夹具及临时配置后退出同一 shell，由上述清理钩子删除临时目录。

```bash
read -r -s -p 'Disposable QA passphrase: ' qa_pass
printf '\n'
RNPARMOR_QA_PASSPHRASE="$qa_pass" "$qa_tmp/generate" \
  -original "$qa_original" -out "$qa_tmp/fixtures"
unset qa_pass
```

生成器用固定 librnp 检查密钥状态、签名、PKESK 收件人字段（加密会话密钥包中的标识）和解密结果。常用 Go 文件入口有 32 MiB 输入上限，因此 50 MB 样本由同一库的文件流接口生成和复核。明文中间件仅存在于生成器自建临时目录，并在生成结束前删除。不要用该生成器的写盘行为代替应用自身的明文不落盘检查。附带的 `qa-manifest.json` 记录测试指纹、签名时间和附件 SHA-256。[固定 librnp ABI](https://github.com/rnpgp/rnp/blob/v0.18.1/include/rnp/rnp.h)

可选的 GnuPG 交叉核验只读隔离公钥环。应分别看到 `EXPKEYSIG` 和 `REVKEYSIG`，同时各有一个 `VALIDSIG`。验签状态与身份信任是两回事。

```bash
for qa_case in expired revoked; do
  gpgv --homedir "$GNUPGHOME" --status-fd 1 \
    --keyring "$qa_tmp/fixtures/keys-08-status/pubring.gpg" \
    "$qa_tmp/fixtures/08-$qa_case.sig.asc" \
    "$qa_tmp/fixtures/08-signed-entity.mime"
done
```

独立的 `check-msg.go` 从实际 CFB 容器读 MAPI 流，与配对 EML 比对。检查签名正例保留的完整 MIME 字节、负例只留分离签名、加密例的两个附件类型和第二附件的密文字节。比较器依赖只装在仓库外的临时 Go 模块，应用和生成器不依赖它。首次运行可预先下载该版本，实际应用验收保持离线。

```bash
qa_checker="$PWD/scripts/qa-mail-v4/check-msg.go"
mkdir "$qa_tmp/ole-check"
(
  cd "$qa_tmp/ole-check" &&
    "$qa_go" mod init qa-msg-check &&
    "$qa_go" get github.com/richardlehane/mscfb@v1.0.10 &&
    "$qa_go" run "$qa_checker" "$qa_tmp/fixtures"
)
```

## 验收清单

另见[邮件 v4 边界实窗验收](boundary-acceptance.zh-CN.md)，涵盖保存中断、原生拖出、工作区切换和口令生命周期。

启动候选前记录提交、系统、固定库校验结果和工作区。每次更换样本钥匙环都以当前用例标注的隔离目录为准。使用原样样本时按其 README 导入 Alice 测试钥匙。先记录输入文件 SHA-256，处理后复查原件。每一行记录实际结果、通过与否，以及截图或自动化证据。当前仅完成夹具层核验，表内应用结果待录。

| 用例 | 样本或操作 | 应用通过条件 |
| --- | --- | --- |
| 1 | 原样 `02-pgp-mime-encrypted.eml`，Alice 私钥 | 解密成功，正文与 `hello.txt` 明文逐字节符合样本 README。 |
| 2 | 原样 `08-pgp-mime-encrypted-unknown-key.eml`，按下文切换两个隔离钥匙环 | 能解释对应收件人标识和缺私钥，提示手动导入，无解密成功。 |
| 3 | 原样 `01-pgp-mime-signed.eml`，Alice 公钥 | 签名有效，显示 Alice 用户 ID、完整指纹、签名时间和算法。另用空公钥环复核缺公钥，避免与签名无效混淆。 |
| 4 | 原样 `07-pgp-mime-signed-tampered.eml`，Alice 公钥 | 内容改动导致签名无效，正文有显著警告。 |
| 5 | 原样 `03-pgp-mime-encrypted-signed.eml`，另做只在临时目录的篡改副本 | 正例同时显示验签结论、正文及附件。负例保持 MIME 与传输编码可解析，修改已解码 OpenPGP 密文尾部的完整性保护区后重编码，明确报解密失败，无明文结果。 |
| 6 | 原样 `04-inline-pgp-encrypted.eml` 和 `05-inline-pgp-signed.eml` | 正文分别解密和验签，对照样本 README。 |
| 7 | 原样 `06-plain-no-pgp.eml` | 显示无 OpenPGP 保护，可读正文。 |
| 8 | `08-expired.eml`、`08-revoked.eml`，使用 `keys-08-status` | 签名在签署时有效，当前密钥分别明确标注过期、吊销，输出签名者信息，不提升信任。用例里的日期取 manifest。用同一份 `08-revoked.eml` 和 `keys-08-control` 对照可见当前未吊销的版本。 |
| 9 | `09-truncated.eml`、`09-not-mail.eml` | 前者缺密文和闭合分隔线，后者是仅扩展名为 EML 的 ZIP。两者均提示无法解析并给出原因，窗口保持响应。 |
| 10 | `10-encrypted-two-parts.msg` 用 `keys-14-open`。两个签名 MSG 用 `keys-10-signed` | 加密正例从第二个 MAPI 附件提取并解密，结果与配对 EML 相同。签名正例按保留的原 MIME 实体验签成功，与配对 EML 一致。仅保留展示正文和分离签名的负例提示无法无损核验，建议用 EML，不显示安全的验签结论或伪造的验证结果。 |
| 11 | 用原生文件管理器拖入有效 EML、拖离、实际放下，另拖入非支持扩展名 | 选择区域、高亮安放区域、离开恢复及不支持反馈均可观察。放下支持文件后开始处理。 |
| 12 | `12-three-attachments.eml` 用 `keys-14-open`，每条保存路径独立测试 | 明文附件共三个，显示文件名、大小、类型。原生单个拖出、勾选两个、全部保存分别检查 SHA-256。已有 `report.txt` 及两个同名源文件都不覆盖，重命名有序号，保存汇总准确。包含两种路径分隔符的文件名须清洗且仍在目标目录。 |
| 13 | `13-large-attachment.eml` 用 `keys-14-open`，分别运行完整处理和取消 | 可观察阶段和进度，窗口响应。完成这一轮应提取 50,000,000 字节。取消必须发生在仍处理时，随后能重新拖放，临时明文无残留。 |
| 14 | `14-two-recipients.eml`、`14-protected-only.eml`、`14-hidden-recipient.eml`，默认用 `keys-14-all` | 检查自动、默认优先、无关默认回退、手动重试和两次口令结果。按下文记录实际使用的钥匙，不仅记录解密成功。 |

用例 2 的两种钥匙环状态分别核对。

- 仅 Alice 测试钥匙时，数据包可确定的原始收件人是加密子钥 ID `D49F819B2F11BDED`。应显示该 ID，并提示缺对应私钥。邮件头的收件人字段不能用来推断 Bob 主钥。
- 在同一隔离环额外导入 `bob-test-public.asc` 后，原始子钥归属 Bob，README 中的主钥 ID `1023F257FE6E5B6E` 和指纹 `3AB22C4F084C33E2031955DE1023F257FE6E5B6E` 可核实。应显示 Bob 主钥标识，并可保留原始数据包子钥 ID。没有 Bob 私钥，两种场景都不能解密。生成器直接用原样数据包和对照公钥复核关联。

用例 10 记录每张证据的文件来源。签名正例采用 MS-OXOSMIME 的 BY_VALUE 容器结构，在 `__substg1.0_37010102` 保存完整 `multipart/signed`；签名实体有折叠头和 quoted-printable，重新编码会破坏签名。加密正例按 GpgOL 识别的两个 BY_VALUE 附件生成，依次为 PGP/MIME 版本和密文。三份 `.msg` 都是构造的 CFB/MAPI 样本。经典 Outlook 原生的正例仍需在隔离 Windows 环境中，用本地测试配置和合成邮件走「另存为 → Outlook 邮件格式」保存两份。分别记录 Outlook 版本、插件版本、保存动作与文件散列。Outlook 网页版下载产生的文件应另记来源。[MS-CFB](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-cfb/28488197-8193-49d7-84d8-dfd692418ccd) · [MS-OXMSG](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxmsg/1a69e000-f391-4c03-9d43-32d5f554bca7) · [MS-OXOSMIME](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxosmime/6d0deda8-4e31-4949-bdd6-8c2e54d04736) · [GpgOL](https://github.com/gpg/gpgol/blob/6bbc4dd7/src/mapihelp.cpp#L3747-L3778) · [RFC 3156](https://www.rfc-editor.org/rfc/rfc3156.html#section-5)

用例 12 的 `12-save-target/report.txt` 是已存在的目标文件。每轮从该目录复制出新的隔离目标，以免上一次写入干扰计数。保存前后核对其散列不变。拖出悬停、拖出取消、首次明文保存提醒、保存进度与取消后的已写文件数都要实窗检查。用例 13 可在独立临时根检查应用运行期间有无产生明文文件，检查目录和元数据即可。

用例 14 依次记录以下结果。

1. 无默认指纹时，实际使用自动匹配的首个可用收件人。manifest 给出数据包顺序及加锁状态。若首个需要解锁，检查口令交互并记录实际身份。切换到另一把候选后重新解密并核对身份。
2. 分别设置加锁和未加锁的匹配默认指纹。各自优先，结果显示实际使用的钥匙。设置无关默认指纹时自动回退，并显示真正使用的收件人。重启检查配置只存默认指纹。
3. 对仅有加锁收件人的邮件，先输入错误口令再输入正确口令。应提示错误且可重试，无其他收件人可模糊结果。可用 `keys-14-unrelated` 作明确无私钥负例。
4. 隐藏收件人样本的原始 PKESK 公共路由标识为全零，剩余密文按原始输出保持。确认无法按显式 ID 自动定位时列出候选，手动选 manifest 的 `open` 钥匙并验证结果。生成器已用启用隐藏收件人的固定库和单钥匙环确认它可解密。

## 本轮平台证据

已在 Linux 上独立核查签名和密钥状态、原样 Bob 映射、补充 EML 的结构及加解密、CFB/MAPI 字节布局、附件大小和散列。GnuPG 和 CFB 读取器仅用于测试对照。经典 Outlook 原生另存为、Thunderbird／新 Outlook 保存行为、Linux／macOS／Windows 的原生拖放、界面进度和取消、附件保存交互及应用的最终诊断，均要等集成候选实测。
