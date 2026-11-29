# 第三方 UID 认证撤回的互操作样本

**结论**　RnpArmor 基线 `291f3303` 使用的 librnp v0.18.1 可以导入、枚举、验证和重新导出 GnuPG 创建的第三方认证撤回（签名类型 `0x30`）。验证旧认证和验证撤回均可返回成功。显示“该认证目前是否生效”还需要按签发人、目标主钥和具体 UID 关联事件。

## 已测行为

GnuPG 2.4.4 在专用钥匙圈生成三把 Ed25519 认证主钥。目标有两个 UID，A、B 分别认证二者。测试使用 Linux arm64、Go 1.27.4、librnp `aad1892e`、sexpp `c641a2f3`、Botan 3.10.0 与 json-c 0.19。两份依赖源码压缩包已按项目 SHA-256 校验，Botan 使用项目列出的模块。动态加载时已核对 Botan、json-c 来自本次构建。以下时间均为 2025-01-01 UTC。

| 时间 | GnuPG 操作 | 可核验结果 |
|---|---|---|
| 00:02、00:03 | A、B 依次认证两个 UID | 两个 UID 分别有目标自认证、A 认证、B 认证 |
| 00:04 | A 只撤回对 One 的认证，导出 `target.asc` | 目标 7 条签名，只有 One 上的 A 有一条 `certification revocation` |
| 00:04、00:05 | A 以 `--force-sign-key` 对 One 同秒、稍后再认证 | 两条签名分别保留；同秒认证和撤回均可通过密码学验证 |
| 00:06 | A 再次撤回对 One 的认证，导出 `later.asc` | 目标 10 条签名，其中 A 对 One 的两条撤回均保留 |
| 00:07 | A 在没有更新认证时重复撤回 | GnuPG 报告已撤回，没有新增签名 |

`issuers.asc` 只含 A、B 的公钥。三份样本经 `gpg --list-packets` 核对，仅含公钥、UID 和签名包。Go 回归按原 UID、签发指纹、类型、创建秒及出现次数比对，对每条签名同时核对 librnp 找到的签发钥指纹和强制重新验签结果。

- 仅导入目标时，第三方签名可枚举且保留签发指纹，实际签发钥句柄为空，验签为 `RNP_ERROR_KEY_NOT_FOUND`（`0x12000005`）。导入签发方公钥后，同一会话重新验签成功。
- 重导相同公钥，签名数维持 7。合并较新快照后为 10，重导旧快照仍为 10。单独重新导出并导入空会话也保留 10 条。两把签发人和两个 UID 的签名均能分开辨认，目标主钥始终未吊销。
- 单独实测新建 RNP 会话导入两位签发方和较新目标后，读取两个 UID 均为有效、未撤销。RNP 导出目标，另一套全新、只有公钥的 GnuPG 钥匙圈导入两位签发方及该目标，`--check-sigs --with-colons` 得到 8 条 `sig:!`、2 条 `rev:!`，后者均为 A 对 One 的 `30x,00`。
- 另用五套临时 GnuPG 公钥圈分别计算 `--trust-model pgp` 下的 UID 有效性，仅指定一位签发方具有最高所有者信任。只信 A 时，撤回前 One/Two 为 `f/f`，首次撤回后为 `-/f`，较晚再认证后为 `f/f`，再次撤回后为 `-/f`。最后一份数据只信 B 时为 `f/f`。`f` 指该信任设置下 UID 完全有效，`-` 表示未建立该有效性。该对照区分了签名算术验证与第三方认证的实际效果。

### 重跑

从仓库根运行，先按项目构建方式准备同目录附有 SHA256SUMS 的 librnp。在 Windows 使用便携包对应 DLL 的绝对路径。

```sh
RNPARMOR_LIBRNP="$PWD/out/lib/librnp.so" CGO_ENABLED=0 \
  go test -v -count=1 -run '^TestGnuPGCertificationRevocation$' ./internal/rnp
```

无需私钥即可独立检查 GnuPG 结果。在仓库根的 POSIX shell 执行以下命令，只操作新建的临时公钥圈。应见 8 条已验证的普通签名与 2 条已验证撤回。

```sh
(
  set -eu
  qa=$(mktemp -d)
  trap 'rm -rf -- "$qa"' EXIT
  export GNUPGHOME="$qa"
  g() { gpg --homedir "$qa" --batch --no-options --no-autostart --no-auto-key-retrieve "$@"; }
  fixtures=internal/rnp/testdata/cert-revocation
  g --import "$fixtures/issuers.asc" "$fixtures/later.asc"
  g --with-colons --check-sigs C01321F255168CA7444437D9FE8575F898CC49ED
)
```

## 审查落点与验收建议

1. **先实现读取。** `internal/rnp/certify.go` 的 `readOneCert` 目前经 `certLevelFromType` 跳过撤回。保留原签名类型、时间、验签返回码、实际签发钥的完整指纹和 UID 原始标识。现有 `SignerFingerprint` 可能回退为短于完整指纹的 Key ID，仅供显示。对每个目标主钥、UID 原始包、已验证签发指纹独立计算状态。保留无签发钥、无对应认证或无效签名的证据，避免将这些记录显示成已确认撤回。自撤销 UID 与整钥、子钥撤销分别处理。
2. **处理顺序。** 对可撤回的认证，只由同签发者、同目标、同一 UID 的已验证较晚撤回覆盖。更新的认证独立评估；同秒保留两条并标为顺序未定。相同包重导应幂等，签发者相同、时间不同的包保留。显式不可撤回认证应忽略后续撤回；委托撤销、指定目标子包等未验证情形应保留待判。RNP 的 `rnp_signature_is_valid` 检查单包，UID 整体状态也不能替代跨包归属。详见上游 `src/lib/rnp.cpp:6906`、`src/lib/key.cpp:1643,2298,2468`（`aad1892e`）。[RFC 9580 §5.2.1.13](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.1.13) · [§5.2.3.20](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3.20) · [GnuPG quick-revoke-sig](https://www.gnupg.org/documentation/manuals/gnupg/OpenPGP-Key-Management.html)
3. **再补创建入口。** 建议新增专用 C API，参数为签发私钥句柄、具体 UID 句柄和返回签名句柄；在同一 FFI 中核对主钥、签发者、实际可撤回认证、时间与重复请求。上游 `include/rnp/rnp.h` 和 `src/lib/rnp.cpp` 中的创建类型分派（约 5932 行）以及 `rnp_key_signature_sign`（6292 行）都须支持 UID 上的 `PGP_SIG_REV_CERT`，沿用 `sign_cert` 对目标主钥与 UID 联合签名，并把签名放回该 UID。现有 `rnp_key_revocation_signature_create` 只接收目标钥句柄，产生的是整钥或子钥撤销。加入同一 UID 重试幂等、错误口令、错误签发人、另一 UID 和更新认证后再次撤回测试。第一版仅处理原签发人对第三方 UID 的认证。
4. **包与 ABI。** Windows 默认走 `scripts/build-windows.ps1` 的 `Build-PrebuiltRnp`（533 行）。已按 `deps/pins.json` 校验 `v0.18.1-win.2` 压缩包；DLL SHA-256 为 `acb1554fb591c4129ac713970e73deba7f2c737aa1009ae23605ae59d04deb58`。x64 PE 共 302 个命名导出，含读取和验签、普通认证创建和整钥撤销创建，缺少 UID 认证撤回创建入口。后续须产出带新 ABI 的 Windows 便携包，更新 tag、commit、URL、字节数和 SHA-256，同时对齐 Windows 源码 fallback、Linux 和 macOS 源码 pin/硬编码断言及缓存键。CI 对**打包后的** DLL 做符号检查与 GnuPG 样本回归。Go 在 `internal/rnp/api.go` 对新增入口做可选绑定，旧库继续提供只读识别。
5. **交互与最终验收。** `cmd/rnparmor/certify_ui.go` 的 `viewOneCert` 同时显示验签结果和认证当前状态。只有本地具有对应签发私钥、存在可撤回认证且库支持写入时启用“撤回我对该 UID 的认证”。确认页列出目标主钥指纹、完整 UID 和签发指纹。会话工作线程重新定位并核对对象；成功后保存，再刷新列表。验收包括旧 DLL 下可读、三语提示、取消与错误口令无变更、重启后状态、公开导出到全新 GnuPG 的正反对照以及 Windows 实机。创建、Windows 执行和界面验收均留给后续实现。
