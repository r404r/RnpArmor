package main

import (
	"fmt"
	"os"
	"strings"
)

type Lang string

const (
	LangEN Lang = "en"
	LangZH Lang = "zh"
	LangJA Lang = "ja"
)

var langOrder = []Lang{LangEN, LangZH, LangJA}

var langLabels = []string{"English", "中文", "日本語"}

func LangByIndex(i int) Lang {
	if i < 0 || i >= len(langOrder) {
		return LangEN
	}
	return langOrder[i]
}

func LangIndex(l Lang) int {
	for i := range langOrder {
		if langOrder[i] == l {
			return i
		}
	}
	return 0
}

func LangChoices() []string { return langLabels }

func ResolveLang(flagValue string) Lang {
	if l, ok := parseLang(flagValue); ok {
		return l
	}
	if l, ok := parseLang(os.Getenv("RNPARMOR_LANG")); ok {
		return l
	}
	if l, ok := parseLang(os.Getenv("LANG")); ok {
		return l
	}
	return LangEN
}

func parseLang(v string) (Lang, bool) {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return "", false
	}
	v = strings.ReplaceAll(v, "_", "-")
	if i := strings.Index(v, "."); i >= 0 {
		v = v[:i]
	}
	if i := strings.Index(v, "@"); i >= 0 {
		v = v[:i]
	}
	switch {
	case v == "en", v == "english", strings.HasPrefix(v, "en-"):
		return LangEN, true
	case v == "zh", v == "cn", v == "zh-cn", v == "zh-hans", v == "中文", v == "chinese", strings.HasPrefix(v, "zh-"):
		return LangZH, true
	case v == "ja", v == "jp", v == "ja-jp", v == "日本語", v == "japanese", strings.HasPrefix(v, "ja-"):
		return LangJA, true
	default:
		return "", false
	}
}

func Tr(l Lang, key string) string {
	m, ok := i18nCatalog[key]
	if !ok {
		return key
	}
	if v := strings.TrimSpace(m[l]); v != "" {
		return v
	}
	if v := strings.TrimSpace(m[LangEN]); v != "" {
		return v
	}
	return key
}

func ValidateCatalog() error {
	for k, m := range i18nCatalog {
		for _, l := range langOrder {
			if strings.TrimSpace(m[l]) == "" {
				return fmt.Errorf("i18n missing translation: key=%s lang=%s", k, l)
			}
		}
	}
	return nil
}

var i18nCatalog = map[string]map[Lang]string{
	"title.app": {
		LangEN: "RnpArmor",
		LangZH: "RnpArmor",
		LangJA: "RnpArmor",
	},
	"state.idle": {
		LangEN: "idle",
		LangZH: "空闲",
		LangJA: "待機",
	},
	"state.busy": {
		LangEN: "busy",
		LangZH: "忙碌",
		LangJA: "実行中",
	},
	"state.done": {
		LangEN: "done",
		LangZH: "完成",
		LangJA: "完了",
	},
	"status.ready": {
		LangEN: "Ready",
		LangZH: "就绪",
		LangJA: "準備完了",
	},
	"menu.file": {
		LangEN: "File",
		LangZH: "文件",
		LangJA: "ファイル",
	},
	"menu.file.close": {
		LangEN: "Close Window",
		LangZH: "关闭窗口",
		LangJA: "ウィンドウを閉じる",
	},
	"menu.file.quit": {
		LangEN: "Quit",
		LangZH: "退出",
		LangJA: "終了",
	},
	"menu.workspace": {
		LangEN: "Workspace",
		LangZH: "工作区",
		LangJA: "ワークスペース",
	},
	"menu.workspace.keys": {
		LangEN: "Keys",
		LangZH: "钥匙圈与生成",
		LangJA: "鍵リングと生成",
	},
	"menu.workspace.text": {
		LangEN: "Text Studio",
		LangZH: "文本加解密与签名",
		LangJA: "テキスト暗号/署名",
	},
	"menu.workspace.file": {
		LangEN: "File Workbench",
		LangZH: "文件加解密与签名",
		LangJA: "ファイル暗号/署名",
	},
	"menu.workspace.packet": {
		LangEN: "Packet & Features",
		LangZH: "Packet 检视与算法特性",
		LangJA: "パケット解析と機能",
	},
	"menu.workspace.portable": {
		LangEN: "Portable Keyring",
		LangZH: "便携钥匙圈存储",
		LangJA: "ポータブル鍵リング",
	},
	"menu.language": {
		LangEN: "Language",
		LangZH: "语言",
		LangJA: "言語",
	},
	"menu.help": {
		LangEN: "Help",
		LangZH: "帮助",
		LangJA: "ヘルプ",
	},
	"menu.help.user_guide": {
		LangEN: "User Guide",
		LangZH: "用户指南",
		LangJA: "ユーザーガイド",
	},
	"menu.help.about": {
		LangEN: "About",
		LangZH: "关于",
		LangJA: "概要",
	},
	"label.language": {
		LangEN: "Language",
		LangZH: "语言",
		LangJA: "言語",
	},
	"btn.about": {
		LangEN: "About",
		LangZH: "关于",
		LangJA: "概要",
	},
	"title.about": {
		LangEN: "About RnpArmor",
		LangZH: "关于 RnpArmor",
		LangJA: "RnpArmor について",
	},
	"btn.back_workspaces": {
		LangEN: "← Back",
		LangZH: "← 返回工作区",
		LangJA: "← 戻る",
	},
	"about.no_menu_hint": {
		LangEN: "Standalone About window (no menu): workspace controls are intentionally hidden.",
		LangZH: "独立 About 子窗口（无菜单）：工作区功能控件在此视图中被隐藏。",
		LangJA: "独立した About 子ウィンドウ（メニューなし）: この画面ではワークスペース機能を非表示にしています。",
	},
	"btn.close": {
		LangEN: "Close",
		LangZH: "关闭",
		LangJA: "閉じる",
	},
	"about.app_version": {
		LangEN: "Application Version",
		LangZH: "应用版本",
		LangJA: "アプリケーションバージョン",
	},
	"about.author": {
		LangEN: "Author",
		LangZH: "作者",
		LangJA: "作成者",
	},
	"about.repo_url": {
		LangEN: "Repository URL",
		LangZH: "仓库地址",
		LangJA: "リポジトリ URL",
	},
	"about.rnp_upstream": {
		LangEN: "RNP Upstream & Version",
		LangZH: "RNP 地址与版本",
		LangJA: "RNP アップストリームとバージョン",
	},
	"about.local_lib_path": {
		LangEN: "Local RNP Library Path",
		LangZH: "本地 RNP 动态库路径",
		LangJA: "ローカル RNP ライブラリパス",
	},
	"about.keyring_dir": {
		LangEN: "Keyring Directory (portable workspace)",
		LangZH: "密钥库目录（便携工作区）",
		LangJA: "鍵リングディレクトリ（ポータブルワークスペース）",
	},
	"about.pubring_exists": {
		LangEN: "pubring.gpg exists",
		LangZH: "pubring.gpg 存在",
		LangJA: "pubring.gpg の存在",
	},
	"about.secring_exists": {
		LangEN: "secring.gpg exists",
		LangZH: "secring.gpg 存在",
		LangJA: "secring.gpg の存在",
	},
	"about.runtime": {
		LangEN: "UI Framework & Runtime",
		LangZH: "GUI 框架与运行时",
		LangJA: "UI フレームワークとランタイム",
	},
	"about.explicit_keyring_note": {
		LangEN: "RnpArmor uses explicit portable keyring files and does not read the system default keyring.",
		LangZH: "RnpArmor 仅使用显式便携钥匙圈文件，不读取系统默认钥匙圈。",
		LangJA: "RnpArmor は明示的なポータブル鍵リングのみを使用し、システム既定の鍵リングは読み込みません。",
	},
	"about.yes": {
		LangEN: "Yes",
		LangZH: "是",
		LangJA: "はい",
	},
	"about.no": {
		LangEN: "No",
		LangZH: "否",
		LangJA: "いいえ",
	},
	"tab.keys": {
		LangEN: "① Keys",
		LangZH: "① 钥匙圈与生成",
		LangJA: "① 鍵リングと生成",
	},
	"tab.text": {
		LangEN: "② Text Studio",
		LangZH: "② 文本加解密与签名",
		LangJA: "② テキスト暗号/署名",
	},
	"tab.file": {
		LangEN: "③ File Workbench",
		LangZH: "③ 文件加解密与签名",
		LangJA: "③ ファイル暗号/署名",
	},
	"tab.packet": {
		LangEN: "④ Packet & Features",
		LangZH: "④ Packet 检视与算法特性",
		LangJA: "④ パケット解析と機能",
	},
	"tab.portable": {
		LangEN: "⑤ Portable Keyring",
		LangZH: "⑤ 便携钥匙圈存储",
		LangJA: "⑤ ポータブル鍵リング",
	},
	"label.passphrase": {
		LangEN: "Passphrase",
		LangZH: "口令",
		LangJA: "パスフレーズ",
	},
	"label.workspace": {
		LangEN: "Workspace",
		LangZH: "工作目录",
		LangJA: "ワークスペース",
	},
	"label.user_id": {
		LangEN: "User ID",
		LangZH: "用户 ID",
		LangJA: "ユーザー ID",
	},
	"label.primary": {
		LangEN: "Primary Key",
		LangZH: "主密钥",
		LangJA: "主鍵",
	},
	"label.subkey": {
		LangEN: "Subkey",
		LangZH: "子密钥",
		LangJA: "副鍵",
	},
	"label.crypto": {
		LangEN: "Crypto",
		LangZH: "密码参数",
		LangJA: "暗号パラメータ",
	},
	"label.keyring": {
		LangEN: "Keyring",
		LangZH: "钥匙圈",
		LangJA: "鍵リング",
	},
	"label.selected": {
		LangEN: "Selected",
		LangZH: "已选择",
		LangJA: "選択中",
	},
	"placeholder.session_passphrase": {
		LangEN: "session passphrase",
		LangZH: "会话口令",
		LangJA: "セッション用パスフレーズ",
	},
	"placeholder.workspace": {
		LangEN: "portable keyring directory",
		LangZH: "便携钥匙圈目录",
		LangJA: "ポータブル鍵リングのディレクトリ",
	},
	"placeholder.curve": {
		LangEN: "curve",
		LangZH: "曲线",
		LangJA: "曲線",
	},
	"placeholder.key_output": {
		LangEN: "key JSON / export output",
		LangZH: "密钥 JSON / 导出结果",
		LangJA: "鍵 JSON / エクスポート結果",
	},
	"placeholder.result_output": {
		LangEN: "result output",
		LangZH: "结果输出",
		LangJA: "結果出力",
	},
	"placeholder.feature_query": {
		LangEN: "empty, or type, or type:name",
		LangZH: "留空，或类型，或 类型:名称",
		LangJA: "空欄、または type、または type:name",
	},
	"btn.open_session": {
		LangEN: "Open session",
		LangZH: "打开会话",
		LangJA: "セッション開始",
	},
	"btn.generate_key": {
		LangEN: "Generate key",
		LangZH: "生成密钥",
		LangJA: "鍵生成",
	},
	"btn.reload_keys": {
		LangEN: "Reload keys",
		LangZH: "刷新密钥",
		LangJA: "鍵を再読込",
	},
	"btn.save_keyring": {
		LangEN: "Save keyring",
		LangZH: "保存钥匙圈",
		LangJA: "鍵リング保存",
	},
	"btn.load_keyring": {
		LangEN: "Load keyring",
		LangZH: "加载钥匙圈",
		LangJA: "鍵リング読込",
	},
	"btn.key_json": {
		LangEN: "Key JSON",
		LangZH: "密钥 JSON",
		LangJA: "鍵 JSON",
	},
	"btn.export_public": {
		LangEN: "Export public",
		LangZH: "导出公钥",
		LangJA: "公開鍵をエクスポート",
	},
	"btn.export_secret": {
		LangEN: "Export secret",
		LangZH: "导出私钥",
		LangJA: "秘密鍵をエクスポート",
	},
	"btn.delete_key": {
		LangEN: "Delete key",
		LangZH: "删除密钥",
		LangJA: "鍵削除",
	},
	"label.plain_text": {
		LangEN: "Plain text",
		LangZH: "明文",
		LangJA: "平文",
	},
	"label.recipients": {
		LangEN: "Recipients (comma fp)",
		LangZH: "收件人（逗号分隔指纹）",
		LangJA: "受信者（カンマ区切り指紋）",
	},
	"label.password": {
		LangEN: "Password",
		LangZH: "密码",
		LangJA: "パスワード",
	},
	"label.cipher_compression": {
		LangEN: "Cipher / Compression",
		LangZH: "加密算法 / 压缩",
		LangJA: "暗号方式 / 圧縮",
	},
	"label.sign_mode": {
		LangEN: "Sign mode",
		LangZH: "签名模式",
		LangJA: "署名モード",
	},
	"label.signer_fingerprint": {
		LangEN: "Signer fingerprint",
		LangZH: "签名者指纹",
		LangJA: "署名者フィンガープリント",
	},
	"label.detached_verify_sig": {
		LangEN: "Detached verify sig",
		LangZH: "分离验签签名",
		LangJA: "Detached 検証シグネチャ",
	},
	"toggle.encrypt_sign": {
		LangEN: "Encrypt+Sign",
		LangZH: "加密并签名",
		LangJA: "暗号化+署名",
	},
	"btn.encrypt_text": {
		LangEN: "Encrypt text",
		LangZH: "加密文本",
		LangJA: "テキスト暗号化",
	},
	"btn.decrypt_text": {
		LangEN: "Decrypt text",
		LangZH: "解密文本",
		LangJA: "テキスト復号",
	},
	"btn.sign_text": {
		LangEN: "Sign text",
		LangZH: "文本签名",
		LangJA: "テキスト署名",
	},
	"btn.verify_text": {
		LangEN: "Verify text",
		LangZH: "验签文本",
		LangJA: "テキスト検証",
	},
	"hint.text_alg": {
		LangEN: "Algorithm note: cipher/compression apply to encryption; sign mode chooses clearsign, detached, or inline.",
		LangZH: "算法说明：加密时使用密码算法/压缩；签名模式可切换明文签名、分离签名或内联签名。",
		LangJA: "アルゴリズム説明: 暗号化では暗号方式/圧縮が適用され、署名モードで clearsign / detached / inline を選択します。",
	},
	"hint.verify_badge": {
		LangEN: "Verification badges: mathematical validity is cryptographic only; identity trust is not asserted.",
		LangZH: "验签双徽章：数学有效仅表示密码学正确，不代表身份可信。",
		LangJA: "検証バッジ: 数学的有効性は暗号学的整合のみを示し、本人性の信頼は保証しません。",
	},
	"hint.keys_alg": {
		LangEN: "Algorithm note: key generation supports multiple public-key algorithms via librnp JSON generation and explicit session keyring management.",
		LangZH: "算法说明：密钥生成通过 librnp JSON 入口支持多种公钥算法，并采用显式会话钥匙圈管理。",
		LangJA: "アルゴリズム説明: 鍵生成は librnp の JSON 生成経路で複数の公開鍵アルゴリズムを扱い、明示的なセッション鍵リング管理を行います。",
	},
	"label.source": {
		LangEN: "Source",
		LangZH: "源文件",
		LangJA: "入力ファイル",
	},
	"label.destination": {
		LangEN: "Destination",
		LangZH: "目标文件",
		LangJA: "出力ファイル",
	},
	"label.signature_path": {
		LangEN: "Signature path",
		LangZH: "签名文件路径",
		LangJA: "署名ファイルパス",
	},
	"label.detached_verify": {
		LangEN: "Detached verify",
		LangZH: "分离验签",
		LangJA: "Detached 検証",
	},
	"toggle.detached": {
		LangEN: "Detached",
		LangZH: "分离",
		LangJA: "Detached",
	},
	"btn.encrypt_file": {
		LangEN: "Encrypt file",
		LangZH: "加密文件",
		LangJA: "ファイル暗号化",
	},
	"btn.decrypt_file": {
		LangEN: "Decrypt file",
		LangZH: "解密文件",
		LangJA: "ファイル復号",
	},
	"btn.sign_file": {
		LangEN: "Sign file",
		LangZH: "文件签名",
		LangJA: "ファイル署名",
	},
	"btn.verify_file": {
		LangEN: "Verify file",
		LangZH: "验签文件",
		LangJA: "ファイル検証",
	},
	"hint.file_alg": {
		LangEN: "File mode keeps non-overwrite semantics; choose detached/inline signing mode from Sign mode.",
		LangZH: "文件模式保持防覆盖语义；签名模式支持分离/内联。",
		LangJA: "ファイルモードは既存ファイル非上書きを維持し、署名モードで detached / inline を選択できます。",
	},
	"label.packet_input_file": {
		LangEN: "Packet input file",
		LangZH: "Packet 输入文件",
		LangJA: "パケット入力ファイル",
	},
	"label.as_json": {
		LangEN: "As JSON",
		LangZH: "JSON 输出",
		LangJA: "JSON 出力",
	},
	"toggle.json": {
		LangEN: "JSON",
		LangZH: "JSON",
		LangJA: "JSON",
	},
	"label.feature_query": {
		LangEN: "Feature query",
		LangZH: "特性查询",
		LangJA: "機能クエリ",
	},
	"btn.dump_packets": {
		LangEN: "Dump packets",
		LangZH: "解析 Packet",
		LangJA: "パケット解析",
	},
	"btn.query_features": {
		LangEN: "Query features",
		LangZH: "查询算法特性",
		LangJA: "機能問い合わせ",
	},
	"label.packet_output": {
		LangEN: "Packet output",
		LangZH: "Packet 输出",
		LangJA: "パケット出力",
	},
	"label.features": {
		LangEN: "Features",
		LangZH: "特性",
		LangJA: "機能",
	},
	"hint.packet_alg": {
		LangEN: "Packet inspector and feature query can audit supported algorithms and message structure.",
		LangZH: "Packet 检视与特性查询可用于审计消息结构与算法支持矩阵。",
		LangJA: "パケット解析と機能問い合わせにより、メッセージ構造と対応アルゴリズムを監査できます。",
	},
	"btn.open_load": {
		LangEN: "Open+Load",
		LangZH: "打开并加载",
		LangJA: "開始+読込",
	},
	"btn.save": {
		LangEN: "Save",
		LangZH: "保存",
		LangJA: "保存",
	},
	"note.portable_files": {
		LangEN: "This workspace stores only explicit keyring files (pubring.gpg / secring.gpg).",
		LangZH: "该工作区仅存储显式钥匙圈文件（pubring.gpg / secring.gpg）。",
		LangJA: "このワークスペースは明示的な鍵リングファイル（pubring.gpg / secring.gpg）のみ保存します。",
	},
	"note.portable_pass": {
		LangEN: "Generating and importing write this folder automatically. A protected secret key is asked again when you copy or export it.",
		LangZH: "生成和导入会自动写入这个目录。有口令的私钥在复制或导出时再问。",
		LangJA: "生成とインポートはこのフォルダへ自動で書き込まれます。パスフレーズ付きの秘密鍵は、コピーまたは書き出しのときに改めて尋ねます。",
	},
	"title.op_pass": {
		LangEN: "Passphrase for this secret key",
		LangZH: "这把私钥的口令",
		LangJA: "この秘密鍵のパスフレーズ",
	},
	"tip.page_help": {
		LangEN: "Open this page's user guide",
		LangZH: "打开这一页的使用说明",
		LangJA: "このページの使い方を開く",
	},
	"err.workspace_empty": {
		LangEN: "workspace is empty",
		LangZH: "工作目录为空",
		LangJA: "ワークスペースが空です",
	},
	"err.no_key_selected": {
		LangEN: "no key selected",
		LangZH: "未选择密钥",
		LangJA: "鍵が選択されていません",
	},
	"verify.math_valid": {
		LangEN: "[Math: VALID]",
		LangZH: "[数学有效: 是]",
		LangJA: "[数学的有効: はい]",
	},
	"verify.math_invalid": {
		LangEN: "[Math: INVALID]",
		LangZH: "[数学有效: 否]",
		LangJA: "[数学的有効: いいえ]",
	},
	"verify.key_missing": {
		LangEN: "[Signer key: MISSING]",
		LangZH: "[签名钥: 缺失]",
		LangJA: "[署名鍵: なし]",
	},
	"verify.identity_unverified": {
		LangEN: "[Identity: UNVERIFIED]",
		LangZH: "[身份: 未验证]",
		LangJA: "[本人性: 未検証]",
	},
	"verify.identity_trusted": {
		LangEN: "[Identity: TRUSTED]",
		LangZH: "[身份: 已信任]",
		LangJA: "[本人性: 信頼済み]",
	},
	"verify.status": {
		LangEN: "Status",
		LangZH: "状态",
		LangJA: "ステータス",
	},
	"verify.keyid": {
		LangEN: "KeyID",
		LangZH: "KeyID",
		LangJA: "KeyID",
	},
	"verify.fingerprint": {
		LangEN: "Fingerprint",
		LangZH: "指纹",
		LangJA: "フィンガープリント",
	},
	"verify.hash": {
		LangEN: "Hash",
		LangZH: "哈希",
		LangJA: "ハッシュ",
	},
	"verify.created": {
		LangEN: "Created",
		LangZH: "创建时间",
		LangJA: "作成時刻",
	},
	"verify.expires": {
		LangEN: "Expires",
		LangZH: "过期时间",
		LangJA: "有効期限",
	},
	"action.open_session": {
		LangEN: "Open session",
		LangZH: "打开会话",
		LangJA: "セッション開始",
	},
	"action.generate_key": {
		LangEN: "Generate key",
		LangZH: "生成密钥",
		LangJA: "鍵生成",
	},
	"action.list_keys": {
		LangEN: "Reload keys",
		LangZH: "刷新密钥",
		LangJA: "鍵を再読込",
	},
	"action.save_keyring": {
		LangEN: "Save keyring",
		LangZH: "保存钥匙圈",
		LangJA: "鍵リング保存",
	},
	"action.load_keyring": {
		LangEN: "Load keyring",
		LangZH: "加载钥匙圈",
		LangJA: "鍵リング読込",
	},
	"action.key_json": {
		LangEN: "Key JSON",
		LangZH: "密钥 JSON",
		LangJA: "鍵 JSON",
	},
	"action.export_public": {
		LangEN: "Export public",
		LangZH: "导出公钥",
		LangJA: "公開鍵をエクスポート",
	},
	"action.export_secret": {
		LangEN: "Export secret",
		LangZH: "导出私钥",
		LangJA: "秘密鍵をエクスポート",
	},
	"action.delete_key": {
		LangEN: "Delete key",
		LangZH: "删除密钥",
		LangJA: "鍵削除",
	},
	"action.encrypt_text": {
		LangEN: "Encrypt text",
		LangZH: "加密文本",
		LangJA: "テキスト暗号化",
	},
	"action.decrypt_text": {
		LangEN: "Decrypt text",
		LangZH: "解密文本",
		LangJA: "テキスト復号",
	},
	"action.sign_text": {
		LangEN: "Sign text",
		LangZH: "文本签名",
		LangJA: "テキスト署名",
	},
	"action.verify_text": {
		LangEN: "Verify text",
		LangZH: "验签文本",
		LangJA: "テキスト検証",
	},
	"action.encrypt_file": {
		LangEN: "Encrypt file",
		LangZH: "加密文件",
		LangJA: "ファイル暗号化",
	},
	"action.decrypt_file": {
		LangEN: "Decrypt file",
		LangZH: "解密文件",
		LangJA: "ファイル復号",
	},
	"action.sign_file": {
		LangEN: "Sign file",
		LangZH: "文件签名",
		LangJA: "ファイル署名",
	},
	"action.verify_file": {
		LangEN: "Verify file",
		LangZH: "验签文件",
		LangJA: "ファイル検証",
	},
	"action.dump_packets": {
		LangEN: "Dump packets",
		LangZH: "解析 Packet",
		LangJA: "パケット解析",
	},
	"action.query_features": {
		LangEN: "Query features",
		LangZH: "查询算法特性",
		LangJA: "機能問い合わせ",
	},
	"action.open_load": {
		LangEN: "Open+Load",
		LangZH: "打开并加载",
		LangJA: "開始+読込",
	},
	"action.save": {
		LangEN: "Save",
		LangZH: "保存",
		LangJA: "保存",
	},
	"action.import_keys": {
		LangEN: "Import keys",
		LangZH: "导入密钥",
		LangJA: "鍵をインポート",
	},
	"action.export_public_file": {
		LangEN: "Export public key",
		LangZH: "导出公钥",
		LangJA: "公開鍵を書き出す",
	},
	"action.export_secret_file": {
		LangEN: "Export secret key",
		LangZH: "导出私钥",
		LangJA: "秘密鍵を書き出す",
	},
	"action.export_revocation": {
		LangEN: "Export revocation certificate",
		LangZH: "导出吊销证书",
		LangJA: "失効証明書を書き出す",
	},
	"action.copy_public": {
		LangEN: "Copy public key",
		LangZH: "复制公钥",
		LangJA: "公開鍵をコピー",
	},
	"action.copy_secret": {
		LangEN: "Copy secret key",
		LangZH: "复制私钥",
		LangJA: "秘密鍵をコピー",
	},
	"btn.choose_folder": {
		LangEN: "Choose Folder...",
		LangZH: "选择文件夹...",
		LangJA: "フォルダを選択...",
	},
	"btn.new_key": {
		LangEN: "+ New Key",
		LangZH: "+ 新建密钥",
		LangJA: "+ 新しい鍵",
	},
	"btn.more_key_actions": {
		LangEN: "More actions",
		LangZH: "更多操作",
		LangJA: "その他の操作",
	},
	"btn.import_file": {
		LangEN: "Import File...",
		LangZH: "导入文件...",
		LangJA: "ファイルをインポート...",
	},
	"btn.import_text": {
		LangEN: "Import Text...",
		LangZH: "粘贴导入...",
		LangJA: "テキストをインポート...",
	},
	"btn.refresh": {
		LangEN: "Refresh",
		LangZH: "刷新",
		LangJA: "更新",
	},
	"btn.copy_fingerprint": {
		LangEN: "Copy Fingerprint",
		LangZH: "复制指纹",
		LangJA: "指紋をコピー",
	},
	"btn.copy_public": {
		LangEN: "Copy Public Key",
		LangZH: "复制公钥",
		LangJA: "公開鍵をコピー",
	},
	"btn.copy_secret": {
		LangEN: "Copy Secret",
		LangZH: "复制私钥",
		LangJA: "秘密鍵をコピー",
	},
	"btn.export_public_asc": {
		LangEN: "Export Public (.asc)...",
		LangZH: "导出公钥 (.asc)...",
		LangJA: "公開鍵を書き出す (.asc)...",
	},
	"btn.export_secret_asc": {
		LangEN: "Export Secret (.asc)...",
		LangZH: "导出私钥 (.asc)...",
		LangJA: "秘密鍵を書き出す (.asc)...",
	},
	"btn.revocation": {
		LangEN: "Revocation Cert...",
		LangZH: "吊销证书...",
		LangJA: "失効証明書...",
	},
	"btn.delete_key_ellipsis": {
		LangEN: "Delete Key...",
		LangZH: "删除密钥...",
		LangJA: "鍵を削除...",
	},
	"btn.generate": {
		LangEN: "Generate Key",
		LangZH: "生成密钥",
		LangJA: "鍵を生成",
	},
	"btn.import": {
		LangEN: "Import",
		LangZH: "导入",
		LangJA: "インポート",
	},
	"btn.paste_clipboard": {
		LangEN: "Paste from Clipboard",
		LangZH: "从剪贴板粘贴",
		LangJA: "クリップボードから貼り付け",
	},
	"btn.load_json": {
		LangEN: "Load JSON",
		LangZH: "加载 JSON",
		LangJA: "JSON を読み込む",
	},
	"btn.cancel": {
		LangEN: "Cancel",
		LangZH: "取消",
		LangJA: "キャンセル",
	},
	"btn.quit": {
		LangEN: "Quit",
		LangZH: "退出",
		LangJA: "終了",
	},
	"btn.delete": {
		LangEN: "Delete",
		LangZH: "删除",
		LangJA: "削除",
	},
	"label.key_scope": {
		LangEN: "Key scope",
		LangZH: "密钥范围",
		LangJA: "鍵の範囲",
	},
	"key_group.count_one": {
		LangEN: "%d subkey",
		LangZH: "%d 个子密钥",
		LangJA: "副鍵 %d 個",
	},
	"key_group.count": {
		LangEN: "%d subkeys",
		LangZH: "%d 个子密钥",
		LangJA: "副鍵 %d 個",
	},
	"key_group.expand": {
		LangEN: "Expand %s for %s",
		LangZH: "展开 %[2]s 的 %[1]s",
		LangJA: "%[2]s の%[1]sを展開する",
	},
	"key_group.collapse": {
		LangEN: "Collapse %s for %s",
		LangZH: "收起 %[2]s 的 %[1]s",
		LangJA: "%[2]s の%[1]sを折りたたむ",
	},
	"key_group.expanded": {
		LangEN: "Expanded",
		LangZH: "已展开",
		LangJA: "展開済み",
	},
	"key_group.collapsed": {
		LangEN: "Collapsed",
		LangZH: "已收起",
		LangJA: "折りたたみ済み",
	},
	"seg.all": {
		LangEN: "All",
		LangZH: "全部",
		LangJA: "すべて",
	},
	"seg.mine": {
		LangEN: "My Keys",
		LangZH: "我的密钥",
		LangJA: "自分の鍵",
	},
	"seg.public": {
		LangEN: "Public",
		LangZH: "公钥",
		LangJA: "公開鍵",
	},
	"seg.id16": {
		LangEN: "Key ID (16)",
		LangZH: "密钥 ID (16)",
		LangJA: "鍵 ID (16)",
	},
	"seg.fp40": {
		LangEN: "Fingerprint (40)",
		LangZH: "指纹 (40)",
		LangJA: "フィンガープリント (40)",
	},
	"col.type": {
		LangEN: "Type",
		LangZH: "类型",
		LangJA: "種類",
	},
	"col.name": {
		LangEN: "Name / Email",
		LangZH: "名称 / 邮箱",
		LangJA: "名前 / メール",
	},
	"col.key_id": {
		LangEN: "Key ID",
		LangZH: "密钥 ID",
		LangJA: "鍵 ID",
	},
	"col.fingerprint": {
		LangEN: "Fingerprint",
		LangZH: "指纹",
		LangJA: "フィンガープリント",
	},
	"label.key_combination": {
		LangEN: "Key combination",
		LangZH: "组合摘要",
		LangJA: "鍵の組み合わせ",
	},
	"col.algorithm": {
		LangEN: "Algorithm",
		LangZH: "算法",
		LangJA: "アルゴリズム",
	},
	"col.status": {
		LangEN: "Status",
		LangZH: "状态",
		LangJA: "状態",
	},
	"badge.secret": {
		LangEN: "Secret",
		LangZH: "私钥",
		LangJA: "秘密鍵",
	},
	"badge.public": {
		LangEN: "Public",
		LangZH: "公钥",
		LangJA: "公開鍵",
	},
	"badge.secret_public": {
		LangEN: "Secret+Public",
		LangZH: "私钥+公钥",
		LangJA: "秘密鍵+公開鍵",
	},
	"badge.valid": {
		LangEN: "Valid",
		LangZH: "有效",
		LangJA: "有効",
	},
	"badge.expired": {
		LangEN: "Expired",
		LangZH: "已过期",
		LangJA: "期限切れ",
	},
	"badge.revoked": {
		LangEN: "Revoked",
		LangZH: "已吊销",
		LangJA: "失効",
	},
	"badge.certify": {
		LangEN: "Certify",
		LangZH: "认证",
		LangJA: "証明",
	},
	"badge.sign": {
		LangEN: "Sign",
		LangZH: "签名",
		LangJA: "署名",
	},
	"badge.encrypt": {
		LangEN: "Encrypt",
		LangZH: "加密",
		LangJA: "暗号化",
	},
	"label.expires": {
		LangEN: "Expires",
		LangZH: "过期",
		LangJA: "有効期限",
	},
	"label.created": {
		LangEN: "Created",
		LangZH: "创建",
		LangJA: "作成",
	},
	"label.never": {
		LangEN: "Never",
		LangZH: "永不",
		LangJA: "無期限",
	},
	"label.key_id": {
		LangEN: "Key ID",
		LangZH: "密钥 ID",
		LangJA: "鍵 ID",
	},
	"label.fingerprint": {
		LangEN: "Fingerprint",
		LangZH: "指纹",
		LangJA: "フィンガープリント",
	},
	"label.subkeys": {
		LangEN: "Subkeys",
		LangZH: "子密钥",
		LangJA: "副鍵",
	},
	"label.raw_json": {
		LangEN: "Raw Key JSON",
		LangZH: "原始密钥 JSON",
		LangJA: "鍵 JSON",
	},
	"label.name": {
		LangEN: "Name",
		LangZH: "名称",
		LangJA: "名前",
	},
	"label.email": {
		LangEN: "Email",
		LangZH: "邮箱",
		LangJA: "メール",
	},
	"label.confirm_pass": {
		LangEN: "Confirm Passphrase",
		LangZH: "确认口令",
		LangJA: "パスフレーズの確認",
	},
	"label.expiration": {
		LangEN: "Expiration",
		LangZH: "有效期",
		LangJA: "有効期限",
	},
	"label.advanced": {
		LangEN: "Advanced algorithms",
		LangZH: "高级算法选项",
		LangJA: "高度なアルゴリズム",
	},
	"label.none": {
		LangEN: "None",
		LangZH: "无",
		LangJA: "なし",
	},
	"placeholder.unlock_pass": {
		LangEN: "Passphrase to unlock secret keys",
		LangZH: "用于解锁私钥的口令",
		LangJA: "秘密鍵を解除するパスフレーズ",
	},
	"placeholder.decrypt_message": {
		LangEN: "Message password",
		LangZH: "消息密码",
		LangJA: "メッセージのパスワード",
	},
	"placeholder.search": {
		LangEN: "Search UID, Key ID, fingerprint, algorithm",
		LangZH: "搜索 UID、密钥 ID、指纹、算法",
		LangJA: "UID・鍵 ID・指紋・アルゴリズムを検索",
	},
	"placeholder.import_text": {
		LangEN: "Paste an armored public or secret key",
		LangZH: "粘贴装甲公钥或私钥",
		LangJA: "装甲公開鍵または秘密鍵を貼り付け",
	},
	"placeholder.name": {
		LangEN: "Name",
		LangZH: "名称",
		LangJA: "名前",
	},
	"placeholder.email": {
		LangEN: "name@example.com",
		LangZH: "name@example.com",
		LangJA: "name@example.com",
	},
	"placeholder.new_pass": {
		LangEN: "Leave blank for no passphrase",
		LangZH: "留空即不设口令",
		LangJA: "空欄ならパスフレーズなし",
	},
	"placeholder.confirm_pass": {
		LangEN: "Confirm passphrase, or leave both blank",
		LangZH: "再次输入口令，两项都留空则不设口令",
		LangJA: "パスフレーズを再入力。両方空欄ならパスフレーズなし",
	},
	"exp.never": {
		LangEN: "Never",
		LangZH: "永不",
		LangJA: "無期限",
	},
	"exp.1y": {
		LangEN: "1 Year",
		LangZH: "1 年",
		LangJA: "1 年",
	},
	"exp.2y": {
		LangEN: "2 Years",
		LangZH: "2 年",
		LangJA: "2 年",
	},
	"exp.5y": {
		LangEN: "5 Years",
		LangZH: "5 年",
		LangJA: "5 年",
	},
	"err.name_or_email": {
		LangEN: "Enter a name or an email.",
		LangZH: "请至少填写名称或邮箱。",
		LangJA: "名前またはメールを入力してください。",
	},
	"err.pass_empty": {
		LangEN: "Passphrase is required.",
		LangZH: "口令不能为空。",
		LangJA: "パスフレーズは必須です。",
	},
	"err.pass_mismatch": {
		LangEN: "Passphrase and confirmation do not match.",
		LangZH: "两次输入的口令不一致。",
		LangJA: "パスフレーズが一致しません。",
	},
	"err.import_empty": {
		LangEN: "Nothing to import.",
		LangZH: "没有可导入的内容。",
		LangJA: "インポートする内容がありません。",
	},
	"err.import_none": {
		LangEN: "No key file was imported: %s",
		LangZH: "没有导入任何密钥文件：%s",
		LangJA: "鍵ファイルはインポートされませんでした：%s",
	},
	"err.import_aborted": {
		LangEN: "Could not merge %s, so this batch was not saved.",
		LangZH: "无法并入 %s，这一批没有保存。",
		LangJA: "%s を合流できなかったため、この一括は保存されていません。",
	},
	"err.import_workspace": {
		LangEN: "The keyring folder changed. Nothing was imported.",
		LangZH: "钥匙圈文件夹已更换，没有导入。",
		LangJA: "鍵リングのフォルダが変わったため、インポートしませんでした。",
	},
	"note.import_partial": {
		LangEN: "Imported %d key file(s). Skipped: %s",
		LangZH: "已导入 %d 个密钥文件。已跳过：%s",
		LangJA: "%d 件の鍵ファイルをインポートしました。スキップ：%s",
	},
	"empty.keys": {
		LangEN: "No keys in this folder. Choose a folder or create a key.",
		LangZH: "此文件夹没有密钥。请选择文件夹或新建密钥。",
		LangJA: "このフォルダに鍵はありません。フォルダを選ぶか鍵を作成してください。",
	},
	"empty.search": {
		LangEN: "No keys match this search.",
		LangZH: "没有符合搜索的密钥。",
		LangJA: "検索に一致する鍵はありません。",
	},
	"empty.select": {
		LangEN: "Select a key to inspect it.",
		LangZH: "选择一把密钥以查看详情。",
		LangJA: "鍵を選ぶと詳細を表示します。",
	},
	"empty.subkeys": {
		LangEN: "No subkeys.",
		LangZH: "没有子密钥。",
		LangJA: "副鍵はありません。",
	},
	"dlg.choose_folder": {
		LangEN: "Choose keyring folder",
		LangZH: "选择钥匙圈文件夹",
		LangJA: "鍵リングのフォルダを選択",
	},
	"dlg.import_file": {
		LangEN: "Import key file",
		LangZH: "导入密钥文件",
		LangJA: "鍵ファイルをインポート",
	},
	"dlg.export_public": {
		LangEN: "Export public key",
		LangZH: "导出公钥",
		LangJA: "公開鍵を書き出す",
	},
	"dlg.export_secret": {
		LangEN: "Export secret key",
		LangZH: "导出私钥",
		LangJA: "秘密鍵を書き出す",
	},
	"dlg.export_revocation": {
		LangEN: "Save revocation certificate",
		LangZH: "保存吊销证书",
		LangJA: "失効証明書を保存",
	},
	"dlg.delete_title": {
		LangEN: "Delete key",
		LangZH: "删除密钥",
		LangJA: "鍵を削除",
	},
	"dlg.delete_public": {
		LangEN: "This deletes the public key.",
		LangZH: "这将删除公钥。",
		LangJA: "公開鍵を削除します。",
	},
	"dlg.delete_secret": {
		LangEN: "This deletes the public key and the secret key.",
		LangZH: "这将同时删除公钥和私钥。",
		LangJA: "公開鍵と秘密鍵を削除します。",
	},
	"dlg.quit_title": {
		LangEN: "Quit RnpArmor?",
		LangZH: "退出 RnpArmor？",
		LangJA: "RnpArmor を終了しますか？",
	},
	"dlg.quit_msg": {
		LangEN: "Are you sure you want to quit RnpArmor?",
		LangZH: "确定要退出 RnpArmor 吗？",
		LangJA: "RnpArmor を終了してもよろしいですか？",
	},
	"dlg.quit_busy_msg": {
		LangEN: "An operation is currently running. Are you sure you want to quit RnpArmor?",
		LangZH: "当前有操作正在执行中，确定要退出 RnpArmor 吗？",
		LangJA: "処理が実行中です。RnpArmor を終了してもよろしいですか？",
	},
	"title.new_key": {
		LangEN: "New Key",
		LangZH: "新建密钥",
		LangJA: "新しい鍵",
	},
	"title.import_text": {
		LangEN: "Import Key Text",
		LangZH: "粘贴导入密钥",
		LangJA: "鍵テキストをインポート",
	},
	"hint.secret_export": {
		LangEN: "A secret key export can unlock your mail and files. The file is saved with mode 0600.",
		LangZH: "导出私钥可能解锁你的邮件和文件。文件将以 0600 权限保存。",
		LangJA: "秘密鍵の書き出しはメールとファイルを解錠できます。ファイルは 0600 で保存します。",
	},
	"btn.add_recipient": {
		LangEN: "+ Add",
		LangZH: "+ 添加",
		LangJA: "+ 追加",
	},
	"btn.clear_recipients": {
		LangEN: "Clear",
		LangZH: "清除",
		LangJA: "クリア",
	},
	"btn.browse": {
		LangEN: "Browse...",
		LangZH: "浏览...",
		LangJA: "参照...",
	},
	"btn.save_as": {
		LangEN: "Save As...",
		LangZH: "另存为...",
		LangJA: "別名で保存...",
	},
	"signer.use_selected": {
		LangEN: "Use selected key (default)",
		LangZH: "使用当前选中密钥（默认）",
		LangJA: "選択中の鍵を使う（既定）",
	},
	"empty.recipient_keys": {
		LangEN: "No keys loaded. Open a keyring, or paste a fingerprint.",
		LangZH: "未加载密钥。请打开钥匙圈，或粘贴指纹。",
		LangJA: "鍵が読み込まれていません。鍵リングを開くか、指紋を貼り付けてください。",
	},
	"placeholder.recipients": {
		LangEN: "Comma-separated fingerprints",
		LangZH: "逗号分隔的指纹，可粘贴",
		LangJA: "カンマ区切りの指紋（貼り付け可）",
	},
	"placeholder.signer": {
		LangEN: "Fingerprint override",
		LangZH: "手动覆盖指纹",
		LangJA: "指紋を手入力で上書き",
	},
	"placeholder.symm_pass": {
		LangEN: "Symmetric passphrase",
		LangZH: "对称口令",
		LangJA: "共通鍵のパスフレーズ",
	},
	"placeholder.enc_password2": {
		LangEN: "Re-enter the encryption password",
		LangZH: "再次输入加密密码",
		LangJA: "暗号化パスワードを再入力",
	},
	"dlg.browse_source": {
		LangEN: "Choose source file",
		LangZH: "选择源文件",
		LangJA: "入力ファイルを選択",
	},
	"dlg.save_destination": {
		LangEN: "Save destination as",
		LangZH: "目标文件另存为",
		LangJA: "出力先を別名で保存",
	},
	"dlg.browse_signature": {
		LangEN: "Choose signature file",
		LangZH: "选择签名文件",
		LangJA: "署名ファイルを選択",
	},
	"dlg.save_signature": {
		LangEN: "Save signature as",
		LangZH: "签名文件另存为",
		LangJA: "署名を別名で保存",
	},
	"dlg.browse_packet": {
		LangEN: "Open OpenPGP message",
		LangZH: "打开 OpenPGP 文件",
		LangJA: "OpenPGP ファイルを開く",
	},
	"filter.openpgp": {
		LangEN: "OpenPGP",
		LangZH: "OpenPGP",
		LangJA: "OpenPGP",
	},
	"filter.all_files": {
		LangEN: "All files",
		LangZH: "所有文件",
		LangJA: "すべてのファイル",
	},
	"label.alg_preset": {
		LangEN: "Algorithm preset",
		LangZH: "算法预设",
		LangJA: "アルゴリズムのプリセット",
	},
	"label.enc_subkey": {
		LangEN: "Encryption Subkey",
		LangZH: "加密子密钥",
		LangJA: "暗号化副鍵",
	},
	"preset.modern": {
		LangEN: "Modern (Ed25519 + Curve25519)",
		LangZH: "现代推荐（Ed25519 + Curve25519）",
		LangJA: "現代的（Ed25519 + Curve25519）",
	},
	"preset.rsa4096": {
		LangEN: "RSA 4096 + RSA 4096",
		LangZH: "RSA 4096 + RSA 4096",
		LangJA: "RSA 4096 + RSA 4096",
	},
	"preset.rsa3072": {
		LangEN: "RSA 3072 + RSA 3072",
		LangZH: "RSA 3072 + RSA 3072",
		LangJA: "RSA 3072 + RSA 3072",
	},
	"preset.nist_p256": {
		LangEN: "NIST P-256",
		LangZH: "NIST P-256（合规）",
		LangJA: "NIST P-256（準拠）",
	},
	"preset.custom": {
		LangEN: "Custom",
		LangZH: "自定义",
		LangJA: "カスタム",
	},
	"preset.modern.desc": {
		LangEN: "Recommended: Ed25519 with Curve25519. Short keys, fast, and widely supported.",
		LangZH: "推荐：Ed25519 配 Curve25519。主密钥短、速度快，现代客户端通用。",
		LangJA: "推奨：Ed25519 と Curve25519。主鍵は短く高速で、新しいクライアントで広く使えます。",
	},
	"preset.rsa4096.desc": {
		LangEN: "Highest compatibility: RSA 4096 for both the primary key and the encryption subkey.",
		LangZH: "最高兼容：主密钥与加密子密钥均为 RSA 4096。",
		LangJA: "高い互換性：主鍵と暗号化副鍵のどちらも RSA 4096。",
	},
	"preset.rsa3072.desc": {
		LangEN: "Balanced compatibility: RSA 3072 for both the primary key and the encryption subkey.",
		LangZH: "兼容与体积均衡：主密钥与加密子密钥均为 RSA 3072。",
		LangJA: "互換とサイズの均衡：主鍵と暗号化副鍵のどちらも RSA 3072。",
	},
	"preset.nist_p256.desc": {
		LangEN: "NIST profile: ECDSA P-256 for the primary key and ECDH P-256 for the encryption subkey.",
		LangZH: "NIST 合规：主密钥为 ECDSA P-256，加密子密钥为 ECDH P-256。",
		LangJA: "NIST 準拠：主鍵は ECDSA P-256、暗号化副鍵は ECDH P-256。",
	},
	"preset.custom.desc": {
		LangEN: "Custom: choose the primary key and encryption subkey algorithms yourself.",
		LangZH: "自定义：自行选择主密钥与加密子密钥算法。",
		LangJA: "カスタム：主鍵と暗号化副鍵のアルゴリズムを自分で選びます。",
	},
	"tip.preset.roles": {
		LangEN: "The primary key certifies and signs. The subkey encrypts. Pick a preset, or customize each one.",
		LangZH: "主密钥负责认证和签名，子密钥负责加密。可选预设，也可分别自定义。",
		LangJA: "主鍵は認証と署名、副鍵は暗号化を担当します。プリセットか個別の指定を選べます。",
	},
	"tip.primary.eddsa": {
		LangEN: "Recommended: short keys, fast, and supported by modern clients.",
		LangZH: "推荐：密钥短、速度快、现代客户端通用。",
		LangJA: "推奨：鍵は短く高速で、新しいクライアントで使えます。",
	},
	"tip.primary.rsa": {
		LangEN: "High compatibility: for older PGP clients or enterprise gateways.",
		LangZH: "高兼容：适合旧版 PGP 客户端或企业网关。",
		LangJA: "高い互換性：古い PGP クライアントや企業ゲートウェイ向け。",
	},
	"tip.primary.ecdsa": {
		LangEN: "NIST elliptic curves, for environments that require them.",
		LangZH: "NIST 标准椭圆曲线，适合合规场景。",
		LangJA: "NIST 標準の楕円曲線。準拠が必要な場面向け。",
	},
	"tip.primary.dsa": {
		LangEN: "A legacy algorithm. Not recommended for new keys.",
		LangZH: "历史兼容算法，不建议用于新密钥。",
		LangJA: "過去の互換用アルゴリズム。新しい鍵には非推奨。",
	},
	"tip.primary.role": {
		LangEN: "Primary key: certifies and signs. The curve or size follows the algorithm.",
		LangZH: "主密钥负责认证和签名。曲线或位数随算法变化。",
		LangJA: "主鍵は認証と署名を担当します。曲線またはビット長はアルゴリズムに従います。",
	},
	"tip.subkey.ecdh": {
		LangEN: "Recommended: Curve25519 is the modern encryption partner for Ed25519.",
		LangZH: "推荐：Curve25519 是 Ed25519 的现代加密搭档。",
		LangJA: "推奨：Curve25519 は Ed25519 の現代的な暗号化の相手です。",
	},
	"tip.subkey.rsa": {
		LangEN: "Compatible with older tools.",
		LangZH: "兼容旧版工具。",
		LangJA: "古いツールとの互換性があります。",
	},
	"tip.subkey.elgamal": {
		LangEN: "A legacy algorithm. Large, and not recommended for new keys.",
		LangZH: "历史遗留算法，体积大，不建议用于新密钥。",
		LangJA: "過去のアルゴリズム。サイズが大きく、新しい鍵には非推奨。",
	},
	"tip.subkey.role": {
		LangEN: "Encryption subkey: encrypts to you. Its curve or size follows the algorithm.",
		LangZH: "加密子密钥负责加密。曲线或位数随算法变化。",
		LangJA: "暗号化副鍵は暗号化を担当します。曲線またはビット長はアルゴリズムに従います。",
	},
	"tip.crypto.desc": {
		LangEN: "Recommended: SHA256 or SHA512, with AES256.",
		LangZH: "推荐使用 SHA256 或 SHA512，对称算法用 AES256。",
		LangJA: "推奨は SHA256 または SHA512 と AES256 です。",
	},
	"tip.crypto.role": {
		LangEN: "Hash and cipher protect the secret key and symmetric encryption. SHA256 or SHA512 with AES256 is the usual pair.",
		LangZH: "哈希与对称算法用于保护私钥和对称加密。通常搭配 SHA256 或 SHA512 与 AES256。",
		LangJA: "ハッシュと共通鍵暗号は秘密鍵と対称暗号化を守ります。通常は SHA256 または SHA512 と AES256 です。",
	},
	"table.subkey": {
		LangEN: "Subkey",
		LangZH: "子密钥",
		LangJA: "副鍵",
	},
	"table.use.encrypt": {
		LangEN: "Encrypt",
		LangZH: "加密",
		LangJA: "暗号化",
	},
	"table.use.sign": {
		LangEN: "Sign",
		LangZH: "签名",
		LangJA: "署名",
	},
	"table.use.auth": {
		LangEN: "Auth",
		LangZH: "认证",
		LangJA: "認証",
	},
	"badge.auth": {
		LangEN: "Auth",
		LangZH: "认证",
		LangJA: "認証",
	},
	"btn.add_subkey": {
		LangEN: "+ Add Subkey...",
		LangZH: "+ 添加子密钥...",
		LangJA: "+ 副鍵を追加...",
	},
	"btn.add_subkey_do": {
		LangEN: "Add Subkey",
		LangZH: "添加子密钥",
		LangJA: "副鍵を追加",
	},
	"btn.subkey_expiry": {
		LangEN: "Change Expiry...",
		LangZH: "续期 / 改有效期...",
		LangJA: "有効期限を変更...",
	},
	"btn.apply_expiry": {
		LangEN: "Apply",
		LangZH: "应用",
		LangJA: "適用",
	},
	"btn.subkey_revoke": {
		LangEN: "Revoke...",
		LangZH: "吊销...",
		LangJA: "失効...",
	},
	"btn.subkey_revoke_do": {
		LangEN: "Revoke Subkey",
		LangZH: "吊销子密钥",
		LangJA: "副鍵を失効",
	},
	"btn.subkey_delete": {
		LangEN: "Delete...",
		LangZH: "删除...",
		LangJA: "削除...",
	},
	"title.add_subkey": {
		LangEN: "Add Subkey",
		LangZH: "添加子密钥",
		LangJA: "副鍵を追加",
	},
	"title.subkey_expiry": {
		LangEN: "Change Subkey Expiry",
		LangZH: "修改子密钥有效期",
		LangJA: "副鍵の有効期限を変更",
	},
	"title.subkey_revoke": {
		LangEN: "Revoke Subkey",
		LangZH: "吊销子密钥",
		LangJA: "副鍵を失効",
	},
	"label.subkey_usage": {
		LangEN: "Usage",
		LangZH: "用途",
		LangJA: "用途",
	},
	"label.subkey_alg": {
		LangEN: "Algorithm",
		LangZH: "算法",
		LangJA: "アルゴリズム",
	},
	"label.session_pass": {
		LangEN: "Session passphrase",
		LangZH: "会话口令",
		LangJA: "セッションのパスフレーズ",
	},
	"label.revoke_code": {
		LangEN: "Reason",
		LangZH: "吊销原因",
		LangJA: "失効理由",
	},
	"label.revoke_reason": {
		LangEN: "Note",
		LangZH: "说明",
		LangJA: "メモ",
	},
	"usage.encrypt": {
		LangEN: "Encrypt (recommended)",
		LangZH: "加密（推荐）",
		LangJA: "暗号化（推奨）",
	},
	"usage.sign": {
		LangEN: "Sign",
		LangZH: "签名",
		LangJA: "署名",
	},
	"usage.auth": {
		LangEN: "Authenticate (Auth)",
		LangZH: "认证（Auth）",
		LangJA: "認証（Auth）",
	},
	"usage.encrypt.desc": {
		LangEN: "An encryption subkey may use ECDH, RSA, or ElGamal. It cannot use EdDSA.",
		LangZH: "加密子密钥只能使用 ECDH、RSA 或 ELGAMAL，不能使用 EDDSA。",
		LangJA: "暗号化副鍵は ECDH、RSA、ELGAMAL のみです。EDDSA は使えません。",
	},
	"usage.sign.desc": {
		LangEN: "A signing subkey may use EdDSA, RSA, or ECDSA. It cannot use ECDH.",
		LangZH: "签名子密钥只能使用 EDDSA、RSA 或 ECDSA，不能使用 ECDH。",
		LangJA: "署名副鍵は EDDSA、RSA、ECDSA のみです。ECDH は使えません。",
	},
	"usage.auth.desc": {
		LangEN: "An authentication subkey may use EdDSA, RSA, or ECDSA. It cannot use ECDH.",
		LangZH: "认证子密钥只能使用 EDDSA、RSA 或 ECDSA，不能使用 ECDH。",
		LangJA: "認証副鍵は EDDSA、RSA、ECDSA のみです。ECDH は使えません。",
	},
	"tip.addsub.ecdh": {
		LangEN: "Recommended for encryption: Curve25519.",
		LangZH: "加密推荐 Curve25519。",
		LangJA: "暗号化の推奨は Curve25519 です。",
	},
	"tip.addsub.eddsa": {
		LangEN: "Recommended for signing and authentication: Ed25519.",
		LangZH: "签名和认证推荐 Ed25519。",
		LangJA: "署名と認証の推奨は Ed25519 です。",
	},
	"tip.addsub.rsa": {
		LangEN: "RSA works for encryption, signing, and authentication. 4096 bits is the usual size.",
		LangZH: "RSA 可用于加密、签名和认证。常用 4096 位。",
		LangJA: "RSA は暗号化、署名、認証に使えます。通常は 4096 ビットです。",
	},
	"tip.addsub.ecdsa": {
		LangEN: "ECDSA is for signing and authentication, not for encryption.",
		LangZH: "ECDSA 用于签名和认证，不能用于加密子密钥。",
		LangJA: "ECDSA は署名と認証用で、暗号化には使いません。",
	},
	"tip.addsub.elgamal": {
		LangEN: "ElGamal is a legacy encryption algorithm. Not recommended for new subkeys.",
		LangZH: "ELGAMAL 是历史加密算法，不建议用于新的子密钥。",
		LangJA: "ELGAMAL は過去の暗号化アルゴリズムです。新しい副鍵には非推奨。",
	},
	"tip.addsub.expiry": {
		LangEN: "Never, or a number of years from now. Stored seconds are counted from the moment this subkey was created.",
		LangZH: "可选永不过期，或自现在起若干年。写入的是自该子密钥创建时刻起的秒数。",
		LangJA: "無期限、または今から数年。保存される値は副鍵の作成時刻からの秒数です。",
	},
	"placeholder.pass_reuse": {
		LangEN: "Leave blank to reuse the current session passphrase",
		LangZH: "留空则沿用当前会话口令",
		LangJA: "空欄なら現在のセッションのパスフレーズを使います",
	},
	"placeholder.pass_required": {
		LangEN: "Required to unlock the primary secret key and protect the new subkey",
		LangZH: "必填，用于解锁主密钥私钥并保护新子密钥",
		LangJA: "必須。主鍵の秘密鍵を解錠し、新しい副鍵を保護します",
	},
	"placeholder.pass_optional_unprotected": {
		LangEN: "Optional. Leave blank to skip passphrase protection",
		LangZH: "可选。留空则不使用口令保护",
		LangJA: "任意。空欄ならパスフレーズによる保護を行いません",
	},
	"placeholder.cert_pass_required": {
		LangEN: "Required to unlock the signing key",
		LangZH: "必填，用于解锁签名钥匙",
		LangJA: "必須。署名鍵を解錠します",
	},
	"desc.pass_unprotected": {
		LangEN: "Both fields are empty. An unprotected secret key will be generated and stored unencrypted.",
		LangZH: "两项均为空。将生成无口令保护的私钥，并以未加密形式保存。",
		LangJA: "両方とも空欄です。パスフレーズなしの秘密鍵を生成し、暗号化せずに保存します。",
	},
	"desc.pass_protected": {
		LangEN: "The secret key will be encrypted with this passphrase.",
		LangZH: "将使用该口令加密保护私钥。",
		LangJA: "このパスフレーズで秘密鍵を暗号化して保護します。",
	},
	"tip.show_passphrase": {
		LangEN: "Show passphrase",
		LangZH: "显示口令",
		LangJA: "パスフレーズを表示",
	},
	"tip.hide_passphrase": {
		LangEN: "Hide passphrase",
		LangZH: "隐藏口令",
		LangJA: "パスフレーズを隠す",
	},
	"badge.unprotected": {
		LangEN: "No Passphrase",
		LangZH: "无口令保护",
		LangJA: "パスフレーズなし",
	},
	"exp.never_sub": {
		LangEN: "Never expires",
		LangZH: "永不过期",
		LangJA: "無期限",
	},
	"exp.plus1": {
		LangEN: "1 year from now",
		LangZH: "自现在起 1 年",
		LangJA: "今から 1 年",
	},
	"exp.plus2": {
		LangEN: "2 years from now",
		LangZH: "自现在起 2 年",
		LangJA: "今から 2 年",
	},
	"exp.plus5": {
		LangEN: "5 years from now",
		LangZH: "自现在起 5 年",
		LangJA: "今から 5 年",
	},
	"reason.retired": {
		LangEN: "Retired",
		LangZH: "停止使用",
		LangJA: "使用停止",
	},
	"reason.superseded": {
		LangEN: "Superseded",
		LangZH: "已被替代",
		LangJA: "後継鍵に更新",
	},
	"reason.compromised": {
		LangEN: "Compromised",
		LangZH: "已泄露",
		LangJA: "漏えい",
	},
	"reason.no": {
		LangEN: "No reason",
		LangZH: "未说明原因",
		LangJA: "理由なし",
	},
	"hint.revoke_subkey": {
		LangEN: "Revoking this subkey cannot be undone. The primary key stays valid.",
		LangZH: "吊销该子密钥不可撤销，不影响主密钥。",
		LangJA: "この副鍵の失効は取り消せません。主鍵はそのまま有効です。",
	},
	"hint.expiry_subkey": {
		LangEN: "This changes when the subkey expires. It does not change the primary key.",
		LangZH: "只修改该子密钥的有效期，不改变主密钥。",
		LangJA: "この副鍵の有効期限だけを変えます。主鍵は変わりません。",
	},
	"hint.delete_subkey": {
		LangEN: "Deleting a subkey cannot be undone and may make older messages undecryptable.",
		LangZH: "删除子密钥不可恢复，可能导致对应的历史密文无法解密。",
		LangJA: "副鍵の削除は元に戻せません。過去の暗号文を復号できなくなることがあります。",
	},
	"dlg.revoke_subkey_title": {
		LangEN: "Revoke subkey",
		LangZH: "吊销子密钥",
		LangJA: "副鍵を失効",
	},
	"dlg.revoke_subkey": {
		LangEN: "This revocation cannot be undone. The primary key is not revoked.",
		LangZH: "吊销不可撤销，且不会吊销主密钥。",
		LangJA: "失効は取り消せません。主鍵は失効しません。",
	},
	"dlg.delete_subkey_title": {
		LangEN: "Delete subkey",
		LangZH: "删除子密钥",
		LangJA: "副鍵を削除",
	},
	"dlg.delete_subkey": {
		LangEN: "This permanently deletes this subkey and may make older ciphertext impossible to decrypt. The primary key is kept.",
		LangZH: "这将永久删除该子密钥，可能导致对应的历史密文无法解密。主密钥会保留。",
		LangJA: "この副鍵を完全に削除します。過去の暗号文を復号できなくなることがあります。主鍵は残します。",
	},
	"err.subkey_alg": {
		LangEN: "That algorithm is not allowed for this subkey usage.",
		LangZH: "该算法不能用于这个子密钥用途。",
		LangJA: "この用途の副鍵にはそのアルゴリズムを使えません。",
	},
	"action.add_subkey": {
		LangEN: "Add subkey",
		LangZH: "添加子密钥",
		LangJA: "副鍵を追加",
	},
	"action.set_key_expiry": {
		LangEN: "Change expiry",
		LangZH: "修改有效期",
		LangJA: "有効期限を変更",
	},
	"action.revoke_key": {
		LangEN: "Revoke subkey",
		LangZH: "吊销子密钥",
		LangJA: "副鍵を失効",
	},
	"action.delete_subkey": {
		LangEN: "Delete subkey",
		LangZH: "删除子密钥",
		LangJA: "副鍵を削除",
	},
	"status.key_count_one": {
		LangEN: "1 key",
		LangZH: "1 把密钥",
		LangJA: "1 件の鍵",
	},
	"status.key_count_many": {
		LangEN: "%d keys",
		LangZH: "%d 把密钥",
		LangJA: "%d 件の鍵",
	},
	"tip.copy_lib_path": {
		LangEN: "Click to copy the path",
		LangZH: "点击复制路径",
		LangJA: "クリックしてパスをコピー",
	},
	"toast.done": {
		LangEN: "Done",
		LangZH: "已完成",
		LangJA: "完了",
	},
	"toast.path_copied": {
		LangEN: "Library path copied",
		LangZH: "已复制库路径",
		LangJA: "ライブラリのパスをコピーしました",
	},
	"toast.fingerprint_copied": {
		LangEN: "Fingerprint copied",
		LangZH: "指纹已复制",
		LangJA: "フィンガープリントをコピーしました",
	},
	"toast.text_signed": {
		LangEN: "Text signed",
		LangZH: "文本已签名",
		LangJA: "テキストを署名しました",
	},
	"toast.text_encrypted": {
		LangEN: "Text encrypted",
		LangZH: "文本已加密",
		LangJA: "テキストを暗号化しました",
	},
	"btn.ok": {
		LangEN: "OK",
		LangZH: "确定",
		LangJA: "OK",
	},
	"alert.error": {
		LangEN: "Something went wrong",
		LangZH: "操作失败",
		LangJA: "操作に失敗しました",
	},
	"alert.redacted": {
		LangEN: "The details were hidden because they may contain key material.",
		LangZH: "详情已隐藏，因为其中可能包含密钥材料。",
		LangJA: "鍵の内容が含まれる可能性があるため、詳細は表示しません。",
	},
	"op.encrypt": {LangEN: "Encrypt", LangZH: "加密", LangJA: "暗号化"},
	"op.decrypt": {LangEN: "Decrypt", LangZH: "解密", LangJA: "復号"},
	"op.sign":    {LangEN: "Sign", LangZH: "签名", LangJA: "署名"},
	"op.verify":  {LangEN: "Verify", LangZH: "验签", LangJA: "検証"},
	"btn.paste":  {LangEN: "Paste", LangZH: "粘贴", LangJA: "貼り付け"},
	"btn.clear":  {LangEN: "Clear", LangZH: "清空", LangJA: "クリア"},
	"btn.copy_result": {
		LangEN: "Copy result",
		LangZH: "复制结果",
		LangJA: "結果をコピー",
	},
	"btn.copy_report": {
		LangEN: "Copy report",
		LangZH: "复制报告",
		LangJA: "報告をコピー",
	},
	"btn.send_decrypt": {
		LangEN: "Send to decrypt test",
		LangZH: "送去解密测试",
		LangJA: "復号テストへ送る",
	},
	"btn.send_verify": {
		LangEN: "Send to verify test",
		LangZH: "送去验签测试",
		LangJA: "検証テストへ送る",
	},
	"btn.goto_keys": {
		LangEN: "Open ① Keys",
		LangZH: "前往 ① 钥匙圈",
		LangJA: "① 鍵リングを開く",
	},
	"label.encrypt_input": {
		LangEN: "Text to encrypt",
		LangZH: "要加密的内容",
		LangJA: "暗号化する内容",
	},
	"label.decrypt_input": {
		LangEN: "PGP message to decrypt",
		LangZH: "要解密的 PGP 密文",
		LangJA: "復号する PGP 暗号文",
	},
	"label.sign_input": {
		LangEN: "Text to sign",
		LangZH: "要签名的文字",
		LangJA: "署名する文章",
	},
	"label.verify_input": {
		LangEN: "Text or signed PGP block",
		LangZH: "待验证文本或已签名 PGP 块",
		LangJA: "検証する文章または署名済み PGP",
	},
	"label.detached_sig": {
		LangEN: "Detached signature",
		LangZH: "分离签名块",
		LangJA: "分離署名",
	},
	"label.encrypt_mode": {
		LangEN: "Encryption method",
		LangZH: "加密方式",
		LangJA: "暗号化方式",
	},
	"label.enc_password": {
		LangEN: "Encryption password",
		LangZH: "加密密码",
		LangJA: "暗号化パスワード",
	},
	"label.enc_password2": {
		LangEN: "Confirm encryption password",
		LangZH: "确认加密密码",
		LangJA: "暗号化パスワードの確認",
	},
	"label.decrypt_pass": {
		LangEN: "Decrypt password or key passphrase (optional)",
		LangZH: "解密密码 / 私钥口令（可选）",
		LangJA: "復号パスワード / 秘密鍵のパスフレーズ（任意）",
	},
	"label.sign_pass": {
		LangEN: "Key passphrase (optional)",
		LangZH: "私钥口令（可选）",
		LangJA: "秘密鍵のパスフレーズ（任意）",
	},
	"label.result": {
		LangEN: "Result",
		LangZH: "结果",
		LangJA: "結果",
	},
	"label.decrypt_result": {
		LangEN: "Decrypted text",
		LangZH: "解密结果（明文）",
		LangJA: "復号結果（平文）",
	},
	"label.sign_result": {
		LangEN: "Signature",
		LangZH: "签名结果",
		LangJA: "署名結果",
	},
	"label.verify_result": {
		LangEN: "Verification",
		LangZH: "验签结果",
		LangJA: "検証結果",
	},
	"label.studio_advanced": {
		LangEN: "Advanced",
		LangZH: "高级选项",
		LangJA: "詳細オプション",
	},
	"label.cipher": {
		LangEN: "Cipher",
		LangZH: "加密算法",
		LangJA: "暗号方式",
	},
	"label.compression": {
		LangEN: "Compression",
		LangZH: "压缩",
		LangJA: "圧縮",
	},
	"label.file_summary": {
		LangEN: "Task summary",
		LangZH: "任务摘要",
		LangJA: "作業の概要",
	},
	"mode.password": {
		LangEN: "Encrypt with a password",
		LangZH: "用密码加密",
		LangJA: "パスワードで暗号化",
	},
	"mode.pubkey": {
		LangEN: "Encrypt to a public key",
		LangZH: "用对方公钥加密",
		LangJA: "相手の公開鍵で暗号化",
	},
	"hint.mode_password": {
		LangEN: "Only someone who knows this password can decrypt.",
		LangZH: "只有知道该密码的人可以解密。",
		LangJA: "このパスワードを知る人だけが復号できます。",
	},
	"hint.mode_pubkey": {
		LangEN: "Only the holder of a chosen public key can decrypt.",
		LangZH: "只有所选公钥的持有者可以解密。",
		LangJA: "選んだ公開鍵の持ち主だけが復号できます。",
	},
	"hint.hybrid_on": {
		LangEN: "Either the public key or the password can decrypt. This is not a double lock.",
		LangZH: "任一方式皆可解密，并非双重加锁。",
		LangJA: "公開鍵かパスワードのどちらかで復号できます。二重の鍵ではありません。",
	},
	"hint.decrypt_pass": {
		LangEN: "Used for this operation. Leave blank to be asked when the secret key has a passphrase. An unprotected key is not asked.",
		LangZH: "只用于这一次。留空时，若私钥有口令会再问一次。没设口令的私钥不问。",
		LangJA: "この操作だけに使います。空欄で、秘密鍵にパスフレーズがあるときは改めて尋ねます。パスフレーズのない鍵は尋ねません。",
	},
	"label.openpgp_input": {
		LangEN: "OpenPGP input",
		LangZH: "OpenPGP 输入",
		LangJA: "PGP 入力",
	},
	"label.decrypt_with": {LangEN: "Decrypt with", LangZH: "解密方式", LangJA: "復号方法"},
	"label.decrypt_auto": {
		LangEN: "Automatic · current workspace",
		LangZH: "自动匹配当前工作区",
		LangJA: "現在のワークスペースで自動照合",
	},
	"label.decrypt_specify": {LangEN: "Specify a private key", LangZH: "指定私钥", LangJA: "秘密鍵を指定"},
	"mode.decrypt_private":  {LangEN: "Private key", LangZH: "私钥", LangJA: "秘密鍵"},
	"mode.decrypt_message":  {LangEN: "Message password", LangZH: "消息密码", LangJA: "メッセージのパスワード"},
	"label.decrypt_message": {LangEN: "Message password", LangZH: "消息密码", LangJA: "メッセージのパスワード"},
	"hint.decrypt_message": {
		LangEN: "Used only for this operation. It is cleared when the operation ends.",
		LangZH: "仅用于本次操作，结束后会清除。",
		LangJA: "この操作にだけ使い、終了後に消去します。",
	},
	"label.decrypt_key_pass": {LangEN: "Private-key passphrase", LangZH: "私钥口令", LangJA: "秘密鍵のパスフレーズ"},
	"label.unlock_sub":       {LangEN: "Encrypted subkey to unlock", LangZH: "要解锁的加密子钥", LangJA: "解除する暗号化副鍵"},
	"label.decrypt_sub":      {LangEN: "Encryption subkey", LangZH: "加密子钥", LangJA: "暗号化副鍵"},
	"label.extracted":        {LangEN: "Extracted text", LangZH: "提取的原文", LangJA: "取り出した原文"},
	"btn.choose_key":         {LangEN: "Choose a private key…", LangZH: "选择私钥…", LangJA: "秘密鍵を選択…"},
	"btn.choose_match":       {LangEN: "Choose a matching private key…", LangZH: "选择匹配的私钥…", LangJA: "一致する秘密鍵を選択…"},
	"btn.change_key":         {LangEN: "Change private key…", LangZH: "更换私钥…", LangJA: "秘密鍵を変更…"},
	"btn.goto_verify":        {LangEN: "Go to Verify", LangZH: "前往验签", LangJA: "検証へ移動"},
	"btn.extract_original":   {LangEN: "Extract original", LangZH: "提取原文", LangJA: "原文を取り出す"},
	"btn.choose_subkey":      {LangEN: "Choose a subkey to unlock…", LangZH: "选择要解锁的子钥…", LangJA: "ロックを解除する副鍵を選択…"},
	"btn.unlock_subkey":      {LangEN: "Unlock this subkey", LangZH: "解锁这把子钥", LangJA: "この副鍵のロックを解除"},
	"note.extract_unverified": {
		LangEN: "Original text was not signature-verified",
		LangZH: "原文未经签名验证",
		LangJA: "原文は署名検証されていません",
	},
	"note.subkey_candidates": {
		LangEN: "The recipient is hidden. These are only possible encryption subkeys. Nothing is decrypted until you confirm.",
		LangZH: "收件人已隐藏。这些只是可能的加密子钥。确认之前不会解密。",
		LangJA: "受信者は隠されています。これらは候補の暗号化副鍵にすぎません。確認するまで復号しません。",
	},
	"label.needs_passphrase": {LangEN: "Needs a passphrase", LangZH: "需要口令", LangJA: "パスフレーズが必要"},
	"btn.confirm":            {LangEN: "Confirm", LangZH: "确认", LangJA: "確認"},
	"note.decrypt_empty":     {LangEN: "No OpenPGP input yet.", LangZH: "还没有 OpenPGP 输入。", LangJA: "OpenPGP 入力はまだありません。"},
	"note.type_unknown": {
		LangEN: "Could not determine the OpenPGP type.",
		LangZH: "无法确定 OpenPGP 类型。",
		LangJA: "OpenPGP の種類を判定できませんでした。",
	},
	"note.signed_text": {LangEN: "Signed text · unencrypted", LangZH: "已签名文本 · 未加密", LangJA: "署名済みテキスト・暗号化なし"},
	"note.signed_file": {LangEN: "Signed file · unencrypted", LangZH: "已签名文件 · 未加密", LangJA: "署名済みファイル・暗号化なし"},
	"note.detached":    {LangEN: "Detached signature", LangZH: "分离签名", LangJA: "分離署名"},
	"note.detached_text": {
		LangEN: "This signature has no original text. Add the original in Verify.",
		LangZH: "此签名不含原文。请到「验签」提供配对原文。",
		LangJA: "この署名に原文は含まれません。「検証」で原文を入力してください。",
	},
	"note.detached_file": {
		LangEN: "This signature has no original file. Choose the original in Verify.",
		LangZH: "此签名不含原文件。请在「验签」中选择原文件。",
		LangJA: "分離署名には原本がありません。「検証」で元のファイルを選んでください。",
	},
	"note.decrypt_hidden": {
		LangEN: "Recipients are hidden. Specify a private key.",
		LangZH: "收件人已隐藏。请指定私钥。",
		LangJA: "受信者は隠されています。秘密鍵を指定してください。",
	},
	"note.decrypt_nomatch": {
		LangEN: "No matching private key in this workspace.",
		LangZH: "当前工作区没有匹配的私钥。",
		LangJA: "現在のワークスペースに一致する秘密鍵がありません。",
	},
	"note.decrypt_match_count": {
		LangEN: "{n} matching private keys in this workspace.",
		LangZH: "当前工作区有 {n} 把匹配的私钥。",
		LangJA: "現在のワークスペースに一致する秘密鍵が {n} 件あります。",
	},
	"note.decrypt_mismatch": {
		LangEN: "This key does not match the recipients. Choose another key or return to automatic matching.",
		LangZH: "这把私钥与收件人不匹配。请重选或恢复自动匹配。",
		LangJA: "この秘密鍵は受信者と一致しません。別の鍵を選ぶか、自動照合に戻してください。",
	},
	"note.decrypt_undetermined": {
		LangEN: "Decryption failed, and the failure is not a proven passphrase error. Choose again in this same method.",
		LangZH: "解密失败，且不能据此判定口令错误。请仍用当前方式重选。",
		LangJA: "復号に失敗しました。パスフレーズの誤りとは断定できません。同じ方法で選び直してください。",
	},
	"note.decrypt_pass_result": {
		LangEN: "Decrypted with the message password.",
		LangZH: "已用消息密码解密。",
		LangJA: "メッセージのパスワードで復号しました。",
	},
	"note.other_public":     {LangEN: "Public key", LangZH: "公钥", LangJA: "公開鍵"},
	"note.other_secret":     {LangEN: "Secret key", LangZH: "私钥", LangJA: "秘密鍵"},
	"note.other_literal":    {LangEN: "Literal data", LangZH: "字面数据", LangJA: "リテラルデータ"},
	"note.other_compressed": {LangEN: "Compressed data", LangZH: "压缩数据", LangJA: "圧縮データ"},
	"status.decrypt_checking": {
		LangEN: "Checking the OpenPGP type…",
		LangZH: "正在检查 OpenPGP 类型…",
		LangJA: "OpenPGP の種類を確認しています…",
	},
	"status.decrypt_canceled": {
		LangEN: "Decrypt canceled. No plaintext was published.",
		LangZH: "已取消解密。没有发布明文。",
		LangJA: "復号を取り消しました。平文は公開していません。",
	},
	"dlg.choose_key": {LangEN: "Choose a private key", LangZH: "选择私钥", LangJA: "秘密鍵を選択"},
	"dlg.choose_key_hint": {
		LangEN: "Private keys in this workspace that can decrypt.",
		LangZH: "显示当前工作区中可用于解密的私钥。",
		LangJA: "現在のワークスペースで復号に使用できる秘密鍵を表示します。",
	},
	"dlg.choose_match": {LangEN: "Choose a matching private key", LangZH: "选择匹配的私钥", LangJA: "一致する秘密鍵を選択"},
	"dlg.choose_match_hint": {
		LangEN: "Only matches for this input in the current workspace are shown.",
		LangZH: "仅显示当前工作区中与此输入匹配的私钥。",
		LangJA: "現在のワークスペースでこの入力と一致する秘密鍵のみを表示します。",
	},
	"placeholder.key_filter": {LangEN: "Name or fingerprint", LangZH: "名称或指纹", LangJA: "名前またはフィンガープリント"},
	"title.unlock_key":       {LangEN: "Unlock private key", LangZH: "解锁私钥", LangJA: "秘密鍵を解除"},
	"err.unlock_pass": {
		LangEN: "Could not unlock this key. The field was cleared; try again or cancel.",
		LangZH: "无法解开这把钥匙。字段已清空，请重试或取消。",
		LangJA: "この鍵を解除できませんでした。入力は消去されました。再試行するか取り消してください。",
	},
	"err.decrypt_message_pass": {
		LangEN: "Could not decrypt with this message password.",
		LangZH: "无法使用此消息密码解密。",
		LangJA: "このメッセージのパスワードでは復号できませんでした。",
	},
	"err.decrypt_integrity": {
		LangEN: "The message failed its integrity check. No plaintext was kept. This is not a wrong password.",
		LangZH: "消息完整性校验失败。没有保留明文。这不是密码错误。",
		LangJA: "メッセージの完全性検査に失敗しました。平文は残していません。パスワードの誤りではありません。",
	},
	"err.dest_exists": {
		LangEN: "The destination already exists. Choose a new file.",
		LangZH: "目标文件已存在。请选择新文件。",
		LangJA: "出力先のファイルは既に存在します。別のファイルを選んでください。",
	},
	"err.decrypt_atomic": {
		LangEN: "This file system cannot publish the output without replacing an existing file.",
		LangZH: "此文件系统无法在不覆盖已有文件的情况下发布输出。",
		LangJA: "このファイルシステムでは、既存のファイルを置き換えずに出力を公開できません。",
	},
	"hint.detached_only": {
		LangEN: "Fill this only for a detached signature.",
		LangZH: "仅分离签名需要填写。",
		LangJA: "分離署名のときだけ入力します。",
	},
	"hint.sign_modes": {
		LangEN: "clearsign keeps the text readable. detached is a separate signature. inline wraps the text.",
		LangZH: "clearsign 明文签名；detached 分离签名；inline 内联签名。",
		LangJA: "clearsign は本文が見えます。detached は分離署名。inline は本文を包みます。",
	},
	"hint.armor_asc": {
		LangEN: "A destination ending in .asc is saved as ASCII armor.",
		LangZH: "目标文件以 .asc 结尾时自动使用 ASCII armor。",
		LangJA: "出力が .asc のときは ASCII アーマーで保存します。",
	},
	"hint.pass_mismatch_live": {
		LangEN: "The passwords do not match.",
		LangZH: "两次口令不一致。",
		LangJA: "パスワードが一致しません。",
	},
	"badge.pgp_message": {LangEN: "PGP message", LangZH: "PGP 密文", LangJA: "PGP メッセージ"},
	"badge.pgp_signed":  {LangEN: "Signed PGP", LangZH: "已签名 PGP", LangJA: "署名付き PGP"},
	"badge.not_pgp":     {LangEN: "Not a PGP block", LangZH: "未识别为 PGP", LangJA: "PGP ではありません"},
	"btn.encrypt_text_password": {
		LangEN: "Encrypt with a password",
		LangZH: "用密码加密",
		LangJA: "パスワードで暗号化",
	},
	"btn.encrypt_text_pubkey": {
		LangEN: "Encrypt to a public key",
		LangZH: "用公钥加密",
		LangJA: "公開鍵で暗号化",
	},
	"btn.encrypt_text_hybrid": {
		LangEN: "Encrypt with key and password",
		LangZH: "用混合方式加密",
		LangJA: "ハイブリッドで暗号化",
	},
	"btn.encrypt_file_password": {
		LangEN: "Encrypt file with a password",
		LangZH: "用密码加密文件",
		LangJA: "パスワードでファイルを暗号化",
	},
	"btn.encrypt_file_pubkey": {
		LangEN: "Encrypt file to a public key",
		LangZH: "用公钥加密文件",
		LangJA: "公開鍵でファイルを暗号化",
	},
	"btn.encrypt_file_hybrid": {
		LangEN: "Encrypt file with key and password",
		LangZH: "用混合方式加密文件",
		LangJA: "ハイブリッドでファイルを暗号化",
	},
	"err.enc_password_empty": {
		LangEN: "Enter an encryption password.",
		LangZH: "请填写加密密码。",
		LangJA: "暗号化パスワードを入力してください。",
	},
	"err.enc_recipients_empty": {
		LangEN: "Choose at least one public key.",
		LangZH: "请至少选择一个收件人公钥。",
		LangJA: "公開鍵を1つ以上選んでください。",
	},
	"err.passphrase_mismatch": {
		LangEN: "The passwords do not match.",
		LangZH: "两次输入的口令不一致。",
		LangJA: "パスワードが一致しません。",
	},
	"toast.copied": {
		LangEN: "Copied",
		LangZH: "已复制",
		LangJA: "コピーしました",
	},
	"empty.recipient_guide": {
		LangEN: "No public keys yet. Create or import one on the keyring page.",
		LangZH: "钥匙圈里还没有公钥。请先到钥匙圈创建或导入。",
		LangJA: "公開鍵がまだありません。鍵リングで作成または読み込んでください。",
	},
	"signmode.cleartext": {
		LangEN: "clearsign · readable text",
		LangZH: "clearsign · 明文签名",
		LangJA: "clearsign · 読める署名",
	},
	"signmode.detached": {
		LangEN: "detached · separate signature",
		LangZH: "detached · 分离签名",
		LangJA: "detached · 分離署名",
	},
	"signmode.inline": {
		LangEN: "inline · wrapped text",
		LangZH: "inline · 内联签名",
		LangJA: "inline · 内包署名",
	},
	"toggle.hybrid": {
		LangEN: "Allow hybrid encryption (public key + password)",
		LangZH: "允许混合加密（公钥 + 密码）",
		LangJA: "ハイブリッド暗号化を許可（公開鍵 + パスワード）",
	},
	"toggle.detached_verify": {
		LangEN: "Detached verification",
		LangZH: "分离验签",
		LangJA: "分離検証",
	},
	"status.file_done": {
		LangEN: "File task finished",
		LangZH: "文件任务已完成",
		LangJA: "ファイル作業が完了しました",
	},
	"btn.publish_public": {
		LangEN: "Publish Public Key",
		LangZH: "发布公钥",
		LangJA: "公開鍵を公開",
	},
	"btn.search_keyserver": {
		LangEN: "Search Keyserver",
		LangZH: "从公钥服务器搜索",
		LangJA: "鍵サーバを検索",
	},
	"title.publish_key": {
		LangEN: "Publish Public Key",
		LangZH: "发布公钥",
		LangJA: "公開鍵を公開",
	},
	"title.search_keyserver": {
		LangEN: "Search Keyserver",
		LangZH: "从公钥服务器搜索",
		LangJA: "鍵サーバを検索",
	},
	"title.ks_results": {
		LangEN: "Search results",
		LangZH: "搜索结果",
		LangJA: "検索結果",
	},
	"label.ks_server": {
		LangEN: "Keyserver",
		LangZH: "公钥服务器",
		LangJA: "鍵サーバ",
	},
	"label.ks_uid": {
		LangEN: "User ID",
		LangZH: "用户名",
		LangJA: "ユーザー名",
	},
	"label.ks_algo_unknown": {
		LangEN: "Unknown",
		LangZH: "未知",
		LangJA: "不明",
	},
	"placeholder.ks_query": {
		LangEN: "Email, fingerprint, or key ID",
		LangZH: "邮箱、指纹或密钥编号",
		LangJA: "メール、指紋、または鍵 ID",
	},
	"btn.ks_publish": {
		LangEN: "Publish",
		LangZH: "发布",
		LangJA: "公開",
	},
	"btn.ks_search": {
		LangEN: "Search",
		LangZH: "搜索",
		LangJA: "検索",
	},
	"btn.ks_import": {
		LangEN: "Import",
		LangZH: "导入",
		LangJA: "インポート",
	},
	"btn.ks_download": {
		LangEN: "Download",
		LangZH: "下载",
		LangJA: "ダウンロード",
	},
	"empty.ks_hits": {
		LangEN: "No keys found.",
		LangZH: "没有找到公钥。",
		LangJA: "鍵は見つかりませんでした。",
	},
	"hint.ks_ubuntu": {
		LangEN: "Publishing to keyserver.ubuntu.com cannot be undone. That server does not check email addresses, and other older servers may copy the key.",
		LangZH: "发布到 keyserver.ubuntu.com 后不能撤销。这台服务器不验证邮箱，其他旧服务器也可能复制这把公钥。",
		LangJA: "keyserver.ubuntu.com への公開は取り消せません。このサーバはメールを確認せず、他の古いサーバが鍵を複製することがあります。",
	},
	"hint.ks_ubuntu_done": {
		LangEN: "Submitted to keyserver.ubuntu.com. This server does not send a confirmation email.",
		LangZH: "已提交到 keyserver.ubuntu.com。这台服务器不发送确认信。",
		LangJA: "keyserver.ubuntu.com に送信しました。このサーバは確認メールを送りません。",
	},
	"hint.ks_verify_email": {
		LangEN: "Open the confirmation link in your inbox. Other people can search by that email only after you open it. This program cannot open the link for you.",
		LangZH: "请到邮箱里点确认链接。点完之后，别人才能按这个邮箱搜到公钥。本程序不能替你点那个链接。",
		LangJA: "受信箱の確認リンクを開いてください。開いてから、他の人がそのメールで検索できます。このプログラムが代わりにリンクを開くことはできません。",
	},
	"hint.ks_no_trust": {
		LangEN: "Import does not mark this key as trusted.",
		LangZH: "导入后不会自动标成可信任。",
		LangJA: "インポートしても、この鍵を信頼済みにはしません。",
	},
	"dlg.ks_ubuntu_title": {
		LangEN: "Publish to keyserver.ubuntu.com?",
		LangZH: "发布到 keyserver.ubuntu.com？",
		LangJA: "keyserver.ubuntu.com に公開しますか？",
	},
	"dlg.ks_import_title": {
		LangEN: "Import this public key?",
		LangZH: "导入这把公钥？",
		LangJA: "この公開鍵をインポートしますか？",
	},
	"ks.status.unpublished": {
		LangEN: "unpublished",
		LangZH: "未公开",
		LangJA: "未公開",
	},
	"ks.status.published": {
		LangEN: "published",
		LangZH: "已公开",
		LangJA: "公開済み",
	},
	"ks.status.pending": {
		LangEN: "pending",
		LangZH: "待确认",
		LangJA: "確認待ち",
	},
	"ks.status.revoked": {
		LangEN: "revoked",
		LangZH: "已吊销",
		LangJA: "失効",
	},
	"err.ks_short_id": {
		LangEN: "An 8-character short key ID is rejected because collisions are too easy. Use a 16-character key ID, a 40-character fingerprint, or an email address.",
		LangZH: "8 位短密钥编号太容易撞车，已拒绝。请改用 16 位密钥编号、40 位指纹或邮箱。",
		LangJA: "8 桁の短い鍵 ID は衝突しやすいので拒否しました。16 桁の鍵 ID、40 桁の指紋、またはメールを使ってください。",
	},
	"err.ks_bad_query": {
		LangEN: "Enter an email address, a 16-character key ID, or a 40-character fingerprint.",
		LangZH: "请输入邮箱、16 位密钥编号或 40 位指纹。",
		LangJA: "メール、16 桁の鍵 ID、または 40 桁の指紋を入力してください。",
	},
	"err.ks_not_found": {
		LangEN: "No key was found. On keys.openpgp.org an email stays hidden until the owner opens the confirmation link.",
		LangZH: "没有找到公钥。在 keys.openpgp.org 上，邮箱若还没点过确认链接，也会显示为找不到。",
		LangJA: "鍵は見つかりませんでした。keys.openpgp.org では、確認リンクを開くまでメールでは見つかりません。",
	},
	"err.ks_rate": {
		LangEN: "The keyserver asked to slow down. Try again later.",
		LangZH: "公钥服务器认为请求太频繁，请稍后再试。",
		LangJA: "鍵サーバがリクエストが多すぎると返しました。しばらくしてから試してください。",
	},
	"err.ks_maintenance": {
		LangEN: "The keyserver is down for maintenance.",
		LangZH: "公钥服务器正在维护。",
		LangJA: "鍵サーバはメンテナンス中です。",
	},
	"err.ks_too_large": {
		LangEN: "The request or the response is larger than 1 MiB and was rejected.",
		LangZH: "请求或响应超过 1 MiB，已拒绝。",
		LangJA: "リクエストまたは応答が 1 MiB を超えたため拒否しました。",
	},
	"err.ks_secret": {
		LangEN: "Upload refused because the text contains a private or secret key block.",
		LangZH: "导出的文本里含有私钥块，已拒绝上传。",
		LangJA: "秘密鍵ブロックが含まれているため、アップロードを拒否しました。",
	},
	"err.ks_not_public": {
		LangEN: "Upload refused because the text is not a public key block.",
		LangZH: "导出的文本不是公钥块，已拒绝上传。",
		LangJA: "公開鍵ブロックではないため、アップロードを拒否しました。",
	},
	"err.ks_insecure": {
		LangEN: "Refused a redirect away from HTTPS.",
		LangZH: "已拒绝跳转到非 HTTPS 地址。",
		LangJA: "HTTPS 以外への転送は拒否しました。",
	},
	"err.ks_network": {
		LangEN: "The keyserver could not be reached.",
		LangZH: "连不上公钥服务器。",
		LangJA: "鍵サーバに接続できませんでした。",
	},
	"action.publish_key": {
		LangEN: "Publish public key",
		LangZH: "发布公钥",
		LangJA: "公開鍵を公開",
	},
	"btn.certify_uids": {
		LangEN: "Certify User IDs",
		LangZH: "为这个用户名签名",
		LangJA: "このユーザー ID に署名",
	},
	"title.certify_uids": {
		LangEN: "Certify User IDs",
		LangZH: "为这个用户名签名",
		LangJA: "このユーザー ID に署名",
	},
	"label.cert_uids": {
		LangEN: "User IDs",
		LangZH: "用户名",
		LangJA: "ユーザー ID",
	},
	"label.cert_signer": {
		LangEN: "Signing key",
		LangZH: "签名钥匙",
		LangJA: "署名する鍵",
	},
	"label.cert_level": {
		LangEN: "Certification level",
		LangZH: "签名等级",
		LangJA: "署名の等級",
	},
	"label.cert_signer_fp": {
		LangEN: "Signer's fingerprint",
		LangZH: "签名人指纹",
		LangJA: "署名者の指紋",
	},
	"label.cert_target_fp": {
		LangEN: "This key's fingerprint",
		LangZH: "这把钥匙的指纹",
		LangJA: "この鍵の指紋",
	},
	"label.cert_selected_uids": {
		LangEN: "Selected user IDs",
		LangZH: "选中的用户名",
		LangJA: "選んだユーザー ID",
	},
	"label.certifications": {
		LangEN: "Certifications",
		LangZH: "认证",
		LangJA: "認証",
	},
	"check.cert_compared": {
		LangEN: "I compared the full fingerprint character by character",
		LangZH: "我已逐字核对完整指纹",
		LangJA: "完全な指紋を一文字ずつ照合しました",
	},
	"btn.cert_review": {
		LangEN: "Review fingerprints",
		LangZH: "核对指纹",
		LangJA: "指紋を照合",
	},
	"btn.cert_back": {
		LangEN: "Back",
		LangZH: "返回",
		LangJA: "戻る",
	},
	"btn.cert_sign": {
		LangEN: "Sign",
		LangZH: "签名",
		LangJA: "署名する",
	},
	"cert.level.generic": {
		LangEN: "Generic",
		LangZH: "普通",
		LangJA: "通常",
	},
	"cert.level.positive": {
		LangEN: "Carefully checked",
		LangZH: "仔细核对",
		LangJA: "慎重に確認",
	},
	"cert.level.persona": {
		LangEN: "Name only",
		LangZH: "只看过名字",
		LangJA: "名前のみ",
	},
	"cert.level.casual": {
		LangEN: "Briefly checked",
		LangZH: "大致核对",
		LangJA: "大まかに確認",
	},
	"cert.valid": {
		LangEN: "Signature checked",
		LangZH: "签名通过校验",
		LangJA: "署名は検証できました",
	},
	"cert.invalid": {
		LangEN: "Signature did not check",
		LangZH: "签名未通过校验",
		LangJA: "署名は検証できませんでした",
	},
	"cert.signer_missing": {
		LangEN: "Signer's public key is not on this keyring",
		LangZH: "签名人公钥不在本地",
		LangJA: "署名者の公開鍵がローカルにありません",
	},
	"cert.kind.revocation": {
		LangEN: "Certification revocation",
		LangZH: "认证撤回",
		LangJA: "認証の撤回",
	},
	"label.cert_verified_fp": {
		LangEN: "Verified fingerprint",
		LangZH: "验签得到的完整指纹",
		LangJA: "検証できた完全な指紋",
	},
	"cert.standing.active": {
		LangEN: "Not withdrawn",
		LangZH: "未撤回",
		LangJA: "撤回されていません",
	},
	"cert.standing.revoked": {
		LangEN: "Withdrawn by a later revocation",
		LangZH: "已被较晚的撤回覆盖",
		LangJA: "後の撤回で取り消されています",
	},
	"cert.standing.order_unknown": {
		LangEN: "A revocation has the same time. The order is not known.",
		LangZH: "有一条撤回和它同一秒，先后不能确定。",
		LangJA: "同じ時刻の撤回があり、順序は決まっていません。",
	},
	"cert.standing.not_revocable": {
		LangEN: "This certification cannot be withdrawn. A later revocation was not applied.",
		LangZH: "这条认证不允许撤回，较晚的撤回没有套用。",
		LangJA: "この認証は撤回できません。後の撤回は適用していません。",
	},
	"cert.standing.signer_missing": {
		LangEN: "The signer's public key is missing, so this is not a confirmed withdrawal.",
		LangZH: "没有签发人公钥，不能确认撤回。",
		LangJA: "署名者の公開鍵がないため、確認済みの撤回にはしません。",
	},
	"cert.standing.invalid": {
		LangEN: "The signature did not check, so this is not a confirmed withdrawal.",
		LangZH: "签名未通过校验，不能确认撤回。",
		LangJA: "署名を検証できないため、確認済みの撤回にはしません。",
	},
	"cert.standing.target_unverified": {
		LangEN: "This revocation names a signature target that was not checked, so it is not a confirmed withdrawal.",
		LangZH: "这条撤回指定了签名目标，但目标没有核验，不能当成已确认撤回。",
		LangJA: "この撤回は署名対象を指定していますが、対象は未検証です。確認済みの撤回にはしません。",
	},
	"cert.standing.withdrawal_uncertain": {
		LangEN: "Withdrawal status undetermined",
		LangZH: "撤回状态未确定",
		LangJA: "撤回状態を確認できません",
	},
	"cert.badge.own_active": {
		LangEN: "Signed by my key",
		LangZH: "由我的钥匙签发",
		LangJA: "自分の鍵による署名",
	},
	"label.cert_uid_raw": {
		LangEN: "Raw user ID bytes",
		LangZH: "原始用户名字节",
		LangJA: "生のユーザー ID バイト",
	},
	"cert.effect.none": {
		LangEN: "No expiration time",
		LangZH: "没有到期时间",
		LangJA: "有効期限はありません",
	},
	"cert.effect.expired": {
		LangEN: "This certification is expired",
		LangZH: "这条认证已到期",
		LangJA: "この認証は期限切れです",
	},
	"cert.effect.until": {
		LangEN: "Currently in effect until",
		LangZH: "当前仍然有效，至",
		LangJA: "現在有効、期限",
	},
	"cert.effect.unknown": {
		LangEN: "The expiration could not be read, so this is not treated as currently in effect.",
		LangZH: "没能读出认证期限，不能当成当前有效。",
		LangJA: "有効期限を読めないため、現在有効とは扱いません。",
	},
	"cert.effect.future": {
		LangEN: "This certification is not yet in effect.",
		LangZH: "这条认证尚未到生效时间。",
		LangJA: "この認証は、まだ有効になる時刻ではありません。",
	},
	"cert.effect.time_unknown": {
		LangEN: "The signature time could not be read, so this is not treated as currently in effect.",
		LangZH: "没能读出签名时间，不能当成当前有效。",
		LangJA: "署名の時刻を読めないため、現在有効とは扱いません。",
	},
	"cert.standing.outsider": {
		LangEN: "This revocation is not from a signer of this user ID, so it is not a confirmed withdrawal.",
		LangZH: "这条撤回不是这个用户名的签发人发出的，不能当成已确认撤回。",
		LangJA: "この撤回は、このユーザー ID の署名者のものではないため、確認済みの撤回にはしません。",
	},
	"cert.standing.other_uid": {
		LangEN: "This revocation belongs to another user ID, so it does not withdraw this one.",
		LangZH: "这条撤回属于另一个用户名，不会撤回当前这个。",
		LangJA: "この撤回は別のユーザー ID のものです。このユーザー ID は撤回しません。",
	},
	"cert.standing.no_match": {
		LangEN: "No matching certification was found, so this is not a confirmed withdrawal.",
		LangZH: "没有找到对应的认证，不能当成已确认撤回。",
		LangJA: "対応する認証がないため、確認済みの撤回にはしません。",
	},
	"cert.standing.delegated": {
		LangEN: "A delegated revocation was not checked, so it is not a confirmed withdrawal.",
		LangZH: "委托撤回还没有核验，不能当成已确认撤回。",
		LangJA: "委任された撤回は未検証です。確認済みの撤回にはしません。",
	},
	"cert.standing.applies": {
		LangEN: "This revocation withdraws an earlier certification of this user ID.",
		LangZH: "这条撤回覆盖了这个用户名上较早的认证。",
		LangJA: "この撤回は、このユーザー ID の早い認証を取り消します。",
	},
	"empty.certifications": {
		LangEN: "No certifications on this key",
		LangZH: "这把钥匙上还没有认证",
		LangJA: "この鍵に認証はありません",
	},
	"empty.cert_for_uid": {
		LangEN: "No certification for this user ID",
		LangZH: "这个用户名还没有认证",
		LangJA: "このユーザー ID に認証はありません",
	},
	"hint.cert_not_trust": {
		LangEN: "This signs the user IDs. It does not mark the key trusted.",
		LangZH: "这只给用户名签名，不会把这把钥匙标成可信任。",
		LangJA: "ユーザー ID に署名するだけで、鍵を信頼済みにはしません。",
	},
	"err.cert_no_uid": {
		LangEN: "Select at least one user ID.",
		LangZH: "请至少选择一个用户名。",
		LangJA: "ユーザー ID を1つ以上選んでください。",
	},
	"err.cert_no_signer": {
		LangEN: "Choose one of your primary keys that can certify.",
		LangZH: "请选择一把能认证的主钥。",
		LangJA: "認証できる主鍵を選んでください。",
	},
	"err.cert_need_check": {
		LangEN: "Check that you compared the full fingerprints character by character.",
		LangZH: "请勾选已逐字核对完整指纹。",
		LangJA: "完全な指紋を一文字ずつ照合したことを確認してください。",
	},
	"err.cert_pass": {
		LangEN: "Enter the passphrase for the signing key, or unlock it on the keyring page.",
		LangZH: "请填写签名钥匙的口令，或先在钥匙圈页解锁。",
		LangJA: "署名鍵のパスフレーズを入力するか、鍵リングで解除してください。",
	},
	"action.certify_uids": {
		LangEN: "Certify user IDs",
		LangZH: "为用户名签名",
		LangJA: "ユーザー ID に署名",
	},
	"btn.merge_certs": {
		LangEN: "Review received certifications",
		LangZH: "查看并合并收到的认证",
		LangJA: "受け取った認証を確認して結合",
	},
	"title.merge_certs": {
		LangEN: "Review received certifications",
		LangZH: "查看并合并收到的认证",
		LangJA: "受け取った認証を確認して結合",
	},
	"dlg.merge_certs": {
		LangEN: "Choose the certified public key",
		LangZH: "选择带认证的公钥",
		LangJA: "認証付き公開鍵を選択",
	},
	"btn.merge_certs_confirm": {
		LangEN: "Merge into this workspace",
		LangZH: "合并到这个工作区",
		LangJA: "このワークスペースに結合",
	},
	"btn.export_certified": {
		LangEN: "Export the certified public key",
		LangZH: "导出带认证的公钥",
		LangJA: "認証付き公開鍵を書き出す",
	},
	"dlg.export_certified": {
		LangEN: "Export the certified public key",
		LangZH: "导出带认证的公钥",
		LangJA: "認証付き公開鍵を書き出す",
	},
	"title.cert_saved": {
		LangEN: "Certification saved",
		LangZH: "认证已写入",
		LangJA: "認証を保存しました",
	},
	"hint.cert_saved": {
		LangEN: "These user IDs were certified in this workspace. You can close this page.",
		LangZH: "这些用户名已在这个工作区完成认证。此页可以关闭。",
		LangJA: "これらのユーザー ID への認証を、このワークスペースに保存しました。このページは閉じられます。",
	},
	"hint.cert_saved_reread": {
		LangEN: "The certifications were written, but the key list could not be reread. Export stays unavailable.",
		LangZH: "认证已经写入，但钥匙列表没能重新读出。现在不能导出。",
		LangJA: "認証は書き込みましたが、鍵一覧を読み直せませんでした。今は書き出せません。",
	},
	"hint.cert_saved_no_export": {
		LangEN: "The certification was saved, but this page cannot export it.",
		LangZH: "认证已经保存，但此页不能导出。",
		LangJA: "認証は保存しましたが、このページからは書き出せません。",
	},
	"hint.cert_export_list": {
		LangEN: "The public key file was written, but the key list could not be reread.",
		LangZH: "公钥文件已经写出，但钥匙列表没能重新读出。",
		LangJA: "公開鍵ファイルは書き出しましたが、鍵一覧を読み直せませんでした。",
	},
	"hint.cert_export_whole": {
		LangEN: "This file is the whole public key. It can include other user IDs, subkeys, and certifications already on the key.",
		LangZH: "这个文件是整把公钥，可能包含其他用户名、子密钥和这把钥匙上已有的认证。",
		LangJA: "このファイルは公開鍵全体です。ほかのユーザー ID、副鍵、すでにある認証を含むことがあります。",
	},
	"hint.cert_exported": {
		LangEN: "The public key file was written. You can export it again or close this page.",
		LangZH: "公钥文件已写出。可以再次导出，也可以关闭此页。",
		LangJA: "公開鍵ファイルを書き出しました。もう一度書き出すか、このページを閉じられます。",
	},
	"hint.cert_no_server": {
		LangEN: "This review does not contact a keyserver. Publishing stays a separate action.",
		LangZH: "这次查看不会连接公钥服务器。发布仍然是单独的操作。",
		LangJA: "この確認は鍵サーバに接続しません。公開は別の操作のままです。",
	},
	"hint.cert_file_scope": {
		LangEN: "The list below is the update this file would make. Certifications already on the key are not shown as new.",
		LangZH: "下面列出的是这个文件会带来的更新。钥匙上已有的认证不会当成新增。",
		LangJA: "下の一覧は、このファイルが加える更新です。鍵にすでにある認証は新規として表示しません。",
	},
	"hint.cert_merging": {
		LangEN: "Merging into this workspace. This page cannot be canceled now.",
		LangZH: "正在合并到这个工作区。现在不能取消。",
		LangJA: "このワークスペースへ結合しています。今はキャンセルできません。",
	},
	"hint.cert_merged_list": {
		LangEN: "The certifications were merged, but the key list could not be reread. Do not merge this file again.",
		LangZH: "认证已经合并，但钥匙列表没能重新读出。不要再次合并这个文件。",
		LangJA: "認証は結合しましたが、鍵一覧を読み直せませんでした。このファイルを再度結合しないでください。",
	},
	"label.cert_new": {
		LangEN: "New certifications",
		LangZH: "新增认证",
		LangJA: "新しい認証",
	},
	"label.cert_changes": {
		LangEN: "Other changes from this file",
		LangZH: "这个文件附带的其他变化",
		LangJA: "このファイルに伴うその他の変化",
	},
	"label.cert_no_changes": {
		LangEN: "No user ID, subkey, expiry, or revocation change besides the certifications above.",
		LangZH: "除了上面的认证，没有用户名、子密钥、有效期或吊销变化。",
		LangJA: "上の認証以外に、ユーザー ID、副鍵、有効期限、失効の変化はありません。",
	},
	"cert.change.uid": {
		LangEN: "User ID added",
		LangZH: "新增用户名",
		LangJA: "ユーザー ID を追加",
	},
	"cert.change.subkey": {
		LangEN: "Subkey added",
		LangZH: "新增子密钥",
		LangJA: "副鍵を追加",
	},
	"cert.change.expiry": {
		LangEN: "Expiry changed",
		LangZH: "有效期有变化",
		LangJA: "有効期限が変わります",
	},
	"cert.change.revoked": {
		LangEN: "Revocation added",
		LangZH: "新增吊销",
		LangJA: "失効が加わります",
	},
	"cert.change.unrevoked": {
		LangEN: "Revocation no longer present",
		LangZH: "吊销不再出现",
		LangJA: "失効がなくなります",
	},
	"cert.check.unchecked": {
		LangEN: "Unchecked. The signer's public key is not here, so this signature was not verified and does not change trust.",
		LangZH: "未校验。这里没有签发人的公钥，所以这条签名没有通过验证，也不会改变信任。",
		LangJA: "未検証。署名者の公開鍵が無いため、この署名は検証されておらず、信頼も変わりません。",
	},
	"cert.check.invalid": {
		LangEN: "The signer's public key is here, but this signature did not check.",
		LangZH: "签发人的公钥在这里，但这条签名没有通过校验。",
		LangJA: "署名者の公開鍵はありますが、この署名は検証できませんでした。",
	},
	"err.cert_export_workspace": {
		LangEN: "The workspace changed, so this export was not written.",
		LangZH: "工作区已经换过，所以没有写出这次导出。",
		LangJA: "ワークスペースが変わったため、この書き出しは行いませんでした。",
	},
	"err.cert_export_secret": {
		LangEN: "The export contained a secret key and was not written.",
		LangZH: "导出内容含有私钥，没有写出。",
		LangJA: "書き出しに秘密鍵が含まれていたため、保存しませんでした。",
	},
	"err.cert_export_exists": {
		LangEN: "That path already exists, so nothing was written. Choose another file name.",
		LangZH: "这个路径已经存在，没有写出。请另选一个文件名。",
		LangJA: "そのパスは既にあるため、書き出しませんでした。別のファイル名を選んでください。",
	},
	"err.cert_export_mismatch": {
		LangEN: "This key no longer contains the certification from this signing, so nothing was written.",
		LangZH: "这把钥匙上已经没有这次写入的认证，没有写出。",
		LangJA: "この鍵には今回の認証がもう無いため、書き出しませんでした。",
	},
	"err.cert_file_limit": {
		LangEN: "The file is larger than this review can read. Nothing was written.",
		LangZH: "文件超过这次查看能读取的大小，没有写入。",
		LangJA: "ファイルがこの確認で読める大きさを超えています。何も書き込んでいません。",
	},
	"err.cert_file_secret": {
		LangEN: "This file contains a secret key. It was not merged.",
		LangZH: "这个文件含有私钥，没有合并。",
		LangJA: "このファイルには秘密鍵が含まれています。結合しませんでした。",
	},
	"err.cert_file_primary": {
		LangEN: "The file must contain exactly one primary key.",
		LangZH: "文件里必须正好有一把主钥。",
		LangJA: "ファイルには主鍵が一つだけ必要です。",
	},
	"err.cert_file_absent": {
		LangEN: "This workspace does not already have that primary key.",
		LangZH: "这个工作区里还没有对应的主钥。",
		LangJA: "このワークスペースには、その主鍵がまだありません。",
	},
	"err.cert_file_none": {
		LangEN: "The file has no new third-party certification. A self-signature or a certification already on the key is not merged.",
		LangZH: "文件里没有新的第三方认证。自签名或钥匙上已有的认证不会合并。",
		LangJA: "新しい第三者の認証がありません。自己署名や、鍵にすでにある認証は結合しません。",
	},
	"err.cert_file_opaque": {
		LangEN: "The file has a change this preview cannot describe, so it was not merged.",
		LangZH: "文件里有这份预览无法说清的变化，所以没有合并。",
		LangJA: "このプレビューでは説明できない変化があるため、結合しませんでした。",
	},
	"err.cert_preview_stale": {
		LangEN: "The keyring changed after the preview. Nothing was written. Review the file again.",
		LangZH: "预览之后钥匙圈变了，没有写入。请重新查看文件。",
		LangJA: "プレビューの後で鍵リングが変わりました。何も書き込んでいません。ファイルを選び直してください。",
	},
	"err.cert_file_ring": {
		LangEN: "The keyring file is not a regular file. Nothing was written.",
		LangZH: "钥匙圈文件不是普通文件，没有写入。",
		LangJA: "鍵リングが通常のファイルではないため、何も書き込んでいません。",
	},
	"action.export_certified_public": {
		LangEN: "Export the certified public key",
		LangZH: "导出带认证的公钥",
		LangJA: "認証付き公開鍵を書き出す",
	},
	"action.preview_certs": {
		LangEN: "Review received certifications",
		LangZH: "查看收到的认证",
		LangJA: "受け取った認証を確認",
	},
	"action.merge_certs": {
		LangEN: "Merge received certifications",
		LangZH: "合并收到的认证",
		LangJA: "受け取った認証を結合",
	},
	"btn.id_check": {
		LangEN: "Record as checked",
		LangZH: "记录已核对",
		LangJA: "確認済みとして記録",
	},
	"btn.id_clear": {
		LangEN: "Clear checked record",
		LangZH: "清除已核对",
		LangJA: "確認記録を消す",
	},
	"title.id_check": {
		LangEN: "Record as checked",
		LangZH: "记录已核对",
		LangJA: "確認済みとして記録",
	},
	"title.id_clear": {
		LangEN: "Clear checked record",
		LangZH: "清除已核对",
		LangJA: "確認記録を消す",
	},
	"hint.id_local_only": {
		LangEN: "This note stays in this workspace folder. It is not a signature, not trust, and it is not exported or published.",
		LangZH: "这条记录只留在当前工作目录。它不是签名，不是信任，也不会被导出或发布。",
		LangJA: "この記録はこの作業フォルダにだけ残ります。署名でも信頼でもなく、書き出しや公開もしません。",
	},
	"check.id_compared": {
		LangEN: "I compared this primary key's full fingerprint character by character",
		LangZH: "我已逐字核对这把主钥的完整指纹",
		LangJA: "この主鍵の完全な指紋を一文字ずつ照合しました",
	},
	"btn.id_review": {
		LangEN: "Review fingerprint",
		LangZH: "查看完整指纹",
		LangJA: "完全な指紋を見る",
	},
	"btn.id_save": {
		LangEN: "Save checked record",
		LangZH: "保存已核对",
		LangJA: "確認記録を保存",
	},
	"btn.id_clear_do": {
		LangEN: "Clear selected",
		LangZH: "清除所选",
		LangJA: "選択を消す",
	},
	"label.id_heading": {
		LangEN: "Local check notes",
		LangZH: "本目录核对",
		LangJA: "このフォルダの確認記録",
	},
	"label.id_status": {
		LangEN: "Checked in this folder",
		LangZH: "本目录已核对",
		LangJA: "このフォルダで確認済み",
	},
	"label.id_stale_heading": {
		LangEN: "Old notes for removed user IDs",
		LangZH: "已失效的用户名记录",
		LangJA: "なくなったユーザー ID の古い記録",
	},
	"label.id_stale": {
		LangEN: "This user ID is no longer on the key. The old note is not a current check.",
		LangZH: "这个用户名已不在这把钥匙上，旧记录不算当前已核对。",
		LangJA: "このユーザー ID はもうこの鍵にありません。古い記録は現在の確認ではありません。",
	},
	"label.id_fp": {
		LangEN: "This key's full fingerprint",
		LangZH: "这把主钥的完整指纹",
		LangJA: "この主鍵の完全な指紋",
	},
	"err.id_no_uid": {
		LangEN: "Select at least one user ID.",
		LangZH: "请至少选择一个用户名。",
		LangJA: "ユーザー ID を1つ以上選んでください。",
	},
	"err.id_need_check": {
		LangEN: "Check that you compared the full fingerprint character by character.",
		LangZH: "请勾选已逐字核对完整指纹。",
		LangJA: "完全な指紋を一文字ずつ照合したことを確認してください。",
	},
	"err.id_save": {
		LangEN: "The check record could not be used. The keyring files were not changed.",
		LangZH: "没能使用核对记录，钥匙圈文件没有改动。",
		LangJA: "確認記録を使えませんでした。鍵リングのファイルは変更していません。",
	},
	"err.id_corrupt": {
		LangEN: "The check-record file is damaged. No user ID is treated as checked, and the file was not changed.",
		LangZH: "核对记录文件已损坏。没有任何用户名被当成已核对，文件也没有改动。",
		LangJA: "確認記録ファイルが壊れています。どのユーザー ID も確認済みにはせず、ファイルも変更していません。",
	},
	"err.id_workspace_changed": {
		LangEN: "The workspace folder changed. Nothing was written.",
		LangZH: "工作目录已切换，没有向任何目录写入。",
		LangJA: "作業フォルダが変わったため、どのフォルダにも書き込んでいません。",
	},
	"err.id_target_gone": {
		LangEN: "This primary key is no longer the key being checked. Nothing was written.",
		LangZH: "这把主钥已不是正在核对的钥匙，没有写入。",
		LangJA: "この主鍵は、確認していた鍵ではなくなりました。書き込んでいません。",
	},
	"err.id_uid_gone": {
		LangEN: "A selected user ID is no longer on this primary key. Nothing was written.",
		LangZH: "所选的用户名已不在这把主钥上，没有写入。",
		LangJA: "選択したユーザー ID は、この主鍵にもうありません。書き込んでいません。",
	},
	"empty.id_uids": {
		LangEN: "This key has no user ID to check.",
		LangZH: "这把钥匙没有可核对的用户名。",
		LangJA: "確認できるユーザー ID がありません。",
	},
}
