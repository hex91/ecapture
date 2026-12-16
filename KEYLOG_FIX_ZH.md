# 修正说明：BoringSSL `ssl_log_secret` 符号匹配（Android 15 / Pixel 6 keylog 为 0）

本 fork 相对上游 v2.12.1 只有**一处功能性修改**，目的是修复在 Google Pixel 6（oriole / Android 15）上
pcapng/keylog 模式下密钥文件恒为 0 字节、Wireshark 无法解密的问题。

---

## 一、问题现象

在 Pixel 6（Android 15，Conscrypt BoringSSL）上抓取 `com.wlxxcl.xcydzkj` 的 HTTPS：

- `hook` 数据源（`-m text --text-source hook`）：**正常**，可抓到明文；
- `pcapng` / `keylog` 数据源：**密钥文件恒为 0 字节**，pcapng 用 Wireshark 打开只有密文。

eCapture 启动日志：

```
BoringSSL keylog symbol "_ZN4bssl14ssl_log_secretEPK6ssl_stPKcNS_4SpanIKhEE" not found
→ falling back to SSL_do_handshake
```

## 二、根因（已用真实库文件静态分析确证）

拉取设备上的 `/apex/com.android.conscrypt/lib64/libssl.so`（SHA1 与设备一致）做 ELF 分析：

1. 符号**确实存在**于 `.gnu_debugdata`（XZ 压缩的 mini 符号表）中，`type=2 (STT_FUNC)`，
   `st_value=0x59a68`，落在可执行段 `0x28000–0x79750`，可正确映射到文件偏移；
2. 但其 mangled name 与上游源码硬编码的常量**不一致**：

   | 来源 | mangled name |
   |---|---|
   | 上游 v2.12.1 硬编码 | `_ZN4bssl14ssl_log_secretEPK6ssl_stPKcNS_4SpanIKhEE` |
   | Pixel 6 实际 | `_ZN4bssl14ssl_log_secretEPK6ssl_stPKcNS_4SpanIKhLm18446744073709551615EEE` |

   两者前 48 字符完全相同，差异在尾部：`EE` vs `Lm18446744073709551615EEE`。

3. 差异本质：新版 BoringSSL 把 `Span<const uint8_t>` 改为
   `Span<const uint8_t, SIZE_MAX>`（增加非类型 extent 模板参数），Itanium ABI 的 mangling 随之改变。
   函数名同为 `ssl_log_secret`，是同一回调的 ABI 变体，功能完全一致。

上游 `boringSSLKeylogOffset()` 使用**字符串全等**比较硬编码常量，因此永远匹配不上这个变体，
回退到 `SSL_do_handshake` 后拿不到主密钥 → keylog 为 0。

## 三、为什么不改回去要"动态匹配"

写死某一个 mangled name 是脆弱的：换设备、升级 Android/BoringSSL 版本，参数签名可能再次变化，
同样会失效。实测对比三种策略（验证脚本见仓库外 `capture_output/_symtest/`）：

| 策略 | 规则 | 真实库命中 | 误匹配相似符号 | 跨版本 |
|---|---|---|---|---|
| 全等（原实现） | `==` 硬编码串 | 0（失败） | — | 否 |
| **结构化前缀（采用）** | `HasPrefix("_ZN4bssl14ssl_log_secretE")` | 1，offset `0x59a68` | 否 | 是 |
| 朴素子串 | `Contains("ssl_log_secret")` | 1 | **是**（会命中 `ssl_log_secret_ex` 等） | 是 |

采用的结构化锚点 `_ZN4bssl14ssl_log_secretE` 在 Itanium ABI 中编码为：

```
_ZN  4bssl  14ssl_log_secret  E  <参数签名（可变）>
      namespace  函数名+长度   名称结束符
```

锚定 namespace + 精确函数名 + 结束符，参数签名任意变化都不影响；
`14` 这个长度前缀还保证 `ssl_log_secret_ex`（会 mangling 成 `16ssl_log_secret_ex`）不会被误匹配。
实测该锚点同时命中老版本（Android 14 的旧 mangling）和新版本（Pixel 6 的新 mangling），
一套代码跨设备跨系统通用。

## 四、修改内容

文件：`internal/probe/openssl/boringssl_symbol.go`

1. 新增 `strings` 导入；
2. 新增常量 `boringSSLKeylogSymbolAnchor = "_ZN4bssl14ssl_log_secretE"`（保留原 `boringSSLKeylogSymbol` 用于错误信息）；
3. 重写 `boringSSLKeylogOffset()`：
   - 首选：遍历符号，匹配 `STT_FUNC` 且以结构化锚点开头；
   - 兜底：若锚点无命中（例如 namespace 也变了），退化为含 `ssl_log_secret` 的子串匹配；
   - 唯一性校验：0 个候选 → 报 not found；多于 1 个 → 报 ambiguous，避免静默 hook 错函数；
   - 命中唯一候选后，沿用原有 `executableFileOffset()` 做地址到文件偏移的映射。

`findBoringSSLKeylogAddress()` 与 `executableFileOffset()` **完全未改动**。
改动集中在一个函数，共约 30 行，不涉及 eBPF 字节码、hook 点或命令行接口。

## 五、验证方法

改源码前用独立脚本（`capture_output/_symtest/symbol_check.py` / `dynamic_match_check.py`）
照抄上游三个解析函数，用真实 `libssl.so` 验证：原样全等匹配失败、动态前缀匹配成功拿到 `0x59a68`。
编译后真机验证步骤：

```bash
# 在 Pixel 6 上（adb shell 已是 root）
adb shell '/data/local/tmp/ecapture tls -m pcapng \
  --pcapfile /data/local/tmp/out.pcapng \
  --keylogfile /data/local/tmp/out.keys -i wlan0'
# 触发目标 App 产生 HTTPS 请求后停止
adb shell 'wc -l /data/local/tmp/out.keys'      # 应 > 0
```

将 keylog 导入 Wireshark（编辑 → 首选项 → Protocols → TLS → (Pre)-Master-Secret log filename）
即可看到明文；或用 tshark：

```bash
tshark -n -r out.pcapng -o "tls.keylog_file:out.keys" \
  -Y 'http2.headers.path || http.request' \
  -T fields -e http2.headers.authority -e http2.headers.path
```

## 六、兼容性

- 上游原本能正常出密钥的设备（如 Android 14 / 小米 23113RKC6C）：旧 mangling 同样命中结构化锚点，行为不变；
- 未使用 BoringSSL 或未提供 `.gnu_debugdata` 的库：仍按原逻辑报错，无回归；
- 该修改对 Linux / 其他架构同样安全（只是放宽了符号匹配条件，并加了唯一性校验）。

## 七、构建

- **Debug 产物**：PR 触发 `PR Build (Debug)` 工作流，产物 `ecapture-v0.0.0-pr-1-debug-android-arm64.tar.gz`。
- **Release 产物**：沿用上游 GitHub Actions `Release` 工作流，向本 fork 推送 `v*` tag 即触发 arm64 Android 构建，产物为 `bin/ecapture-<tag>-android-arm64.tar.gz`，并发布到 Releases 页面。

推送 tag 示例：

```bash
git tag v2.12.1-boringssl-keylog-fix
git push origin v2.12.1-boringssl-keylog-fix
```

下载解压后把 `ecapture` push 到设备 `/data/local/tmp/ecapture` 并 `chmod 755` 即可使用。

## 八、真机验证结果（Pixel 6 / Android 15）

| 版本 | keylog 文件 | 符号告警 | tshark 解密 |
|---|---|---|---|
| 官方 v2.12.1 | 0 字节 | `ssl_log_secret not found` | 失败 |
| 本 fork（修正版） | 38 行 / 6934 字节 | 无 | 成功解出 20+ 条明文 HTTPS 请求 |

对照实验（同设备、同包名、同参数）证明改善来自本修正而非环境差异。
