# dist — 构建产物（v1.8.0）

| 文件 | 大小 | SHA-256 |
| --- | --- | --- |
| `SecMonitor-1.8.0-release.apk` | 5,281,371 字节 | `F3B80AEBC9E24679149047AB29ACEA25918F9B493BA6B60954EA791A32056F30` |
| `SecMonitor-1.8.0-debug.apk` | 6,492,746 字节 | `6F32D392250B52332349F0D567E8992366D080DCFE7CFA256C5DF2C4B310CF7F` |
| `secmonitor-demo.jks` | 演示签名密钥（alias/storepass/keypass 均为 `secmonitor`） | — |

- 版本：**1.8.0**（versionCode 9），包名 `com.dsh.secmonitor`，minSdk 24 / targetSdk 34
- Release 已 zipalign + v2/v3 签名（`.idsig` 为 v4 签名，可忽略）
- 权限：`DETECT_SCREEN_CAPTURE`（必需）+ 增强检测模式可选：`READ_PHONE_STATE`、`ACCESS_FINE_LOCATION`、`ACCESS_COARSE_LOCATION`、`ACCESS_WIFI_STATE`、`BLUETOOTH_CONNECT`、`BLUETOOTH`（maxSdk 30）

```bash
adb install -r SecMonitor-1.8.0-release.apk
```

## v1.8.0 变更

并入分支的深度检测：硬件密钥证明（Key Attestation / RootOfTrust）、内核版本特征、SELinux、getprop 深度核查、
`/proc/self/smaps` 代码段脏页 Inline Hook 检测、`/proc/self/maps` 注入扫描、挂载表分析、Hook 运行时检测、
Xposed 模块扫描、EGL GPU 探针、MediaCodec / InputDevice / 电池 / 温控、增强检测模式（按需授权）。

保留并重新接入：窗口模式 / 无障碍 / 会话离屏统计（v1.6.0）、代理/VPN 与录音占用检查（v1.7.0）、
应用身份轮换（v1.5.0）、触摸遮挡、截图防护、屏幕录制/共享、输入法、剪贴板、输入来源检测。

完整说明见仓库根目录的 [README.md](../README.md)。
