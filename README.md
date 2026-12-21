# Arknights-Bilibili-for-IOS

明日方舟 v7.6 修补工具

### iOS 15 / 17 切换菜单闪退修复

`patch_arknights_bili.py`（`v8.0.1-auto`）现已在打包修补 `ABLoginBridge.dylib` 时自动将 `-[ABBootstrap presentMenuAttempt:generation:]` 中两处 `UIAlertController` 弹窗代理赋值调用（`0x0c5ac` 的 `popoverPresentationController.setDelegate:` 与 `0x0c6c0` 的 `presentationController.setDelegate:`）二进制修补为 ARM64 `NOP`，保留 iPad 按钮锚点且不破坏原有模板偏移。使用本脚本重新修补原包即可生效（已发布的旧版 v7.6 压缩包尚未包含此改动）。

[UIKit 菜单源码补丁](patches/ActionSheet-UIKit-fix.patch) 仍保留供维护者在包含 `Source/Bootstrap.m` 的桥接源码目录重编时使用。

已完成静态预像校验、往返还原校验与反汇编核对；尚未在 iOS 15 / 17 真机上最终确认。


!!!!!写在前面:
官方目前并未限制更改登录手段同时也没有提倡更改登录手段
砸壳ipa和自签名请自己想办法
本项目不承担账号损失


用法：完整解压，把一个砸壳 IPA 拖入根目录，双击批处理文件。
成功后在 output/ 生成带时间戳的未签名 IPA 和 report.json，再用 iLoader 签名安装。
需要 Python 3.11+。原包不覆盖；根目录零个或多个 IPA 时停止。


脚本不联网、不解密、不签名、不索要账号或证书。
预留约 4GB 输出空间，签名软件可能另需空间。


