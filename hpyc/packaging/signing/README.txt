HPYC 打包签名材料
================================================

证书分工（均由根 CA "CN=CTER" 签发）
------------------------------------
userspace.crt   用户态程序签名证书，用于 .deb 的 detached CMS（.p7s）
kmod.crt        主内核模块 hpyc_kmod 签名证书
hv.crt          虚拟化模块 hpyc_hv_probe / hpyc_hv_vmm 签名证书
root-ca.crt     根 CA 证书（公钥）
hpyc-mok.der    根 CA 的 DER 版本，供 mokutil 注册

对应的私钥 userspace.key / kmod.key / hv.key 仅存在于构建机，
绝不写入安装包；安装包内只包含上述 .crt 与 hpyc-mok.der。

签名流程（私钥只在构建端使用）
------------------------------
1. 在 Linux 构建机（内核版本与目标一致）执行：

     ./packaging/build_signed_modules.sh
     # 或一次完成编译、签名、打包、签 deb：
     sudo -E bash packaging/release.sh

   脚本用 kmod.crt 签 hpyc_kmod，用 hv.crt 签两个虚拟化模块，
   产物写入 packaging/prebuilt/<内核版本>/。

2. build_deb.py 会把预签名模块装入 /usr/share/hpyc/prebuilt/<内核版本>/，
   安装时由 build-kmod.sh 直接安装加载，全程不需要私钥。

3. 内核版本不匹配时才回落 DKMS 现场编译，此时模块未签名，Secure Boot
   场景需用户自行签名或关闭 Secure Boot（安装脚本会给出提示）。

Secure Boot
-----------
内核信任的是根 CA，注册一次即可覆盖两类模块：

     sudo mokutil --import /usr/share/hpyc/signing/hpyc-mok.der

重启后在 MOK Manager 中选择 Enroll MOK。

安全要求
--------
1. 三个私钥都不得提交到代码仓库，不得打入安装包；构建完成后应离线保管。
2. 旧证书（Pikachu Code Signer G1-K6B9JI）曾随安装包分发私钥，应视为已泄露，
   不再使用。
