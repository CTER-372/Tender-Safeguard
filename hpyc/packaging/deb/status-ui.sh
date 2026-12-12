#!/bin/bash
# 桌面入口调用的状态窗口
if command -v hpycctl >/dev/null 2>&1; then
	hpycctl status
else
	/usr/lib/hpyc/hpycctl status 2>/dev/null || echo "HPYC 未安装或服务未启动"
fi
echo
read -r -p "按回车关闭..." _
