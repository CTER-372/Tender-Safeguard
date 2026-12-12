# HPYC 顶层构建
#   make          构建用户态（sdk + hpycd + hpycctl）与内核模块
#   make user     仅构建用户态
#   make kmod     仅构建内核模块（需要内核头文件）
#   make install  安装用户态与配置（内核模块推荐用 scripts/install.sh + DKMS）
#   make clean

.PHONY: all user sdk daemon cli kmod hv clean install

all: user kmod

user: sdk daemon cli

sdk:
	$(MAKE) -C sdk

daemon:
	$(MAKE) -C src

cli: sdk
	$(MAKE) -C cli

kmod:
	$(MAKE) -C kmod

# 可选的虚拟化能力探测模块（x86 only）
hv:
	$(MAKE) -C hv

clean:
	$(MAKE) -C sdk clean
	$(MAKE) -C src clean
	$(MAKE) -C cli clean
	-$(MAKE) -C kmod clean
	-$(MAKE) -C hv clean

install: user
	install -d $(DESTDIR)/usr/sbin $(DESTDIR)/usr/bin
	install -d $(DESTDIR)/etc/hpyc
	install -d $(DESTDIR)/usr/lib/systemd/system
	install -m 0755 src/hpycd $(DESTDIR)/usr/sbin/hpycd
	install -m 0755 cli/hpycctl $(DESTDIR)/usr/bin/hpycctl
	install -m 0644 config/hpyc.conf $(DESTDIR)/etc/hpyc/hpyc.conf
	install -m 0644 rules/default.rules $(DESTDIR)/etc/hpyc/rules.hpyc
	install -m 0644 init/hpycd.service \
		$(DESTDIR)/usr/lib/systemd/system/hpycd.service
	$(MAKE) -C sdk install DESTDIR=$(DESTDIR)
