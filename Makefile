.PHONY: all run run-iso test test-modules test-desktop test-high-security test-uefi

all:
	./scripts/build.sh

run:
	./scripts/run.sh

run-iso:
	./scripts/run.sh --iso

test:
	python3 ./scripts/qemu-test.py

test-modules:
	TEST_UNSIGNED_MODULE=1 python3 ./scripts/qemu-test.py

test-desktop:
	python3 ./scripts/qemu-desktop-test.py

test-uefi:
	@if [ "$$(cat dist/signing.state 2>/dev/null)" != signed ]; then \
		echo 'SKIP: UEFI Secure Boot needs CTER-signed artefacts; this build is unsigned'; \
	else \
		python3 ./scripts/qemu-test-uefi.py; \
	fi

test-high-security:
	@if [ "$$(cat dist/signing.state 2>/dev/null)" != signed ]; then \
		echo 'SKIP: high-security mode needs CTER-signed artefacts; this build is unsigned'; \
	else \
	QEMU_APPEND='console=tty0 console=ttyS0 crashkernel=512M ima_appraise=enforce tender_ima=enforce desktop=0' \
		python3 ./scripts/qemu-test.py; \
	fi
