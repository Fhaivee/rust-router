################################################################################
#
# routerd — local package, source is ../../routerd in this repo.
# Built with the host cargo against the Buildroot target triple.
#
################################################################################

ROUTERD_VERSION = 0.1.0
ROUTERD_SITE = $(BR2_EXTERNAL_RUST_ROUTER_PATH)/../routerd
ROUTERD_SITE_METHOD = local
ROUTERD_LICENSE = MIT
ROUTERD_DEPENDENCIES = host-rustc

define ROUTERD_BUILD_CMDS
	cd $(@D) && PATH=$(HOST_DIR)/bin:$$PATH RUSTC=$(HOST_DIR)/bin/rustc \
		$(HOST_DIR)/bin/cargo build --release \
		--target $(RUSTC_TARGET_NAME)
endef

define ROUTERD_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 \
		$(@D)/target/$(RUSTC_TARGET_NAME)/release/routerd \
		$(TARGET_DIR)/usr/sbin/routerd
endef

$(eval $(generic-package))
