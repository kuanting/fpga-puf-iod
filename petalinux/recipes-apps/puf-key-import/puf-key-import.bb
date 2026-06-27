SUMMARY = "Import PUF key blob from the SD boot partition"
SECTION = "PETALINUX/apps"
LICENSE = "MIT"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/MIT;md5=0835ade698e0bcf8506ecda2f7b4f302"

SRC_URI = "file://puf-key-import \
           file://puf-key-import.service \
          "

S = "${WORKDIR}"

inherit systemd

SYSTEMD_SERVICE:${PN} = "puf-key-import.service"
SYSTEMD_AUTO_ENABLE:${PN} = "enable"

do_install() {
	install -d ${D}${sbindir}
	install -m 0755 ${WORKDIR}/puf-key-import ${D}${sbindir}/puf-key-import

	install -d ${D}${systemd_system_unitdir}
	install -m 0644 ${WORKDIR}/puf-key-import.service ${D}${systemd_system_unitdir}/puf-key-import.service

	install -d ${D}/var/lib/puf
	install -d ${D}/mnt/puf-boot
}

FILES:${PN} += "/var/lib/puf /mnt/puf-boot"
