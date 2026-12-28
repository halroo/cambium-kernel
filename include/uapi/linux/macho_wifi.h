/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_MACHO_WIFI_H
#define _UAPI_LINUX_MACHO_WIFI_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define MACHO_WIFI_CMD_SCAN	1U
#define MACHO_WIFI_CMD_ASSOC	2U
#define MACHO_WIFI_CMD_DISASSOC	3U
#define MACHO_WIFI_CMD_POWER	4U

struct macho_wifi_cmd {
	__u32 cmd;
	__u32 seq;
	char  ifname[16];
	__u32 power_on;
	__u32 auth_lower;
	__u32 auth_upper;
	__u32 cipher_type;
	__u32 ssid_len;
	__u8  ssid[32];
	__u8  bssid[6];
	__u8  force_bssid;
	__u8  _pad0;
	__u32 key_len;
	__u8  key_data[64];
	__u32 pmk_len;
	__u8  pmk[32];
};

#define MACHO_WIFI_MAX_SCAN_BSS	64U
#define MACHO_WIFI_MAX_IE_LEN	1024U

struct macho_wifi_bss {
	__u8  bssid[6];
	__u16 cap;
	__u32 freq_mhz;
	__s32 rssi_dbm;
	__s32 noise_dbm;
	__u16 beacon_int;
	__u16 ie_len;
	__u8  ssid_len;
	__u8  ssid[32];
	__u8  _pad[7];
	__u8  ie_data[MACHO_WIFI_MAX_IE_LEN];
};

struct macho_wifi_scan_push {
	char  ifname[16];
	__u32 seq;
	__u32 status;
	__u32 count;
	__u32 _pad;
	__u64 bss_ptr;
};

#define MACHO_WIFI_EV_POWER	(1U << 0)
#define MACHO_WIFI_EV_SSID	(1U << 1)
#define MACHO_WIFI_EV_BSSID	(1U << 2)
#define MACHO_WIFI_EV_LINK	(1U << 3)
#define MACHO_WIFI_EV_COUNTRY	(1U << 4)

struct macho_wifi_status {
	char  ifname[16];
	__u32 seq;
	__u32 power_on;
	__u32 associated;
	__s32 assoc_result;
	__u32 freq_mhz;
	__u32 auth_upper;
	__s32 rssi_dbm;
	__s32 noise_dbm;
	__u32 tx_rate_mbps;
	__u32 mcs_index;
	__u8  bssid[6];
	__u8  ssid_len;
	__u8  ssid[32];
	char  country[4];
	__u8  link_down;
	__u8  _pad0[2];
	__u32 events;
	__u16 ie_len;
	__u16 _pad1;
	__u8  ie_data[512];
};

#define MACHO_WIFI_IOC_MAGIC		'W'
#define MACHO_WIFI_IOC_SET_SCAN		_IOW(MACHO_WIFI_IOC_MAGIC, 1, struct macho_wifi_scan_push)
#define MACHO_WIFI_IOC_SET_STATUS	_IOW(MACHO_WIFI_IOC_MAGIC, 2, struct macho_wifi_status)

#endif /* _UAPI_LINUX_MACHO_WIFI_H */
