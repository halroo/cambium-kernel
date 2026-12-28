// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin Apple80211 (SIOCGA80211 / SIOCSA80211) wireless control plane and
 * /dev/macho-wifi user-space bridge for wpa_supplicant / nl80211.
 */

#include <linux/atomic.h>
#include <linux/build_bug.h>
#include <linux/ctype.h>
#include <linux/device.h>
#include <linux/errno.h>
#include <linux/etherdevice.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kstrtox.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/macho_kevent.h>
#include <linux/macho_net.h>
#include <linux/miscdevice.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/poll.h>
#include <linux/rtnetlink.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include <net/net_namespace.h>
#if IS_ENABLED(CONFIG_CFG80211)
#include <net/cfg80211.h>
#endif
#include <uapi/linux/macho_wifi.h>

#define DARWIN_SIOCSA80211	0x802869c8U
#define DARWIN_SIOCGA80211	0xc02869c9U

/* PF_SYSTEM IEEE80211 event class/subclass/codes. */
#define DARWIN_KEV_VENDOR_APPLE		1U
#define DARWIN_KEV_IEEE80211_CLASS	6U
#define DARWIN_KEV_IEEE80211_INFRA_SUB	1U

#define DARWIN_KEV_WIFI_POWER_CHANGED	1U
#define DARWIN_KEV_WIFI_SSID_CHANGED	2U
#define DARWIN_KEV_WIFI_BSSID_CHANGED	3U
#define DARWIN_KEV_WIFI_LINK_CHANGED	4U
#define DARWIN_KEV_WIFI_SCAN_DONE	10U
#define DARWIN_KEV_WIFI_COUNTRY_CHANGED	13U

/* Apple80211 ioctl request selectors. */
#define A80211_IOC_SSID			1
#define A80211_IOC_AUTH_TYPE		2
#define A80211_IOC_CIPHER_KEY		3
#define A80211_IOC_CHANNEL		4
#define A80211_IOC_POWERSAVE		5
#define A80211_IOC_PROTMODE		6
#define A80211_IOC_TXPOWER		7
#define A80211_IOC_RATE			8
#define A80211_IOC_BSSID		9
#define A80211_IOC_SCAN_REQ		10
#define A80211_IOC_SCAN_RESULT		11
#define A80211_IOC_CARD_CAPABILITIES	12
#define A80211_IOC_STATE		13
#define A80211_IOC_PHY_MODE		14
#define A80211_IOC_OP_MODE		15
#define A80211_IOC_RSSI			16
#define A80211_IOC_NOISE		17
#define A80211_IOC_INT_MIT		18
#define A80211_IOC_POWER		19
#define A80211_IOC_ASSOCIATE		20
#define A80211_IOC_ASSOCIATE_RESULT	21
#define A80211_IOC_DISASSOCIATE		22
#define A80211_IOC_SUPPORTED_CHANNELS	27
#define A80211_IOC_LOCALE		28
#define A80211_IOC_TX_ANTENNA		37
#define A80211_IOC_ANTENNA_DIVERSITY	39
#define A80211_IOC_DRIVER_VERSION	43
#define A80211_IOC_HARDWARE_VERSION	44
#define A80211_IOC_COUNTRY_CODE		51
#define A80211_IOC_MCS			57
#define A80211_IOC_ROAM_THRESH		80
#define A80211_IOC_SCAN_REQ_MULTIPLE	86
#define A80211_IOC_CURRENT_NETWORK	103
#define A80211_IOC_LINK_CHANGED_DATA	156
#define A80211_IOC_MCS_VHT		195

/* Channel flags (APPLE80211_C_FLAG_*). */
#define A80211_C_FLAG_20MHZ		0x0002U
#define A80211_C_FLAG_40MHZ		0x0004U
#define A80211_C_FLAG_2GHZ		0x0008U
#define A80211_C_FLAG_5GHZ		0x0010U
#define A80211_C_FLAG_ACTIVE		0x0080U
#define A80211_C_FLAG_DFS		0x0100U
#define A80211_C_FLAG_80MHZ		0x0400U
#define A80211_C_FLAG_6GHZ		0x2000U

struct darwin_apple80211req {
	char req_if_name[16];
	s32  req_type;
	s32  req_val;
	u32  req_len;
	u32  _pad;
	u64  req_data;
};
static_assert(sizeof(struct darwin_apple80211req) == 40);

struct darwin_a80211_channel {
	u32 version;
	u32 channel;
	u32 flags;
};
static_assert(sizeof(struct darwin_a80211_channel) == 12);

struct darwin_a80211_channel_data {
	u32 version;
	struct darwin_a80211_channel channel;
};
static_assert(sizeof(struct darwin_a80211_channel_data) == 16);

struct darwin_a80211_sup_channel_data {
	u32 version;
	u32 num_channels;
	struct darwin_a80211_channel supported_channels[400];
	u8  _pad[16];
};
static_assert(sizeof(struct darwin_a80211_sup_channel_data) == 0x12d8);

struct darwin_a80211_power_data {
	u32 version;
	u32 num_radios;
	u32 power_state[4];
};
static_assert(sizeof(struct darwin_a80211_power_data) == 24);

struct darwin_a80211_state_data {
	u32 version;
	u32 state;
};
static_assert(sizeof(struct darwin_a80211_state_data) == 8);

struct darwin_a80211_phymode_data {
	u32 version;
	u32 phy_mode;
	u32 active_phy_mode;
};
static_assert(sizeof(struct darwin_a80211_phymode_data) == 12);

struct darwin_a80211_authtype_data {
	u32 version;
	u32 authtype_lower;
	u32 authtype_upper;
	u32 authtype_ext;
};
static_assert(sizeof(struct darwin_a80211_authtype_data) == 16);

struct darwin_a80211_rssi_data {
	u32 version;
	u32 num_radios;
	u32 rssi_unit;
	s32 rssi[4];
	s32 aggregate_rssi;
	s32 rssi_ext[4];
	s32 aggregate_rssi_ext;
};
static_assert(sizeof(struct darwin_a80211_rssi_data) == 52);

struct darwin_a80211_mcs_vht_data {
	u32 version;
	u32 index;
	u32 nss;
	u32 bw;
	u32 guard_interval;
};
static_assert(sizeof(struct darwin_a80211_mcs_vht_data) == 20);

struct darwin_a80211_scan_result {
	u32 version;
	struct darwin_a80211_channel asr_channel;
	s16 asr_noise_valid;
	s16 asr_noise;
	s16 asr_snr;
	s16 asr_rssi;
	u16 asr_beacon_int;
	u16 asr_cap;
	u8  asr_bssid[6];
	u8  asr_nrates;
	u8  _pad0;
	u32 asr_rates[15];
	u8  asr_ssid_len;
	u8  asr_ssid[32];
	u8  _pad1[3];
	u32 asr_age;
	u16 asr_flags;
	u16 asr_ie_len;
	u8  asr_ie_data[2048];
	char asr_uuid[64];
	u32 _pad2;
	u64 asr_timestamp;
	u8  asr_ext_flags;
	u8  _pad3[3];
	u32 asr_ext_rsn;
};
static_assert(sizeof(struct darwin_a80211_scan_result) == 0x8e0);
static_assert(offsetof(struct darwin_a80211_scan_result, asr_ie_data) == 0x8c);

struct darwin_a80211_key {
	u32 version;
	u32 key_len;
	u32 key_cipher_type;
	u16 key_flags;
	u16 key_index;
	u8  key_data[64];
	u8  key_rsc_ea_pad[68];
};
static_assert(sizeof(struct darwin_a80211_key) == 0x94);

struct darwin_a80211_assoc_data {
	u32 version;
	u16 ad_mode;
	u16 _pad0;
	u32 ad_auth_lower;
	u32 ad_auth_upper;
	u32 ad_ssid_len;
	u8  ad_ssid[32];
	u8  ad_bssid[6];
	u16 _pad1;
	struct darwin_a80211_key ad_key;
	u16 ad_rsn_ie_len;
	u8  ad_rsn_ie[257];
	u8  ad_flags[5];
	u32 ad_pmk_len;
	u8  ad_pmk[32];
	u32 ad_ext_auth_flags;
	u8  ad_priv_mac[6];
	u8  ad_tail[0x186];
};
static_assert(sizeof(struct darwin_a80211_assoc_data) == 0x38c);
static_assert(offsetof(struct darwin_a80211_assoc_data, ad_key) == 0x3c);
static_assert(offsetof(struct darwin_a80211_assoc_data, ad_flags) == 0x1d3);
static_assert(offsetof(struct darwin_a80211_assoc_data, ad_pmk) == 0x1dc);

struct macho_wifi_cmd_item {
	struct list_head node;
	struct macho_wifi_cmd cmd;
};

struct macho_wifi_iface {
	struct list_head node;
	char name[IFNAMSIZ];
	u32  generation;
	bool power_on;
	bool associated;
	bool link_down;
	u32  auth_lower;
	u32  auth_upper;
	u32  freq_mhz;
	u32  channel;
	u32  channel_flags;
	s32  rssi_dbm;
	s32  noise_dbm;
	u32  tx_rate_mbps;
	u32  mcs_index;
	s32  assoc_result;
	u8   bssid[ETH_ALEN];
	u8   ssid_len;
	u8   ssid[32];
	char country[4];
	u16  assoc_ie_len;
	u8   assoc_ie[512];
	u32  scan_seq_done;
	u32  scan_count;
	u32  scan_cursor;
	struct darwin_a80211_scan_result *scan_results;
};

struct macho_wifi_state_snap {
	u8  power_on;
	u8  associated;
	u8  link_down;
	u8  ssid_len;
	s32 assoc_result;
	u32 freq_mhz;
	u32 channel;
	u32 channel_flags;
	u32 auth_upper;
	s32 rssi_dbm;
	s32 noise_dbm;
	u32 tx_rate_mbps;
	u32 mcs_index;
	u8  bssid[ETH_ALEN];
	u16 assoc_ie_len;
	u8  ssid[32];
	char country[4];
	u8  assoc_ie[512];
};

struct darwin_net_event_data {
	u32 if_family;
	u32 if_unit;
	char if_name[16];
};

static_assert(sizeof(struct darwin_net_event_data) == 24);

static DEFINE_MUTEX(macho_wifi_lock);
static LIST_HEAD(macho_wifi_ifaces);
static LIST_HEAD(macho_wifi_cmd_queue);
static DECLARE_WAIT_QUEUE_HEAD(macho_wifi_daemon_wq);
static DECLARE_WAIT_QUEUE_HEAD(macho_wifi_client_wq);
static atomic_t macho_wifi_daemon_open = ATOMIC_INIT(0);
static u32 macho_wifi_next_seq = 1;

static void macho_wifi_freq_to_channel(u32 freq, u32 *ch_out, u32 *flags_out)
{
	u32 ch = 1, flags = A80211_C_FLAG_2GHZ | A80211_C_FLAG_20MHZ | A80211_C_FLAG_ACTIVE;

	if (freq == 2484) {
		ch = 14;
	} else if (freq >= 2412 && freq < 2484) {
		ch = (freq - 2407) / 5;
	} else if (freq >= 5180 && freq <= 5885) {
		ch = (freq - 5000) / 5;
		flags = A80211_C_FLAG_5GHZ | A80211_C_FLAG_20MHZ | A80211_C_FLAG_ACTIVE;
	} else if (freq >= 5955 && freq <= 7115) {
		ch = (freq - 5950) / 5;
		flags = A80211_C_FLAG_6GHZ | A80211_C_FLAG_20MHZ | A80211_C_FLAG_ACTIVE;
	}
	*ch_out = ch;
	*flags_out = flags;
}

static void macho_wifi_post_event(const char *ifname, u32 code)
{
	struct {
		struct darwin_net_event_data link;
		u32 val;
	} ev = {
		.link.if_family = 2U, /* IFNET_FAMILY_ETHERNET */
	};
	size_t len = strnlen(ifname, IFNAMSIZ - 1);
	size_t base = len;

	while (base && isdigit(ifname[base - 1]))
		base--;
	while (base + 1 < len && ifname[base] == '0')
		base++;
	if (base < len) {
		if (kstrtou32(ifname + base, 10, &ev.link.if_unit)) {
			base = len - 1;
			ev.link.if_unit = ifname[base] - '0';
		}
		memcpy(ev.link.if_name, ifname, base);
	} else {
		strscpy(ev.link.if_name, ifname[0] ? ifname : "en",
			sizeof(ev.link.if_name));
	}

	macho_kevent_post_raw(&init_net, DARWIN_KEV_VENDOR_APPLE,
			      DARWIN_KEV_IEEE80211_CLASS,
			      DARWIN_KEV_IEEE80211_INFRA_SUB,
			      code, &ev, sizeof(ev));
}

static void macho_wifi_snapshot_iface(const struct macho_wifi_iface *iface,
				      struct macho_wifi_state_snap *snap)
{
	memset(snap, 0, sizeof(*snap));
	snap->power_on = iface->power_on ? 1 : 0;
	snap->associated = iface->associated ? 1 : 0;
	snap->link_down = iface->link_down ? 1 : 0;
	snap->ssid_len = iface->ssid_len;
	snap->assoc_result = iface->assoc_result;
	snap->freq_mhz = iface->freq_mhz;
	snap->channel = iface->channel;
	snap->channel_flags = iface->channel_flags;
	snap->auth_upper = iface->auth_upper;
	snap->rssi_dbm = iface->rssi_dbm;
	snap->noise_dbm = iface->noise_dbm;
	snap->tx_rate_mbps = iface->tx_rate_mbps;
	snap->mcs_index = iface->mcs_index;
	memcpy(snap->bssid, iface->bssid, ETH_ALEN);
	if (iface->ssid_len)
		memcpy(snap->ssid, iface->ssid, iface->ssid_len);
	memcpy(snap->country, iface->country, sizeof(snap->country));
	snap->assoc_ie_len = iface->assoc_ie_len;
	if (iface->assoc_ie_len)
		memcpy(snap->assoc_ie, iface->assoc_ie, iface->assoc_ie_len);
}

static struct macho_wifi_iface *macho_wifi_get_iface_locked(const char *ifname)
{
	struct macho_wifi_iface *iface;

	list_for_each_entry(iface, &macho_wifi_ifaces, node) {
		if (!strcmp(iface->name, ifname))
			return iface;
	}
	iface = kzalloc(sizeof(*iface), GFP_KERNEL);
	if (!iface)
		return NULL;
	strscpy(iface->name, ifname, sizeof(iface->name));
	iface->generation = 1;
	iface->power_on = true;
	iface->auth_lower = 1;
	iface->freq_mhz = 2412;
	iface->channel = 1;
	iface->channel_flags = A80211_C_FLAG_2GHZ | A80211_C_FLAG_20MHZ | A80211_C_FLAG_ACTIVE;
	iface->rssi_dbm = -55;
	iface->noise_dbm = -92;
	iface->tx_rate_mbps = 144;
	iface->mcs_index = 7;
	strscpy(iface->country, "US", sizeof(iface->country));
	list_add_tail(&iface->node, &macho_wifi_ifaces);
	return iface;
}

static u32 macho_wifi_enqueue_cmd_locked(const struct macho_wifi_cmd *tmpl)
{
	struct macho_wifi_cmd_item *item;
	u32 seq;

	if (atomic_read(&macho_wifi_daemon_open) <= 0)
		return 0;
	item = kzalloc(sizeof(*item), GFP_KERNEL);
	if (!item)
		return 0;
	seq = macho_wifi_next_seq++;
	if (!seq)
		seq = macho_wifi_next_seq++;
	item->cmd = *tmpl;
	item->cmd.seq = seq;
	list_add_tail(&item->node, &macho_wifi_cmd_queue);
	wake_up_interruptible(&macho_wifi_daemon_wq);
	return seq;
}

static void macho_wifi_fill_scan_result(struct darwin_a80211_scan_result *dst,
					const struct macho_wifi_bss *src)
{
	static const u32 basic_rates[] = { 1, 2, 5, 11, 6, 9, 12, 18, 24, 36, 48, 54 };
	u32 ch, flags;
	s16 rssi = clamp_t(s32, src->rssi_dbm ?: -55, -100, -10);
	s16 noise = clamp_t(s32, src->noise_dbm ?: -92, -110, -50);
	u16 ie_len = min_t(u16, src->ie_len, sizeof(dst->asr_ie_data));

	memset(dst, 0, sizeof(*dst));
	macho_wifi_freq_to_channel(src->freq_mhz ?: 2412, &ch, &flags);
	dst->version = 1;
	dst->asr_channel.version = 1;
	dst->asr_channel.channel = ch;
	dst->asr_channel.flags = flags;
	dst->asr_noise_valid = 1;
	dst->asr_noise = noise;
	dst->asr_rssi = rssi;
	dst->asr_snr = max_t(s16, 1, rssi - noise);
	dst->asr_beacon_int = src->beacon_int ?: 100;
	dst->asr_cap = src->cap ?: 0x0401;
	memcpy(dst->asr_bssid, src->bssid, ETH_ALEN);
	dst->asr_nrates = ARRAY_SIZE(basic_rates);
	memcpy(dst->asr_rates, basic_rates, sizeof(basic_rates));
	dst->asr_ssid_len = min_t(u8, src->ssid_len, sizeof(dst->asr_ssid));
	memcpy(dst->asr_ssid, src->ssid, dst->asr_ssid_len);
	dst->asr_age = 0;
	dst->asr_flags = 1;
	dst->asr_ie_len = ie_len;
	if (ie_len)
		memcpy(dst->asr_ie_data, src->ie_data, ie_len);
	dst->asr_timestamp = ktime_get_boottime_ns() / 1000ULL;
}

static void macho_wifi_fill_supported_channels(struct net_device *dev,
					       struct darwin_a80211_sup_channel_data *sup)
{
	static const u32 fallback_2g[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
	static const u32 fallback_5g[] = { 36, 40, 44, 48, 149, 153, 157, 161, 165 };
	u32 n = 0;

	memset(sup, 0, sizeof(*sup));
	sup->version = 1;
#if IS_ENABLED(CONFIG_CFG80211)
	if (dev->ieee80211_ptr && dev->ieee80211_ptr->wiphy) {
		struct wiphy *wiphy = dev->ieee80211_ptr->wiphy;

		for (int band = 0; band < NUM_NL80211_BANDS; band++) {
			struct ieee80211_supported_band *sband = wiphy->bands[band];

			if (!sband)
				continue;
			for (int i = 0; i < sband->n_channels && n < 400; i++) {
				struct ieee80211_channel *c = &sband->channels[i];
				u32 ch, flags;

				if (c->flags & IEEE80211_CHAN_DISABLED)
					continue;
				macho_wifi_freq_to_channel(c->center_freq, &ch, &flags);
				if (c->flags & IEEE80211_CHAN_NO_IR)
					flags &= ~A80211_C_FLAG_ACTIVE;
				if (c->flags & IEEE80211_CHAN_RADAR)
					flags |= A80211_C_FLAG_DFS;
				sup->supported_channels[n].version = 1;
				sup->supported_channels[n].channel = c->hw_value ?: ch;
				sup->supported_channels[n].flags = flags;
				n++;
			}
		}
	}
#endif
	if (!n) {
		for (size_t i = 0; i < ARRAY_SIZE(fallback_2g); i++, n++) {
			sup->supported_channels[n].version = 1;
			sup->supported_channels[n].channel = fallback_2g[i];
			sup->supported_channels[n].flags =
				A80211_C_FLAG_2GHZ | A80211_C_FLAG_20MHZ | A80211_C_FLAG_ACTIVE;
		}
		for (size_t i = 0; i < ARRAY_SIZE(fallback_5g); i++, n++) {
			sup->supported_channels[n].version = 1;
			sup->supported_channels[n].channel = fallback_5g[i];
			sup->supported_channels[n].flags =
				A80211_C_FLAG_5GHZ | A80211_C_FLAG_20MHZ | A80211_C_FLAG_ACTIVE;
		}
	}
	sup->num_channels = n;
}

static long macho_wifi_handle_get(struct net_device *dev, struct darwin_apple80211req *req,
				  void __user *uarg)
{
	void __user *udata = u64_to_user_ptr(req->req_data);
	struct macho_wifi_iface *iface;
	long err = 0;

	mutex_lock(&macho_wifi_lock);
	iface = macho_wifi_get_iface_locked(dev->name);
	if (!iface) {
		mutex_unlock(&macho_wifi_lock);
		return -ENOMEM;
	}

	switch (req->req_type) {
	case A80211_IOC_CARD_CAPABILITIES: {
		u8 caps[21] = {};
		bool has_sae = false;

		if (!udata || req->req_len < sizeof(caps)) {
			err = -EINVAL;
			break;
		}
#if IS_ENABLED(CONFIG_CFG80211)
		if (dev->ieee80211_ptr && dev->ieee80211_ptr->wiphy) {
			struct wiphy *wiphy = dev->ieee80211_ptr->wiphy;

			has_sae = (wiphy->features & NL80211_FEATURE_SAE) ||
				  wiphy_ext_feature_isset(wiphy,
							  NL80211_EXT_FEATURE_SAE_OFFLOAD);
		}
#endif
		/* WEP/TKIP/AES/CCMP + WPA1/WPA2 + multi-SSID scan + MFP (+ WPA3-SAE if wiphy supports it). */
		caps[0] = 0x0f;
		caps[1] = 0x60;
		caps[2] = 0x40;
		caps[6] = 0x01;
		if (has_sae)
			caps[9] = 0x08;
		req->req_len = sizeof(caps);
		if (copy_to_user(udata, caps, sizeof(caps)))
			err = -EFAULT;
		break;
	}
	case A80211_IOC_DRIVER_VERSION:
	case A80211_IOC_HARDWARE_VERSION: {
		char ver[384] = {};
		const char *drv = "cfg80211";
		u32 copy_len;

		if (!udata || !req->req_len) {
			err = -EINVAL;
			break;
		}
		if (dev->dev.parent && dev->dev.parent->driver && dev->dev.parent->driver->name)
			drv = dev->dev.parent->driver->name;
		if (req->req_type == A80211_IOC_DRIVER_VERSION)
			snprintf(ver, sizeof(ver), "%s: Linux 802.11 bridge 1.0", drv);
		else
			snprintf(ver, sizeof(ver), "%s (%s)", drv, dev->name);
		copy_len = min_t(u32, req->req_len, sizeof(ver));
		ver[copy_len - 1] = '\0';
		if (copy_to_user(udata, ver, copy_len))
			err = -EFAULT;
		break;
	}
	case A80211_IOC_POWER: {
		struct darwin_a80211_power_data pwr = {
			.version = 1,
			.num_radios = 1,
			.power_state = { iface->power_on ? 1U : 0U, 0, 0, 0 },
		};

		if (!udata || req->req_len < sizeof(pwr)) {
			err = -EINVAL;
			break;
		}
		if (copy_to_user(udata, &pwr, sizeof(pwr)))
			err = -EFAULT;
		break;
	}
	case A80211_IOC_STATE: {
		struct darwin_a80211_state_data st = {
			.version = 1,
			.state = (!iface->power_on) ? 0U : (iface->associated ? 4U : 0U),
		};

		if (!udata || req->req_len < sizeof(st)) {
			err = -EINVAL;
			break;
		}
		if (copy_to_user(udata, &st, sizeof(st)))
			err = -EFAULT;
		break;
	}
	case A80211_IOC_OP_MODE:
		req->req_val = iface->power_on ? 1 : 0; /* 1 = APPLE80211_M_STA */
		break;
	case A80211_IOC_PHY_MODE: {
		struct darwin_a80211_phymode_data phy = {
			.version = 1,
			.phy_mode = 0x19eU, /* 11a/b/g/n/ac/ax */
			.active_phy_mode = iface->associated ?
				(iface->freq_mhz >= 5000 ? 0x80U : 0x10U) : 0x01U,
		};

		if (!udata || req->req_len < sizeof(phy)) {
			err = -EINVAL;
			break;
		}
		if (copy_to_user(udata, &phy, sizeof(phy)))
			err = -EFAULT;
		break;
	}
	case A80211_IOC_SSID:
		if (!iface->associated || !iface->ssid_len) {
			req->req_len = 0;
			err = -ENOTCONN;
			break;
		}
		if (!udata || req->req_len < iface->ssid_len) {
			err = -EINVAL;
			break;
		}
		req->req_len = iface->ssid_len;
		if (copy_to_user(udata, iface->ssid, iface->ssid_len))
			err = -EFAULT;
		break;
	case A80211_IOC_BSSID:
		if (!iface->associated || is_zero_ether_addr(iface->bssid)) {
			err = -ENOTCONN;
			break;
		}
		if (!udata || req->req_len < ETH_ALEN) {
			err = -EINVAL;
			break;
		}
		req->req_len = ETH_ALEN;
		if (copy_to_user(udata, iface->bssid, ETH_ALEN))
			err = -EFAULT;
		break;
	case A80211_IOC_AUTH_TYPE: {
		struct darwin_a80211_authtype_data auth = {
			.version = 1,
			.authtype_lower = iface->auth_lower ?: 1U,
			.authtype_upper = iface->associated ? iface->auth_upper : 0U,
			.authtype_ext = 0,
		};

		if (!udata || req->req_len < sizeof(auth)) {
			err = -EINVAL;
			break;
		}
		if (copy_to_user(udata, &auth, sizeof(auth)))
			err = -EFAULT;
		break;
	}
	case A80211_IOC_CHANNEL: {
		struct darwin_a80211_channel_data ch = {
			.version = 1,
			.channel = {
				.version = 1,
				.channel = iface->channel ?: 1U,
				.flags = iface->channel_flags ?:
					(A80211_C_FLAG_2GHZ | A80211_C_FLAG_20MHZ | A80211_C_FLAG_ACTIVE),
			},
		};

		if (!udata || req->req_len < sizeof(ch)) {
			err = -EINVAL;
			break;
		}
		if (copy_to_user(udata, &ch, sizeof(ch)))
			err = -EFAULT;
		break;
	}
	case A80211_IOC_SUPPORTED_CHANNELS: {
		struct darwin_a80211_sup_channel_data *sup;
		u32 copy_len;

		if (!udata || req->req_len < 8) {
			err = -EINVAL;
			break;
		}
		sup = kzalloc(sizeof(*sup), GFP_KERNEL);
		if (!sup) {
			err = -ENOMEM;
			break;
		}
		macho_wifi_fill_supported_channels(dev, sup);
		copy_len = min_t(u32, req->req_len, sizeof(*sup));
		if (copy_to_user(udata, sup, copy_len))
			err = -EFAULT;
		kfree(sup);
		break;
	}
	case A80211_IOC_RSSI:
	case A80211_IOC_NOISE: {
		s32 val = (req->req_type == A80211_IOC_RSSI) ?
			(iface->associated ? iface->rssi_dbm : -100) : iface->noise_dbm;
		struct darwin_a80211_rssi_data rd = {
			.version = 1,
			.num_radios = 1,
			.rssi_unit = 0,
			.rssi = { val, 0, 0, 0 },
			.aggregate_rssi = val,
			.rssi_ext = { val, 0, 0, 0 },
			.aggregate_rssi_ext = val,
		};

		if (!udata || req->req_len < sizeof(rd)) {
			err = -EINVAL;
			break;
		}
		if (copy_to_user(udata, &rd, sizeof(rd)))
			err = -EFAULT;
		break;
	}
	case A80211_IOC_RATE:
		req->req_val = iface->associated ? (s32)iface->tx_rate_mbps : 0;
		break;
	case A80211_IOC_MCS:
		req->req_val = iface->associated ? (s32)iface->mcs_index : 0;
		break;
	case A80211_IOC_MCS_VHT: {
		struct darwin_a80211_mcs_vht_data vht = {
			.version = 1,
			.index = iface->associated ? iface->mcs_index : 0,
			.nss = 2,
			.bw = (iface->channel_flags & A80211_C_FLAG_80MHZ) ? 80 : 20,
			.guard_interval = 400,
		};

		if (!udata || req->req_len < sizeof(vht)) {
			err = -EINVAL;
			break;
		}
		if (copy_to_user(udata, &vht, sizeof(vht)))
			err = -EFAULT;
		break;
	}
	case A80211_IOC_COUNTRY_CODE: {
		char cc[4] = {};
		u32 copy_len;

		if (!udata || req->req_len < 3) {
			err = -EINVAL;
			break;
		}
		memcpy(cc, iface->country, 3);
		copy_len = min_t(u32, req->req_len, 3U);
		if (copy_to_user(udata, cc, copy_len))
			err = -EFAULT;
		break;
	}
	case A80211_IOC_SCAN_RESULT: {
		struct darwin_a80211_scan_result *entry;
		char caller_uuid[64] = {};
		u32 copy_len;

		if (!udata || req->req_len < offsetof(struct darwin_a80211_scan_result, asr_ie_data)) {
			err = -EINVAL;
			break;
		}
		if (!iface->scan_results || iface->scan_cursor >= iface->scan_count) {
			iface->scan_cursor = 0;
			err = -EIO; /* Mandatory end-of-scan sentinel for IO80211.framework */
			break;
		}
		entry = kmemdup(&iface->scan_results[iface->scan_cursor], sizeof(*entry), GFP_KERNEL);
		if (!entry) {
			err = -ENOMEM;
			break;
		}
		iface->scan_cursor++;
		if (req->req_len >= offsetof(struct darwin_a80211_scan_result, _pad2)) {
			if (!copy_from_user(caller_uuid,
					    (const u8 __user *)udata +
					    offsetof(struct darwin_a80211_scan_result, asr_uuid),
					    sizeof(caller_uuid)) && caller_uuid[0])
				memcpy(entry->asr_uuid, caller_uuid, sizeof(entry->asr_uuid));
		}
		copy_len = min_t(u32, req->req_len, sizeof(*entry));
		if (copy_to_user(udata, entry, copy_len))
			err = -EFAULT;
		kfree(entry);
		break;
	}
	case A80211_IOC_CURRENT_NETWORK: {
		struct darwin_a80211_scan_result *cur;
		struct macho_wifi_bss *synth;
		u32 copy_len;

		if (!iface->associated) {
			err = -ENOTCONN;
			break;
		}
		if (!udata || req->req_len < offsetof(struct darwin_a80211_scan_result, asr_ie_data)) {
			err = -EINVAL;
			break;
		}
		cur = kzalloc(sizeof(*cur), GFP_KERNEL);
		synth = kzalloc(sizeof(*synth), GFP_KERNEL);
		if (!cur || !synth) {
			kfree(cur);
			kfree(synth);
			err = -ENOMEM;
			break;
		}
		memcpy(synth->bssid, iface->bssid, ETH_ALEN);
		synth->cap = iface->auth_upper ? 0x0411 : 0x0401;
		synth->freq_mhz = iface->freq_mhz ?: 2412;
		synth->rssi_dbm = iface->rssi_dbm;
		synth->noise_dbm = iface->noise_dbm;
		synth->beacon_int = 100;
		synth->ssid_len = iface->ssid_len;
		memcpy(synth->ssid, iface->ssid, iface->ssid_len);
		synth->ie_len = min_t(u16, iface->assoc_ie_len, sizeof(synth->ie_data));
		if (synth->ie_len)
			memcpy(synth->ie_data, iface->assoc_ie, synth->ie_len);
		macho_wifi_fill_scan_result(cur, synth);
		copy_len = min_t(u32, req->req_len, sizeof(*cur));
		if (copy_to_user(udata, cur, copy_len))
			err = -EFAULT;
		kfree(synth);
		kfree(cur);
		break;
	}
	case A80211_IOC_ASSOCIATE_RESULT:
		req->req_val = iface->assoc_result;
		break;
	case A80211_IOC_LINK_CHANGED_DATA: {
		struct {
			u8  is_link_down;
			u8  _pad[3];
			s32 rssi;
			s32 snr;
			s32 nf;
			u32 cca;
			u32 reason;
			u64 timestamp;
		} ldata = {
			.is_link_down = iface->link_down ? 1 : 0,
			.rssi = iface->rssi_dbm,
			.snr = max_t(s32, 0, iface->rssi_dbm - iface->noise_dbm),
			.nf = iface->noise_dbm,
			.timestamp = ktime_get_boottime_ns() / 1000ULL,
		};
		u32 copy_len;

		if (!udata || !req->req_len) {
			err = -EINVAL;
			break;
		}
		copy_len = min_t(u32, req->req_len, sizeof(ldata));
		if (copy_to_user(udata, &ldata, copy_len))
			err = -EFAULT;
		break;
	}
	case A80211_IOC_POWERSAVE:
	case A80211_IOC_PROTMODE:
	case A80211_IOC_INT_MIT:
		req->req_val = 0;
		break;
	case A80211_IOC_TXPOWER:
		req->req_val = 20;
		break;
	case A80211_IOC_LOCALE:
	case A80211_IOC_TX_ANTENNA:
	case A80211_IOC_ANTENNA_DIVERSITY:
		req->req_val = 1;
		break;
	case A80211_IOC_ROAM_THRESH:
		req->req_val = -75;
		break;
	default:
		err = -EOPNOTSUPP;
		break;
	}
	mutex_unlock(&macho_wifi_lock);

	if (!err && copy_to_user(uarg, req, sizeof(*req)))
		return -EFAULT;
	return err;
}

static long macho_wifi_handle_set(struct net_device *dev, const struct darwin_apple80211req *req)
{
	const void __user *udata = u64_to_user_ptr(req->req_data);
	struct macho_wifi_iface *iface;
	struct macho_wifi_cmd cmd = {};

	strscpy(cmd.ifname, dev->name, sizeof(cmd.ifname));

	switch (req->req_type) {
	case A80211_IOC_POWER: {
		struct darwin_a80211_power_data pwr;
		bool new_power = false;

		if (!udata || req->req_len < sizeof(pwr))
			return -EINVAL;
		if (copy_from_user(&pwr, udata, sizeof(pwr)))
			return -EFAULT;
		for (u32 i = 0; i < min_t(u32, pwr.num_radios ?: 1U, 4U); i++) {
			if (pwr.power_state[i])
				new_power = true;
		}
		bool changed;

		mutex_lock(&macho_wifi_lock);
		iface = macho_wifi_get_iface_locked(dev->name);
		if (!iface) {
			mutex_unlock(&macho_wifi_lock);
			return -ENOMEM;
		}
		changed = iface->power_on != new_power;
		iface->power_on = new_power;
		if (!new_power) {
			iface->associated = false;
			iface->link_down = true;
			iface->assoc_result = 0;
		}
		if (changed)
			iface->generation++;
		cmd.cmd = MACHO_WIFI_CMD_POWER;
		cmd.power_on = new_power ? 1U : 0U;
		(void)macho_wifi_enqueue_cmd_locked(&cmd);
		mutex_unlock(&macho_wifi_lock);
		if (changed)
			macho_wifi_post_event(dev->name, DARWIN_KEV_WIFI_POWER_CHANGED);
		return 0;
	}
	case A80211_IOC_SCAN_REQ:
	case A80211_IOC_SCAN_REQ_MULTIPLE: {
		u32 seq;

		if (req->req_type == A80211_IOC_SCAN_REQ && udata && req->req_len >= 0x34) {
			struct {
				u32 version;
				u32 bss_type;
				u8  bssid[6];
				u16 _pad0;
				u32 ssid_len;
				u8  ssid[32];
			} hdr;

			if (copy_from_user(&hdr, udata, sizeof(hdr)))
				return -EFAULT;
			cmd.ssid_len = min_t(u32, hdr.ssid_len, 32U);
			memcpy(cmd.ssid, hdr.ssid, cmd.ssid_len);
		} else if (req->req_type == A80211_IOC_SCAN_REQ_MULTIPLE &&
			   udata && req->req_len >= 0x34) {
			struct {
				u32 version;
				u32 bss_type;
				u32 ssid_count;
				u32 e0_ver;
				u32 e0_len;
				u8  e0_ssid[32];
			} mhdr;

			if (copy_from_user(&mhdr, udata, sizeof(mhdr)))
				return -EFAULT;
			if (mhdr.ssid_count > 1 && mhdr.e0_len <= 32) {
				cmd.ssid_len = mhdr.e0_len;
				memcpy(cmd.ssid, mhdr.e0_ssid, cmd.ssid_len);
			}
		}

		mutex_lock(&macho_wifi_lock);
		iface = macho_wifi_get_iface_locked(dev->name);
		if (!iface) {
			mutex_unlock(&macho_wifi_lock);
			return -ENOMEM;
		}
		if (!iface->power_on) {
			mutex_unlock(&macho_wifi_lock);
			return -ENETDOWN;
		}
		iface->scan_cursor = 0;
		cmd.cmd = MACHO_WIFI_CMD_SCAN;
		seq = macho_wifi_enqueue_cmd_locked(&cmd);
		mutex_unlock(&macho_wifi_lock);

		if (seq) {
			(void)wait_event_interruptible_timeout(
				macho_wifi_client_wq,
				({
					bool done;
					mutex_lock(&macho_wifi_lock);
					done = (s32)(iface->scan_seq_done - seq) >= 0;
					mutex_unlock(&macho_wifi_lock);
					done;
				}),
				msecs_to_jiffies(10000));
		} else {
			macho_wifi_post_event(dev->name, DARWIN_KEV_WIFI_SCAN_DONE);
		}
		return 0;
	}
	case A80211_IOC_ASSOCIATE: {
		struct darwin_a80211_assoc_data *ad;
		u32 copy_len;

		if (!udata || req->req_len < 0x1fc)
			return -EINVAL;
		ad = kzalloc(sizeof(*ad), GFP_KERNEL);
		if (!ad)
			return -ENOMEM;
		copy_len = min_t(u32, req->req_len, sizeof(*ad));
		if (copy_from_user(ad, udata, copy_len)) {
			kfree(ad);
			return -EFAULT;
		}
		cmd.cmd = MACHO_WIFI_CMD_ASSOC;
		cmd.auth_lower = ad->ad_auth_lower ?: 1U;
		cmd.auth_upper = ad->ad_auth_upper;
		cmd.cipher_type = ad->ad_key.key_cipher_type;
		cmd.ssid_len = min_t(u32, ad->ad_ssid_len, 32U);
		memcpy(cmd.ssid, ad->ad_ssid, cmd.ssid_len);
		memcpy(cmd.bssid, ad->ad_bssid, ETH_ALEN);
		cmd.force_bssid = (ad->ad_flags[0] & 0x20) ? 1 : 0;
		cmd.key_len = min_t(u32, ad->ad_key.key_len, sizeof(cmd.key_data));
		memcpy(cmd.key_data, ad->ad_key.key_data, cmd.key_len);
		cmd.pmk_len = min_t(u32, ad->ad_pmk_len, sizeof(cmd.pmk));
		memcpy(cmd.pmk, ad->ad_pmk, cmd.pmk_len);
		kfree(ad);

		mutex_lock(&macho_wifi_lock);
		iface = macho_wifi_get_iface_locked(dev->name);
		if (!iface) {
			mutex_unlock(&macho_wifi_lock);
			return -ENOMEM;
		}
		if (!iface->power_on) {
			mutex_unlock(&macho_wifi_lock);
			return -ENETDOWN;
		}
		iface->assoc_result = 0; /* In progress; IO80211 polls ASSOCIATE_RESULT(21). */
		if (!macho_wifi_enqueue_cmd_locked(&cmd))
			iface->assoc_result = 9; /* Timeout / helper unavailable */
		mutex_unlock(&macho_wifi_lock);
		return 0;
	}
	case A80211_IOC_DISASSOCIATE: {
		bool was_assoc;

		if (req->req_len && udata && req->req_len <= 64) {
			u8 tmp[64];

			if (copy_from_user(tmp, udata, req->req_len))
				return -EFAULT;
		}
		mutex_lock(&macho_wifi_lock);
		iface = macho_wifi_get_iface_locked(dev->name);
		if (!iface) {
			mutex_unlock(&macho_wifi_lock);
			return -ENOMEM;
		}
		was_assoc = iface->associated;
		iface->associated = false;
		iface->link_down = true;
		iface->assoc_result = 0;
		iface->ssid_len = 0;
		memset(iface->bssid, 0, ETH_ALEN);
		if (was_assoc)
			iface->generation++;
		cmd.cmd = MACHO_WIFI_CMD_DISASSOC;
		(void)macho_wifi_enqueue_cmd_locked(&cmd);
		mutex_unlock(&macho_wifi_lock);
		if (was_assoc) {
			macho_wifi_post_event(dev->name, DARWIN_KEV_WIFI_BSSID_CHANGED);
			macho_wifi_post_event(dev->name, DARWIN_KEV_WIFI_SSID_CHANGED);
			macho_wifi_post_event(dev->name, DARWIN_KEV_WIFI_LINK_CHANGED);
		}
		return 0;
	}
	case A80211_IOC_CIPHER_KEY:
	case A80211_IOC_AUTH_TYPE:
	case A80211_IOC_POWERSAVE:
	case A80211_IOC_PROTMODE:
	case A80211_IOC_INT_MIT:
	case A80211_IOC_ROAM_THRESH:
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

long macho_wifi_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;
	struct darwin_apple80211req req;
	struct net *net = current->nsproxy->net_ns;
	struct net_device *dev;
	char ifname[IFNAMSIZ];
	long ret;

	if (cmd != DARWIN_SIOCGA80211 && cmd != DARWIN_SIOCSA80211)
		return -ENOTTY;
	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;
	memcpy(ifname, req.req_if_name, IFNAMSIZ - 1);
	ifname[IFNAMSIZ - 1] = '\0';

	dev = dev_get_by_name(net, ifname);
	if (!dev)
		return -ENXIO;
	if (!macho_netdev_is_wifi(dev)) {
		dev_put(dev);
		return -EOPNOTSUPP;
	}
	if (cmd == DARWIN_SIOCGA80211)
		ret = macho_wifi_handle_get(dev, &req, uarg);
	else
		ret = macho_wifi_handle_set(dev, &req);
	dev_put(dev);
	return ret;
}

/* /dev/macho-wifi control device for darwin-netd */
static int macho_wifi_dev_open(struct inode *inode, struct file *file)
{
	atomic_inc(&macho_wifi_daemon_open);
	return 0;
}

static int macho_wifi_dev_release(struct inode *inode, struct file *file)
{
	if (atomic_dec_and_test(&macho_wifi_daemon_open)) {
		struct macho_wifi_cmd_item *item, *tmp;

		mutex_lock(&macho_wifi_lock);
		list_for_each_entry_safe(item, tmp, &macho_wifi_cmd_queue, node) {
			list_del(&item->node);
			kfree(item);
		}
		mutex_unlock(&macho_wifi_lock);
		wake_up_all(&macho_wifi_client_wq);
	}
	return 0;
}

static __poll_t macho_wifi_dev_poll(struct file *file, poll_table *wait)
{
	__poll_t mask = 0;

	poll_wait(file, &macho_wifi_daemon_wq, wait);
	mutex_lock(&macho_wifi_lock);
	if (!list_empty(&macho_wifi_cmd_queue))
		mask |= EPOLLIN | EPOLLRDNORM;
	mutex_unlock(&macho_wifi_lock);
	return mask;
}

static ssize_t macho_wifi_dev_read(struct file *file, char __user *buf,
				   size_t count, loff_t *ppos)
{
	struct macho_wifi_cmd_item *item = NULL;
	int err;

	if (count < sizeof(struct macho_wifi_cmd))
		return -EINVAL;
	for (;;) {
		mutex_lock(&macho_wifi_lock);
		if (!list_empty(&macho_wifi_cmd_queue)) {
			item = list_first_entry(&macho_wifi_cmd_queue,
						struct macho_wifi_cmd_item, node);
			list_del(&item->node);
		}
		mutex_unlock(&macho_wifi_lock);
		if (item)
			break;
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
		err = wait_event_interruptible(macho_wifi_daemon_wq,
					       !list_empty(&macho_wifi_cmd_queue));
		if (err)
			return err;
	}
	if (copy_to_user(buf, &item->cmd, sizeof(item->cmd))) {
		kfree(item);
		return -EFAULT;
	}
	kfree(item);
	return sizeof(struct macho_wifi_cmd);
}

static long macho_wifi_dev_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	switch (cmd) {
	case MACHO_WIFI_IOC_SET_SCAN: {
		struct macho_wifi_scan_push push;
		struct darwin_a80211_scan_result *results = NULL;
		struct macho_wifi_bss *one = NULL;
		struct macho_wifi_iface *iface;
		u32 count;
		char ifname[IFNAMSIZ];

		if (copy_from_user(&push, uarg, sizeof(push)))
			return -EFAULT;
		count = min_t(u32, push.count, MACHO_WIFI_MAX_SCAN_BSS);
		memcpy(ifname, push.ifname, IFNAMSIZ - 1);
		ifname[IFNAMSIZ - 1] = '\0';

		if (count) {
			const struct macho_wifi_bss __user *ubss =
				u64_to_user_ptr(push.bss_ptr);

			results = kcalloc(count, sizeof(*results), GFP_KERNEL);
			one = kmalloc(sizeof(*one), GFP_KERNEL);
			if (!results || !one) {
				kfree(results);
				kfree(one);
				return -ENOMEM;
			}
			for (u32 i = 0; i < count; i++) {
				if (copy_from_user(one, &ubss[i], sizeof(*one))) {
					kfree(results);
					kfree(one);
					return -EFAULT;
				}
				macho_wifi_fill_scan_result(&results[i], one);
			}
			kfree(one);
		}

		mutex_lock(&macho_wifi_lock);
		iface = macho_wifi_get_iface_locked(ifname);
		if (!iface) {
			mutex_unlock(&macho_wifi_lock);
			kfree(results);
			return -ENOMEM;
		}
		kfree(iface->scan_results);
		iface->scan_results = results;
		iface->scan_count = count;
		iface->scan_cursor = 0;
		if (push.seq)
			iface->scan_seq_done = push.seq;
		mutex_unlock(&macho_wifi_lock);

		wake_up_all(&macho_wifi_client_wq);
		macho_wifi_post_event(ifname, DARWIN_KEV_WIFI_SCAN_DONE);
		return 0;
	}
	case MACHO_WIFI_IOC_SET_STATUS: {
		struct macho_wifi_state_snap *before, *after;
		struct macho_wifi_status *st;
		struct macho_wifi_iface *iface;
		char ifname[IFNAMSIZ];
		bool changed;
		u32 events = 0;

		st = memdup_user(uarg, sizeof(*st));
		if (IS_ERR(st))
			return PTR_ERR(st);
		before = kmalloc(sizeof(*before), GFP_KERNEL);
		after = kmalloc(sizeof(*after), GFP_KERNEL);
		if (!before || !after) {
			kfree(before);
			kfree(after);
			kfree(st);
			return -ENOMEM;
		}
		memcpy(ifname, st->ifname, IFNAMSIZ - 1);
		ifname[IFNAMSIZ - 1] = '\0';

		mutex_lock(&macho_wifi_lock);
		iface = macho_wifi_get_iface_locked(ifname);
		if (!iface) {
			mutex_unlock(&macho_wifi_lock);
			kfree(before);
			kfree(after);
			kfree(st);
			return -ENOMEM;
		}
		macho_wifi_snapshot_iface(iface, before);

		iface->power_on = !!st->power_on;
		iface->associated = !!st->associated;
		iface->assoc_result = st->assoc_result;
		if (st->freq_mhz) {
			iface->freq_mhz = st->freq_mhz;
			macho_wifi_freq_to_channel(st->freq_mhz, &iface->channel,
						   &iface->channel_flags);
		}
		iface->auth_upper = st->auth_upper;
		if (st->rssi_dbm)
			iface->rssi_dbm = st->rssi_dbm;
		if (st->noise_dbm)
			iface->noise_dbm = st->noise_dbm;
		if (st->tx_rate_mbps)
			iface->tx_rate_mbps = st->tx_rate_mbps;
		if (st->mcs_index)
			iface->mcs_index = st->mcs_index;
		memcpy(iface->bssid, st->bssid, ETH_ALEN);
		iface->ssid_len = min_t(u8, st->ssid_len, sizeof(iface->ssid));
		memset(iface->ssid, 0, sizeof(iface->ssid));
		memcpy(iface->ssid, st->ssid, iface->ssid_len);
		if (st->country[0])
			memcpy(iface->country, st->country, 3);
		iface->link_down = !!st->link_down;
		iface->assoc_ie_len = min_t(u16, st->ie_len, sizeof(iface->assoc_ie));
		memset(iface->assoc_ie, 0, sizeof(iface->assoc_ie));
		if (iface->assoc_ie_len)
			memcpy(iface->assoc_ie, st->ie_data, iface->assoc_ie_len);

		macho_wifi_snapshot_iface(iface, after);
		changed = memcmp(before, after, sizeof(*before)) != 0;
		if (changed) {
			iface->generation++;
			events = st->events;
			if (before->power_on != after->power_on)
				events |= MACHO_WIFI_EV_POWER;
			if (memcmp(before->bssid, after->bssid, ETH_ALEN))
				events |= MACHO_WIFI_EV_BSSID;
			if (before->ssid_len != after->ssid_len ||
			    memcmp(before->ssid, after->ssid, after->ssid_len))
				events |= MACHO_WIFI_EV_SSID;
			if (before->associated != after->associated ||
			    before->link_down != after->link_down)
				events |= MACHO_WIFI_EV_LINK;
			if (memcmp(before->country, after->country, 3))
				events |= MACHO_WIFI_EV_COUNTRY;
		}
		mutex_unlock(&macho_wifi_lock);
		kfree(before);
		kfree(after);
		kfree(st);

		if (changed) {
			wake_up_interruptible(&macho_wifi_client_wq);
			if (events & MACHO_WIFI_EV_POWER)
				macho_wifi_post_event(ifname, DARWIN_KEV_WIFI_POWER_CHANGED);
			if (events & MACHO_WIFI_EV_BSSID)
				macho_wifi_post_event(ifname, DARWIN_KEV_WIFI_BSSID_CHANGED);
			if (events & MACHO_WIFI_EV_SSID)
				macho_wifi_post_event(ifname, DARWIN_KEV_WIFI_SSID_CHANGED);
			if (events & MACHO_WIFI_EV_LINK)
				macho_wifi_post_event(ifname, DARWIN_KEV_WIFI_LINK_CHANGED);
			if (events & MACHO_WIFI_EV_COUNTRY)
				macho_wifi_post_event(ifname, DARWIN_KEV_WIFI_COUNTRY_CHANGED);
		}
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations macho_wifi_dev_fops = {
	.owner		= THIS_MODULE,
	.open		= macho_wifi_dev_open,
	.release	= macho_wifi_dev_release,
	.poll		= macho_wifi_dev_poll,
	.read		= macho_wifi_dev_read,
	.unlocked_ioctl	= macho_wifi_dev_ioctl,
	.compat_ioctl	= compat_ptr_ioctl,
};

static struct miscdevice macho_wifi_miscdev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "macho-wifi",
	.fops	= &macho_wifi_dev_fops,
	.mode	= 0600,
};

static int __init macho_wifi_init(void)
{
	return misc_register(&macho_wifi_miscdev);
}
device_initcall(macho_wifi_init);
