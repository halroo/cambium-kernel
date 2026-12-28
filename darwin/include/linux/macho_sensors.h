/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_SENSORS_H
#define _LINUX_MACHO_SENSORS_H

#include <linux/bitops.h>
#include <linux/types.h>

struct macho_hid_event_queue;

/*
 * Encode a 32-bit unsigned integer into its exact IEEE-754 binary64 (double)
 * bit representation using pure integer bit manipulation (no kernel FPU).
 */
static inline u64 u32_to_ieee754_double_bits(u32 v)
{
	unsigned int exp;

	if (!v)
		return 0;

	exp = fls(v) - 1;
	return ((u64)(1023 + exp) << 52) |
	       (((u64)v ^ BIT_ULL(exp)) << (52 - exp));
}

/* IOKit IOReturn codes shared by sensor and SMC user clients */
#define MACHO_SENSOR_IORETURN_SUCCESS		0x00000000U
#define MACHO_SENSOR_IORETURN_ERROR		0xe00002bcU
#define MACHO_SENSOR_IORETURN_NO_MEMORY		0xe00002bdU
#define MACHO_SENSOR_IORETURN_NO_DEVICE		0xe00002c0U
#define MACHO_SENSOR_IORETURN_NOT_PRIVILEGED	0xe00002c1U
#define MACHO_SENSOR_IORETURN_BAD_ARGUMENT	0xe00002c2U
#define MACHO_SENSOR_IORETURN_UNSUPPORTED	0xe00002c7U
#define MACHO_SENSOR_IORETURN_NOT_OPEN		0xe00002cdU
#define MACHO_SENSOR_IORETURN_NOT_PERMITTED	0xe00002e2U
#define MACHO_SENSOR_IORETURN_NOT_FOUND		0xe00002f0U

/*
 * ============================================================================
 * 1. Ambient Light Sensor (AppleHIDALSService / IOHIDEventServiceUserClient)
 * ============================================================================
 */

#define MACHO_HID_EVENT_TYPE_ALS		12U
#define MACHO_ALS_EVENT_DATA_SIZE		80U
#define MACHO_ALS_HID_EVENT_SIZE		108U
#define MACHO_ALS_MAX_LUX			100000U

#define MACHO_ALS_REPORT_INTERVAL_DEFAULT_US	100000U
#define MACHO_ALS_REPORT_INTERVAL_MIN_US	20000U
#define MACHO_ALS_REPORT_INTERVAL_MAX_US	2000000U

struct macho_als_client;
typedef void (*macho_als_wake_fn)(void *ctx);

bool macho_als_available(void);
int macho_als_read_lux(u32 *lux_out, u32 *cct_kelvin_out);
size_t macho_als_format_hid_event(u8 out_buf[MACHO_ALS_HID_EVENT_SIZE],
				  u64 timestamp_ns, u32 lux, u32 cct_kelvin);
size_t macho_als_format_hid_event_sender(u8 out_buf[MACHO_ALS_HID_EVENT_SIZE],
					 u64 timestamp_ns, u64 sender_id,
					 u32 lux, u32 cct_kelvin);

struct macho_als_client *macho_als_client_create(u64 sender_id,
						 macho_als_wake_fn wake_cb,
						 void *wake_ctx);
void macho_als_client_destroy(struct macho_als_client *client);
void macho_als_client_set_report_interval(struct macho_als_client *client,
					  u32 interval_us);
u32 macho_als_client_get_report_interval(const struct macho_als_client *client);
struct macho_hid_event_queue *macho_als_client_queue(struct macho_als_client *client);
bool macho_als_client_pending(struct macho_als_client *client);
int macho_als_client_map(struct macho_als_client *client, u32 memory_type,
			 u64 options, u64 requested_address, u64 *address,
			 u64 *size, u64 *map_id);
int macho_als_client_unmap(struct macho_als_client *client, u32 memory_type,
			   u64 address, u64 map_id);
u32 macho_als_client_method(struct macho_als_client *client, u32 selector,
			    const u64 *in_scalars, u32 in_scalar_count,
			    const void *in_struct, size_t in_size,
			    u64 *out_scalars, u32 *io_out_scalar_count,
			    void *out_struct, size_t *io_out_size);

/*
 * ============================================================================
 * 2. Keyboard Backlight (IOHIDDevice 0xFF00:0x000F + IOHIDLibUserClient)
 * ============================================================================
 */

#define MACHO_KBD_BL_USAGE_PAGE			0xff00U
#define MACHO_KBD_BL_USAGE			0x000fU
#define MACHO_KBD_BL_ELEMENT_USAGE_PAGE		0xff70U
#define MACHO_KBD_BL_ELEMENT_COUNT		5U
#define MACHO_KBD_BL_MAX_LOGICAL		255U

struct macho_kbd_bl_client;

bool macho_kbd_backlight_available(u32 *max_brightness_out);
int macho_kbd_backlight_get(u32 *brightness_out, u32 *max_out);
int macho_kbd_backlight_set(u32 brightness);
const u8 *macho_kbd_backlight_report_descriptor(size_t *len_out);

struct macho_kbd_bl_client *macho_kbd_bl_client_create(void);
void macho_kbd_bl_client_destroy(struct macho_kbd_bl_client *client);
int macho_kbd_bl_client_map(struct macho_kbd_bl_client *client, u32 memory_type,
			    u64 options, u64 requested_address, u64 *address,
			    u64 *size, u64 *map_id);
int macho_kbd_bl_client_unmap(struct macho_kbd_bl_client *client, u32 memory_type,
			      u64 address, u64 map_id);
u32 macho_kbd_bl_client_method(struct macho_kbd_bl_client *client, u32 selector,
			       const u64 *in_scalars, u32 in_scalar_count,
			       const void *in_struct, size_t in_size,
			       u64 *out_scalars, u32 *io_out_scalar_count,
			       void *out_struct, size_t *io_out_size);

/*
 * ============================================================================
 * 3. AppleSMCClient (libSMC.dylib 168-byte YPCEvent ABI)
 * ============================================================================
 */

#define MACHO_SMC_STRUCT_SIZE			168U

#define MACHO_SMC_CLIENT_OPEN			0U
#define MACHO_SMC_CLIENT_CLOSE			1U
#define MACHO_SMC_HANDLE_YPC_EVENT		2U

#define MACHO_SMC_CMD_READ_KEY			5U
#define MACHO_SMC_CMD_WRITE_KEY			6U
#define MACHO_SMC_CMD_GET_KEY_FROM_INDEX	8U
#define MACHO_SMC_CMD_GET_KEY_INFO		9U
#define MACHO_SMC_CMD_READ_PKEY			17U

#define MACHO_SMC_RESULT_SUCCESS		0x00U
#define MACHO_SMC_RESULT_KEY_NOT_FOUND		0x84U
#define MACHO_SMC_RESULT_KEY_NOT_READABLE	0x85U
#define MACHO_SMC_RESULT_KEY_NOT_WRITABLE	0x86U
#define MACHO_SMC_RESULT_KEY_SIZE_MISMATCH	0x87U
#define MACHO_SMC_RESULT_KEY_INDEX_RANGE_ERROR	0xb8U

bool macho_smc_available(void);
u32 macho_smc_client_method(u32 selector, const void *in_struct, size_t in_size,
			    void *out_struct, size_t *io_out_size);

#endif /* _LINUX_MACHO_SENSORS_H */
