/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef _LINUX_MACHO_AUDIO_H
#define _LINUX_MACHO_AUDIO_H

#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/types.h>

#define MACHO_AUDIO_MAX_ENGINES		16
#define MACHO_AUDIO_MAX_STREAMS		2
#define MACHO_AUDIO_MAX_RATES		8
#define MACHO_AUDIO_MAX_CONTROLS	8

#define MACHO_AUDIO_RING_FRAMES		4096U
#define MACHO_AUDIO_PERIOD_FRAMES	256U
#define MACHO_AUDIO_SAMPLE_OFFSET	256U
#define MACHO_AUDIO_LATENCY_FRAMES	512U

/* IOAudioDeviceTransportType FourCC values */
#define MACHO_AUDIO_TRANSPORT_BUILTIN	0x626c746eU /* 'bltn' */
#define MACHO_AUDIO_TRANSPORT_PCI	0x70636920U /* 'pci ' */
#define MACHO_AUDIO_TRANSPORT_USB	0x75736220U /* 'usb ' */
#define MACHO_AUDIO_TRANSPORT_VIRTUAL	0x76697274U /* 'virt' */
#define MACHO_AUDIO_TRANSPORT_HDMI	0x68646d69U /* 'hdmi' */

/* IOAudioStream format FourCC values */
#define MACHO_AUDIO_FMT_LPCM		0x6c70636dU /* 'lpcm' */
#define MACHO_AUDIO_REP_SINT		0x73696e74U /* 'sint' */
#define MACHO_AUDIO_REP_FLOAT		0x666c6f74U /* 'flot' */

/* IOAudioControl FourCC values */
#define MACHO_AUDIO_CTL_TYPE_LEVEL	0x6c65766cU /* 'levl' */
#define MACHO_AUDIO_CTL_TYPE_TOGGLE	0x746f676cU /* 'togl' */
#define MACHO_AUDIO_CTL_SUB_VOLUME	0x766c6d65U /* 'vlme' */
#define MACHO_AUDIO_CTL_SUB_MUTE	0x6d757465U /* 'mute' */
#define MACHO_AUDIO_CTL_USAGE_OUT	0x6f757470U /* 'outp' */
#define MACHO_AUDIO_CTL_USAGE_IN	0x696e7074U /* 'inpt' */

/* IOAudioEngineNotifications & IOAudioControlNotifications */
#define MACHO_AUDIO_NOTIFY_FORMAT_CHANGE	1U
#define MACHO_AUDIO_NOTIFY_RATE_CHANGE		2U
#define MACHO_AUDIO_NOTIFY_ENGINE_STARTED	3U
#define MACHO_AUDIO_NOTIFY_ENGINE_STOPPED	4U
#define MACHO_AUDIO_NOTIFY_ENGINE_PAUSED	5U
#define MACHO_AUDIO_NOTIFY_ENGINE_RESUMED	6U
#define MACHO_AUDIO_NOTIFY_CTL_VALUE_CHANGE	0U

struct macho_audio_client;
struct mm_struct;

struct macho_audio_stream_snap {
	u64 cookie;
	u32 stream_id;
	u32 direction; /* 0 = Output, 1 = Input */
	u32 channels;
	u32 sample_format;
	u32 numeric_rep;
	u32 bit_depth;
	u32 bit_width;
	u32 terminal_type;
	u32 rate_count;
	u32 rates[MACHO_AUDIO_MAX_RATES];
};

struct macho_audio_control_snap {
	u64 cookie;
	u32 control_id;
	u32 type;
	u32 subtype;
	u32 usage;
	u32 channel_id;
	u32 channel_number;
	s32 value;
	s32 min_value;
	s32 max_value;
	s32 min_db_fixed; /* signed 16.16 IOFixed */
	s32 max_db_fixed; /* signed 16.16 IOFixed */
};

struct macho_audio_engine_snap {
	u64 device_cookie;
	u64 engine_cookie;
	char device_name[80];
	char short_name[32];
	char manufacturer[48];
	char model_id[64];
	char engine_uid[64];
	u32 transport_type;
	u32 can_be_defaults;
	u32 state; /* 0 = Stopped, 1 = Running */
	u32 sample_rate;
	u32 num_sample_frames;
	u32 sample_offset;
	u32 input_sample_offset;
	u32 output_latency;
	u32 input_latency;
	u32 stream_count;
	struct macho_audio_stream_snap streams[MACHO_AUDIO_MAX_STREAMS];
	u32 control_count;
	struct macho_audio_control_snap controls[MACHO_AUDIO_MAX_CONTROLS];
};

/* Implemented in fs/macho_iokit.c */
#ifdef CONFIG_BINFMT_MACHO
void macho_io_notify_audio_topology(void);
void macho_io_notify_audio_engine_event(u64 engine_cookie, u32 event_type, u64 stream_cookie);
void macho_io_notify_audio_control_event(u64 control_cookie, u32 event_type);
#else
static inline void macho_io_notify_audio_topology(void) {}
static inline void macho_io_notify_audio_engine_event(u64 engine_cookie, u32 event_type,
						      u64 stream_cookie) {}
static inline void macho_io_notify_audio_control_event(u64 control_cookie, u32 event_type) {}
#endif

#if IS_BUILTIN(CONFIG_BINFMT_MACHO) && IS_BUILTIN(CONFIG_SND_PCM)
u64 macho_audio_topology_generation(void);
int macho_audio_snapshot(struct macho_audio_engine_snap *out, unsigned int max_engines);
int macho_audio_engine_single_snapshot(u64 engine_cookie, struct macho_audio_engine_snap *out);
int macho_audio_stream_single_snapshot(u64 stream_cookie, struct macho_audio_stream_snap *out,
				       u32 *out_sample_rate);
int macho_audio_control_single_snapshot(u64 control_cookie, struct macho_audio_control_snap *out);

int macho_audio_engine_open(u64 engine_cookie, struct mm_struct *owner_mm,
			    struct macho_audio_client **out_client);
void macho_audio_engine_close(struct macho_audio_client *client);
u64 macho_audio_client_engine_cookie(const struct macho_audio_client *client);
u32 macho_audio_client_connection_id(const struct macho_audio_client *client);
struct file *macho_audio_client_status_file(struct macho_audio_client *client, size_t *out_size);
int macho_audio_client_register_buffer(struct macho_audio_client *client, u32 stream_id,
				       u64 user_addr, u32 byte_size, u32 buffer_set_id);
int macho_audio_client_unregister_buffer(struct macho_audio_client *client,
					 u64 user_addr, u32 buffer_set_id);
int macho_audio_client_start(struct macho_audio_client *client);
int macho_audio_client_stop(struct macho_audio_client *client);
int macho_audio_client_perform_io(struct macho_audio_client *client, u32 first_sample_frame,
				  u32 loop_count, bool input_io, u32 buffer_set_id);

int macho_audio_control_set_value(u64 control_cookie, s32 new_value,
				  u64 *out_engine_cookie, bool *out_changed);
int macho_audio_control_get_value(u64 control_cookie, s32 *out_value);
int macho_audio_stream_set_rate(u64 stream_cookie, u32 new_rate,
				u64 *out_engine_cookie, bool *out_changed);
#else
static inline u64 macho_audio_topology_generation(void) { return 0; }
static inline int macho_audio_snapshot(struct macho_audio_engine_snap *out,
				       unsigned int max_engines)
{
	return 0;
}
static inline int macho_audio_engine_single_snapshot(u64 engine_cookie,
						     struct macho_audio_engine_snap *out)
{
	return -ENOENT;
}
static inline int macho_audio_stream_single_snapshot(u64 stream_cookie,
						     struct macho_audio_stream_snap *out,
						     u32 *out_sample_rate)
{
	return -ENOENT;
}
static inline int macho_audio_control_single_snapshot(u64 control_cookie,
						      struct macho_audio_control_snap *out)
{
	return -ENOENT;
}
static inline int macho_audio_engine_open(u64 engine_cookie, struct mm_struct *owner_mm,
					  struct macho_audio_client **out_client)
{
	return -ENODEV;
}
static inline void macho_audio_engine_close(struct macho_audio_client *client) {}
static inline u64 macho_audio_client_engine_cookie(const struct macho_audio_client *client)
{
	return 0;
}
static inline u32 macho_audio_client_connection_id(const struct macho_audio_client *client)
{
	return 0;
}
static inline struct file *macho_audio_client_status_file(struct macho_audio_client *client,
							  size_t *out_size)
{
	return NULL;
}
static inline int macho_audio_client_register_buffer(struct macho_audio_client *client,
						     u32 stream_id, u64 user_addr,
						     u32 byte_size, u32 buffer_set_id)
{
	return -ENODEV;
}
static inline int macho_audio_client_unregister_buffer(struct macho_audio_client *client,
						       u64 user_addr, u32 buffer_set_id)
{
	return -ENODEV;
}
static inline int macho_audio_client_start(struct macho_audio_client *client)
{
	return -ENODEV;
}
static inline int macho_audio_client_stop(struct macho_audio_client *client)
{
	return -ENODEV;
}
static inline int macho_audio_client_perform_io(struct macho_audio_client *client,
						u32 first_sample_frame, u32 loop_count,
						bool input_io, u32 buffer_set_id)
{
	return -ENODEV;
}
static inline int macho_audio_control_set_value(u64 control_cookie, s32 new_value,
						u64 *out_engine_cookie, bool *out_changed)
{
	return -ENODEV;
}
static inline int macho_audio_control_get_value(u64 control_cookie, s32 *out_value)
{
	return -ENODEV;
}
static inline int macho_audio_stream_set_rate(u64 stream_cookie, u32 new_rate,
					      u64 *out_engine_cookie, bool *out_changed)
{
	return -ENODEV;
}
#endif

#endif /* _LINUX_MACHO_AUDIO_H */
