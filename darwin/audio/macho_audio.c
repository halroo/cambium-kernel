// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Bridge Linux ALSA soundcards/PCMs/controls to Darwin IOKit IOAudioDevice /
 * IOAudioEngine / IOAudioStream / IOAudioControl objects.
 */

#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/cleanup.h>
#include <linux/completion.h>
#include <linux/device.h>
#include <linux/file.h>
#include <linux/highmem.h>
#include <linux/init.h>
#include <linux/jiffies.h>
#include <linux/kthread.h>
#include <linux/list.h>
#include <linux/macho_audio.h>
#include <linux/math64.h>
#include <linux/memcontrol.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/pagemap.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/rt.h>
#include <linux/shmem_fs.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <asm/cmpxchg.h>

#include <sound/control.h>
#include <sound/core.h>
#include <sound/pcm.h>
#include <sound/pcm_params.h>

#include "pcm_local.h"
#include "macho_audio_timeline.h"

#define MACHO_AUDIO_STATUS_VERSION	2U
#define MACHO_AUDIO_MAX_CHANNELS	8U
#define MACHO_AUDIO_ALSA_PERIODS	4U
#define MACHO_AUDIO_QUEUE_FRAMES	(MACHO_AUDIO_PERIOD_FRAMES * MACHO_AUDIO_ALSA_PERIODS)
#define MACHO_AUDIO_PLAYBACK		BIT(SNDRV_PCM_STREAM_PLAYBACK)
#define MACHO_AUDIO_CAPTURE		BIT(SNDRV_PCM_STREAM_CAPTURE)
/* IOAudioEngineUserClient::kLoopCountMaximumDifference, plus a wrapping buffer. */
#define MACHO_AUDIO_MAX_LOOP_AHEAD	5
#define MACHO_AUDIO_OUTPUT_BANKS	(MACHO_AUDIO_MAX_LOOP_AHEAD + 2)

/* Shared IOAudioEngineStatus layout mapped read-only into coreaudiod (PAGE_SIZE). */
struct macho_audio_status_hw {
	union {
		u128 atomic_head;
		struct {
			u32 version;
			u32 current_loop_count;
			u64 last_loop_time;
		};
	};
	u32 erase_head_sample_frame;
} __aligned(16);

static_assert(offsetof(struct macho_audio_status_hw, version) == 0);
static_assert(offsetof(struct macho_audio_status_hw, current_loop_count) == 4);
static_assert(offsetof(struct macho_audio_status_hw, last_loop_time) == 8);
static_assert(offsetof(struct macho_audio_status_hw, erase_head_sample_frame) == 16);

/* Header at offset 0 of userland IOAudioBufferDataDescriptor (audio starts at +16). */
struct macho_audio_buf_desc_hdr {
	u32 actual_bytes;
	u32 actual_frames;
	u32 total_bytes;
	u32 nominal_bytes;
};

static_assert(sizeof(struct macho_audio_buf_desc_hdr) == 16);

struct macho_audio_backing {
	struct file *file;
	struct page *page;
	struct macho_audio_status_hw *status;
};

struct macho_audio_stream_rt {
	bool present;
	u64 cookie;
	u32 stream_id;
	u32 direction;
	u32 channels;
	snd_pcm_format_t alsa_format;
	u32 sample_format;
	u32 numeric_rep;
	u32 bit_depth;
	u32 bit_width;
	u32 terminal_type;
	u32 rate_count;
	u32 rates[MACHO_AUDIO_MAX_RATES];
};

struct macho_audio_control_rt {
	u64 cookie;
	u32 control_id;
	u32 type;
	u32 subtype;
	u32 usage;
	struct snd_ctl_elem_id elem_id;
	bool is_software;
	bool invert_bool; /* ALSA Switch 1=on,0=muted vs Darwin Mute 1=muted,0=unmuted */
	s32 min_value;
	s32 max_value;
	s32 min_db_fixed;
	s32 max_db_fixed;
	s32 cached_value;
};

struct macho_audio_output_bank {
	u64 loop;
	s32 *samples;
};

struct macho_audio_engine {
	refcount_t refs;
	struct list_head node;
	struct mutex config_lock;
	struct mutex state_lock;
	struct work_struct disconnect_work;
	struct list_head clients;	/* state_lock */

	struct snd_card *card;
	struct snd_pcm *pcm;
	int card_number;
	bool disconnected;

	u64 device_cookie;
	u64 engine_cookie;
	char device_name[80];
	char short_name[32];
	char manufacturer[48];
	char model_id[64];
	char engine_uid[64];
	u32 transport_type;
	u32 can_be_defaults;

	u32 sample_rate;
	u32 active_clients;
	u32 direction_clients[2];
	u32 pump_wanted;
	u32 pump_directions;
	bool running;
	bool paused;
	struct completion pump_ready;
	struct task_struct *pump_task;
	int pump_result;
	bool drain_on_stop;

	struct macho_audio_backing status_backing;

	spinlock_t ring_lock;
	u64 played_frame;
	u64 write_head;
	u64 capture_head;
	u64 io_generation;
	struct macho_audio_output_bank output[MACHO_AUDIO_OUTPUT_BANKS]; /* Q28 */
	s32 *in_ring;  /* Q31 fixed-point [-1.0, +1.0), MACHO_AUDIO_RING_FRAMES * in_channels */
	u64 *in_position;

	struct macho_audio_stream_rt out_stream;
	struct macho_audio_stream_rt in_stream;

	u32 control_count;
	struct macho_audio_control_rt controls[MACHO_AUDIO_MAX_CONTROLS];
	bool use_sw_out_volume;
	bool use_sw_out_mute;
	atomic_t sw_out_volume;
	atomic_t sw_out_mute;
};

struct macho_audio_client_buf {
	struct list_head node;
	struct mm_struct *owner_mm;
	struct page **pages;
	void *mapping;
	unsigned int nr_pages;
	unsigned int accounted_pages;
	u32 captured_bytes;
	u32 stream_id;
	u32 buffer_set_id;
	u64 user_addr;
	u32 byte_size;
	u64 next_output;
	u64 engine_generation;
	u64 client_generation;
};

struct macho_audio_client {
	struct list_head node;
	struct macho_audio_engine *engine;
	struct mm_struct *owner_mm;
	u32 connection_id;
	struct mutex buf_lock;
	struct list_head buffers;
	bool started;
	u32 directions;
	u64 io_generation;
	u32 *io_staging; /* MACHO_AUDIO_RING_FRAMES * max_channels * sizeof(u32) */
};

static int macho_audio_backing_open(struct inode *inode, struct file *file)
{
	return -EACCES;
}

static const struct file_operations macho_audio_backing_fops = {
	.open = macho_audio_backing_open,
};

static DEFINE_MUTEX(macho_audio_mutex);
static LIST_HEAD(macho_audio_engines);
static atomic64_t macho_audio_next_cookie = ATOMIC64_INIT(1);
static atomic64_t macho_audio_generation = ATOMIC64_INIT(1);
static atomic_t macho_audio_next_conn_id = ATOMIC_INIT(1);

/* Default initial output volume percentage (0..100); 10% avoids loud alert blasts. */
static unsigned int macho_audio_default_volume = 10;
module_param_named(default_volume, macho_audio_default_volume, uint, 0644);

/*
 * Q16 linear amplitude table for 0..100 control steps over [-45.0 dB, 0.0 dB]
 * (0.45 dB/step, with step 0 = hard silence 0 and step 100 = unity 65536).
 * Matches the IOAudioLevelControl [-45 dB, 0 dB] curve advertised to CoreAudio.
 */
static const u32 macho_audio_sw_gain_q16[101] = {
	    0,   388,   409,   431,   454,   478,   503,   530,   558,   588,
	  619,   652,   687,   723,   762,   802,   845,   890,   937,   987,
	 1040,  1095,  1153,  1214,  1279,  1347,  1419,  1494,  1573,  1657,
	 1745,  1838,  1936,  2039,  2147,  2261,  2381,  2508,  2641,  2782,
	 2929,  3085,  3249,  3422,  3604,  3795,  3997,  4210,  4433,  4669,
	 4917,  5179,  5454,  5744,  6049,  6371,  6709,  7066,  7441,  7837,
	 8254,  8692,  9154,  9641, 10153, 10693, 11261, 11860, 12490, 13154,
	13853, 14590, 15365, 16182, 17042, 17948, 18902, 19906, 20964, 22079,
	23252, 24488, 25790, 27161, 28604, 30125, 31726, 33412, 35188, 37058,
	39028, 41102, 43287, 45588, 48011, 50563, 53250, 56081, 59062, 62201,
	65536,
};

static s32 macho_audio_pct_to_sw_step(unsigned int pct)
{
	if (pct == 0)
		return 0;
	if (pct >= 100)
		return 100;
	/* Map 10% CoreAudio scalar (~-35 dB on [-45, 0] dB curve) to step 22, linear elsewhere. */
	if (pct <= 10)
		return (s32)DIV_ROUND_CLOSEST(pct * 22U, 10U);
	return (s32)(22U + DIV_ROUND_CLOSEST((pct - 10U) * 78U, 90U));
}

static void macho_audio_topology_work_fn(struct work_struct *work)
{
	macho_io_notify_audio_topology();
}

static DECLARE_WORK(macho_audio_topology_work, macho_audio_topology_work_fn);

static void macho_audio_status_write(struct macho_audio_status_hw *st,
				     u32 loop_count, u64 loop_time_ns)
{
	union {
		u128 full;
		struct {
			u32 version;
			u32 count;
			u64 time;
		};
	} next = {
		.version = MACHO_AUDIO_STATUS_VERSION,
		.count = loop_count,
		.time = loop_time_ns,
	};
	u128 old = *(const volatile u128 *)&st->atomic_head;

	while (!arch_try_cmpxchg128(&st->atomic_head, &old, next.full))
		cpu_relax();
}

static int macho_audio_backing_init(struct macho_audio_backing *b)
{
	struct inode *inode;
	struct page *page;
	int err;

	b->file = shmem_file_setup("darwin-ioaudio-status", PAGE_SIZE, EMPTY_VMA_FLAGS);
	if (IS_ERR(b->file)) {
		err = PTR_ERR(b->file);
		b->file = NULL;
		return err;
	}
	inode = file_inode(b->file);
	inode->i_fop = &macho_audio_backing_fops;
	inode->i_flags |= S_IMMUTABLE;
	mapping_set_unevictable(b->file->f_mapping);

	page = shmem_read_mapping_page(b->file->f_mapping, 0);
	if (IS_ERR(page)) {
		err = PTR_ERR(page);
		fput(b->file);
		b->file = NULL;
		return err;
	}
	set_page_dirty(page);
	b->page = page;
	b->status = vmap(&b->page, 1, VM_MAP, PAGE_KERNEL);
	if (!b->status) {
		put_page(page);
		fput(b->file);
		b->page = NULL;
		b->file = NULL;
		return -ENOMEM;
	}
	memset(b->status, 0, PAGE_SIZE);
	macho_audio_status_write(b->status, 0, 0);
	return 0;
}

static void macho_audio_backing_destroy(struct macho_audio_backing *b)
{
	struct inode *inode;

	if (!b->file)
		return;
	inode = file_inode(b->file);
	if (b->status) {
		vunmap(b->status);
		b->status = NULL;
	}
	inode_lock(inode);
	truncate_setsize(inode, 0);
	inode_unlock(inode);
	if (b->page) {
		put_page(b->page);
		b->page = NULL;
	}
	fput(b->file);
	b->file = NULL;
}

/*
 * ALSA owns the card until n_disconnect removes the engine from our list.
 * Pin both the card and its driver's callbacks for each hardware operation.
 * A published but idle engine must not prevent the driver from unloading.
 */
static struct snd_card *macho_audio_card_get_locked(struct macho_audio_engine *eng)
{
	struct snd_card *card;

	lockdep_assert_held(&macho_audio_mutex);
	if (eng->disconnected)
		return NULL;
	card = eng->card;
	if (READ_ONCE(card->shutdown) || !try_module_get(card->module))
		return NULL;
	get_device(&card->card_dev);
	return card;
}

static void macho_audio_card_put(struct snd_card *card)
{
	struct module *owner = card->module;

	put_device(&card->card_dev);
	module_put(owner);
}

static void macho_audio_engine_put(struct macho_audio_engine *eng)
{
	if (!eng || !refcount_dec_and_test(&eng->refs))
		return;
	macho_audio_backing_destroy(&eng->status_backing);
	for (u32 i = 0; i < MACHO_AUDIO_OUTPUT_BANKS; i++)
		kvfree(eng->output[i].samples);
	kvfree(eng->in_position);
	kvfree(eng->in_ring);
	kfree(eng);
}

static void macho_audio_buffer_release(struct macho_audio_client_buf *buf)
{
	unsigned int first, end;
	unsigned long payload;

	if (!buf)
		return;
	if (buf->mapping)
		vunmap(buf->mapping);
	if (buf->captured_bytes) {
		payload = offset_in_page(buf->user_addr) + sizeof(struct macho_audio_buf_desc_hdr);
		first = payload >> PAGE_SHIFT;
		end = DIV_ROUND_UP(payload + buf->captured_bytes, PAGE_SIZE);
		unpin_user_pages(buf->pages, first);
		unpin_user_pages_dirty_lock(buf->pages + first, end - first, true);
		unpin_user_pages(buf->pages + end, buf->nr_pages - end);
	} else if (buf->nr_pages) {
		unpin_user_pages(buf->pages, buf->nr_pages);
	}
	if (buf->owner_mm) {
		atomic64_sub(buf->accounted_pages, &buf->owner_mm->pinned_vm);
		mmdrop(buf->owner_mm);
	}
	kvfree(buf->pages);
	kfree(buf);
}

static void macho_audio_buffer_list_release(struct list_head *buffers)
{
	struct macho_audio_client_buf *buf, *next;

	list_for_each_entry_safe(buf, next, buffers, node) {
		list_del(&buf->node);
		macho_audio_buffer_release(buf);
	}
}

/*
 * Pure integer IEEE-754 Float32 <-> fixed-point PCM conversion (kernel runs
 * with -mno-sse; never touch FPU/XMM registers).
 * Q28 represents 1.0 as (1 << 28) = 0x10000000, giving +-8.0 mixing headroom.
 */
#define Q28_ONE		(1 << 28)
#define Q28_MAX		0x7fffffff
#define Q28_MIN		(-0x7fffffff - 1)

static inline s32 ieee754_u32_to_q28(u32 bits)
{
	u32 sign = bits >> 31;
	u32 exp = (bits >> 23) & 0xffU;
	u32 mant = (bits & 0x7fffffU) | 0x800000U;
	u32 mag;

	if (exp == 0)
		return 0;
	if (exp == 0xffU) {
		if (bits & 0x7fffffU)
			return 0; /* NaN -> silence */
		return sign ? Q28_MIN : Q28_MAX;
	}
	if (exp >= 130U) /* |x| >= 8.0f */
		return sign ? Q28_MIN : Q28_MAX;
	if (exp < 99U) /* |x| < 2^-28 */
		return 0;
	if (exp >= 122U)
		mag = mant << (exp - 122U); /* exp=127 (1.0f) -> 0x800000 << 5 = 0x10000000 */
	else
		mag = mant >> (122U - exp);
	if (mag > (u32)Q28_MAX)
		mag = Q28_MAX;
	return sign ? -(s32)mag : (s32)mag;
}

static inline s32 sat_add_q28(s32 a, s32 b)
{
	s64 sum = (s64)a + (s64)b;

	if (sum > Q28_MAX)
		return Q28_MAX;
	if (sum < Q28_MIN)
		return Q28_MIN;
	return (s32)sum;
}

static inline u32 q31_to_ieee754_u32(s32 sample)
{
	u32 sign, mag, msb, exp, mant24;

	if (sample == 0)
		return 0;
	if (sample == S32_MIN)
		return 0xbf800000U; /* -1.0f */
	sign = sample < 0 ? 0x80000000U : 0U;
	mag = sample < 0 ? (u32)(-(s64)sample) : (u32)sample;
	msb = 31U - __builtin_clz(mag); /* 0..30; msb=30 -> [0.5, 1.0) -> exp=126 */
	exp = 96U + msb;
	if (msb <= 23U) {
		mant24 = mag << (23U - msb);
	} else {
		u32 r = msb - 23U;

		mant24 = (mag + (1U << (r - 1U))) >> r;
		if (mant24 >= 0x1000000U) {
			mant24 = 0x800000U;
			exp++;
		}
	}
	return sign | (exp << 23) | (mant24 & 0x7fffffU);
}

static inline u32 q28_to_ieee754_u32(s32 q28)
{
	s64 clamped = clamp_t(s64, q28, -Q28_ONE, Q28_ONE - 1);

	if (clamped == -Q28_ONE)
		return 0xbf800000U;
	return q31_to_ieee754_u32((s32)(clamped << 3));
}

static void convert_q28_to_hw(const s32 *src, void *dst, unsigned int samples,
			      snd_pcm_format_t fmt)
{
	switch (fmt) {
	case SNDRV_PCM_FORMAT_S16_LE: {
		__le16 *out = dst;

		for (unsigned int i = 0; i < samples; i++) {
			s32 v = clamp_t(s32, src[i], -Q28_ONE, Q28_ONE - (1 << 13));
			s16 s = (s16)(v >> 13);

			out[i] = cpu_to_le16((u16)s);
		}
		break;
	}
	case SNDRV_PCM_FORMAT_S24_LE: {
		__le32 *out = dst;

		for (unsigned int i = 0; i < samples; i++) {
			s32 v = clamp_t(s32, src[i], -Q28_ONE, Q28_ONE - (1 << 5));
			s32 s24 = (v >> 5) & 0x00ffffff;

			if (v < 0)
				s24 |= 0xff000000;
			out[i] = cpu_to_le32((u32)s24);
		}
		break;
	}
	case SNDRV_PCM_FORMAT_S32_LE: {
		__le32 *out = dst;

		for (unsigned int i = 0; i < samples; i++) {
			s64 v = clamp_t(s64, src[i], -Q28_ONE, Q28_ONE - 1);
			s32 s32v = (v == -Q28_ONE) ? S32_MIN : (s32)(v << 3);

			out[i] = cpu_to_le32((u32)s32v);
		}
		break;
	}
	case SNDRV_PCM_FORMAT_FLOAT_LE: {
		__le32 *out = dst;

		for (unsigned int i = 0; i < samples; i++)
			out[i] = cpu_to_le32(q28_to_ieee754_u32(src[i]));
		break;
	}
	default:
		memset(dst, 0, samples * 2);
		break;
	}
}

static void convert_hw_to_q31(const void *src, s32 *dst, unsigned int samples,
			      snd_pcm_format_t fmt)
{
	switch (fmt) {
	case SNDRV_PCM_FORMAT_S16_LE: {
		const __le16 *in = src;

		for (unsigned int i = 0; i < samples; i++)
			dst[i] = (s32)(s16)le16_to_cpu(in[i]) << 16;
		break;
	}
	case SNDRV_PCM_FORMAT_S24_LE: {
		const __le32 *in = src;

		for (unsigned int i = 0; i < samples; i++) {
			s32 v = (s32)(le32_to_cpu(in[i]) << 8);

			dst[i] = v;
		}
		break;
	}
	case SNDRV_PCM_FORMAT_S32_LE: {
		const __le32 *in = src;

		for (unsigned int i = 0; i < samples; i++)
			dst[i] = (s32)le32_to_cpu(in[i]);
		break;
	}
	case SNDRV_PCM_FORMAT_FLOAT_LE: {
		const __le32 *in = src;

		for (unsigned int i = 0; i < samples; i++) {
			s32 q28 = ieee754_u32_to_q28(le32_to_cpu(in[i]));
			s64 c = clamp_t(s64, q28, -Q28_ONE, Q28_ONE - 1);

			dst[i] = (c == -Q28_ONE) ? S32_MIN : (s32)(c << 3);
		}
		break;
	}
	default:
		memset(dst, 0, samples * sizeof(*dst));
		break;
	}
}

static int macho_audio_param_near(struct snd_pcm_substream *substream,
				  struct snd_pcm_hw_params *hw,
				  snd_pcm_hw_param_t var, unsigned int target)
{
	struct snd_pcm_hw_params *try_hw __free(kfree) = kmalloc_obj(*try_hw);
	struct snd_interval *iv;
	unsigned int clamped;
	int err;

	if (!try_hw)
		return -ENOMEM;
	err = snd_pcm_hw_refine(substream, hw);
	if (err < 0)
		return err;
	iv = hw_param_interval(hw, var);
	clamped = clamp(target, iv->min, iv->max);
	*try_hw = *hw;
	hw_param_interval(try_hw, var)->min = clamped;
	if (snd_pcm_hw_param_first(substream, try_hw, var, NULL) >= 0) {
		*hw = *try_hw;
		return 0;
	}
	err = snd_pcm_hw_param_last(substream, hw, var, NULL);
	return err < 0 ? err : 0;
}

static int macho_audio_configure_substream(struct snd_pcm_substream *substream,
					   const struct macho_audio_stream_rt *stream,
					   u32 rate)
{
	struct snd_pcm_hw_params *hw __free(kfree) = kzalloc_obj(*hw);
	struct snd_pcm_sw_params *sw __free(kfree) = kzalloc_obj(*sw);
	struct snd_pcm_runtime *runtime = substream->runtime;
	snd_pcm_uframes_t period = MACHO_AUDIO_PERIOD_FRAMES;
	unsigned int periods = MACHO_AUDIO_ALSA_PERIODS;
	bool cyclic = substream->stream == SNDRV_PCM_STREAM_PLAYBACK &&
		      (runtime->hw.info & SNDRV_PCM_INFO_MMAP_VALID) &&
		      !substream->ops->copy && !substream->ops->ack;
	struct snd_interval *iv;
	int err;

	if (!hw || !sw)
		return -ENOMEM;

	_snd_pcm_hw_params_any(hw);
	snd_mask_none(hw_param_mask(hw, SNDRV_PCM_HW_PARAM_ACCESS));
	snd_mask_set(hw_param_mask(hw, SNDRV_PCM_HW_PARAM_ACCESS),
		     SNDRV_PCM_ACCESS_RW_INTERLEAVED);
	snd_mask_none(hw_param_mask(hw, SNDRV_PCM_HW_PARAM_FORMAT));
	snd_mask_set_format(hw_param_mask(hw, SNDRV_PCM_HW_PARAM_FORMAT), stream->alsa_format);
	iv = hw_param_interval(hw, SNDRV_PCM_HW_PARAM_CHANNELS);
	*iv = (struct snd_interval) { .min = stream->channels, .max = stream->channels,
				     .integer = 1 };
	iv = hw_param_interval(hw, SNDRV_PCM_HW_PARAM_RATE);
	*iv = (struct snd_interval) { .min = rate, .max = rate, .integer = 1 };
	err = macho_audio_param_near(substream, hw, SNDRV_PCM_HW_PARAM_PERIOD_SIZE, period);
	if (err < 0)
		return err;
	/* Keep the DMA wrap interval independent of the mix-ahead limit. */
	if (cyclic)
		periods = max(periods, DIV_ROUND_UP(MACHO_AUDIO_RING_FRAMES,
						   params_period_size(hw)));
	err = macho_audio_param_near(substream, hw, SNDRV_PCM_HW_PARAM_PERIODS, periods);
	if (err < 0)
		return err;

	err = snd_pcm_kernel_ioctl(substream, SNDRV_PCM_IOCTL_HW_PARAMS, hw);
	if (err < 0)
		return err;

	sw->proto = SNDRV_PCM_VERSION;
	sw->tstamp_mode = SNDRV_PCM_TSTAMP_ENABLE;
	sw->tstamp_type = SNDRV_PCM_TSTAMP_TYPE_MONOTONIC_RAW;
	sw->period_step = 1;
	sw->avail_min = runtime->period_size;
	sw->start_threshold = runtime->boundary;
	sw->stop_threshold = runtime->buffer_size;
	sw->silence_threshold = 0;
	sw->silence_size = 0;
	/*
	 * ALSA clears the retired area behind the hardware pointer. A late
	 * producer then leaves a silent gap without replaying an old period
	 * or stopping the clock shared by the HAL clients. Catching up may
	 * require advancing appl_ptr by more than one buffer.
	 */
	if (cyclic && runtime->dma_area && !(runtime->info & SNDRV_PCM_INFO_NO_REWINDS) &&
	    runtime->buffer_size > MACHO_AUDIO_QUEUE_FRAMES) {
		sw->stop_threshold = runtime->boundary;
		sw->silence_size = runtime->boundary;
	}
	err = snd_pcm_kernel_ioctl(substream, SNDRV_PCM_IOCTL_SW_PARAMS, sw);
	if (err < 0)
		return err;

	return snd_pcm_kernel_ioctl(substream, SNDRV_PCM_IOCTL_PREPARE, NULL);
}

struct macho_audio_pcm {
	struct snd_pcm_substream *sub;
	int error;
	u64 origin;
	struct macho_audio_pcm_clock clock;
	u64 capture_frame;
	u64 capture_skip;
	snd_pcm_uframes_t hw_position;
	snd_pcm_uframes_t avail;
};

static int macho_audio_pcm_open(struct snd_pcm *pcm, int dir,
				const struct macho_audio_stream_rt *stream,
				u32 rate, struct macho_audio_pcm *io)
{
	struct file file = { .f_flags = O_NONBLOCK };
	int err;

	if (!stream->present)
		return 0;
	file.f_flags |= dir == SNDRV_PCM_STREAM_PLAYBACK ? O_WRONLY : O_RDONLY;
	err = snd_pcm_open_substream(pcm, dir, &file, &io->sub);
	if (err)
		return err;
	err = macho_audio_configure_substream(io->sub, stream, rate);
	if (err) {
		snd_pcm_release_substream(io->sub);
		io->sub = NULL;
	}
	return err;
}

static void macho_audio_pcm_close(struct snd_pcm *pcm, struct macho_audio_pcm *io)
{
	if (!io->sub)
		return;
	guard(mutex)(&pcm->open_mutex);
	snd_pcm_release_substream(io->sub);
	io->sub = NULL;
}

static int macho_audio_pcm_result(const struct macho_audio_pcm *play,
				  const struct macho_audio_pcm *capture, u32 required)
{
	if ((required & MACHO_AUDIO_PLAYBACK) && !play->sub)
		return play->error ?: -ENODEV;
	if ((required & MACHO_AUDIO_CAPTURE) && !capture->sub)
		return capture->error ?: -ENODEV;
	if (!play->sub && !capture->sub)
		return play->error ?: capture->error ?: -ENODEV;
	return 0;
}

static int macho_audio_pcm_start(struct macho_audio_pcm *io)
{
	struct snd_pcm_runtime *runtime = io->sub->runtime;
	int err;

	guard(pcm_stream_lock_irq)(io->sub);
	io->origin = runtime->hw_ptr_wrap + runtime->status->hw_ptr;
	err = snd_pcm_start(io->sub);
	if (err)
		return err;
	macho_audio_pcm_clock_start(&io->clock, timespec64_to_ns(&runtime->trigger_tstamp));
	return 0;
}

static int macho_audio_pcm_observe(struct macho_audio_pcm *io,
				   struct macho_audio_timeline *playback)
{
	struct snd_pcm_runtime *runtime = io->sub->runtime;
	u64 hw;
	int err = 0;

	guard(pcm_stream_lock_irq)(io->sub);
	if (snd_pcm_running(io->sub))
		err = snd_pcm_update_hw_ptr(io->sub);
	/* An update that detects XRUN may still yield the final DMA position. */
	io->hw_position = runtime->status->hw_ptr;
	hw = runtime->hw_ptr_wrap + io->hw_position;
	if (hw >= io->origin) {
		const struct timespec64 stamp = {
			.tv_sec = runtime->status->tstamp.tv_sec,
			.tv_nsec = runtime->status->tstamp.tv_nsec,
		};
		u64 time_ns = timespec64_valid_strict(&stamp) ? timespec64_to_ns(&stamp) : 0;

		macho_audio_pcm_clock_update(&io->clock, hw - io->origin, time_ns);
	}
	io->avail = 0;
	switch (runtime->state) {
	case SNDRV_PCM_STATE_RUNNING:
		if (playback && !err && runtime->stop_threshold == runtime->boundary &&
		    snd_pcm_playback_avail(runtime) >= runtime->buffer_size) {
			snd_pcm_uframes_t lead = min_t(snd_pcm_uframes_t, runtime->period_size,
						       MACHO_AUDIO_PERIOD_FRAMES);
			snd_pcm_uframes_t next;

			/*
			 * The ready-to-play region is already silent. Leave a guard
			 * period between DMA and the next write, retaining the trigger.
			 */
			next = macho_audio_gap_target(io->hw_position, lead, runtime->boundary);
			err = pcm_lib_apply_appl_ptr(io->sub, next);
			if (!err)
				macho_audio_timeline_skip(playback, io->clock.latest.frames + lead);
		}
		fallthrough;
	case SNDRV_PCM_STATE_DRAINING:
		io->avail = snd_pcm_avail(io->sub);
		return err;
	case SNDRV_PCM_STATE_XRUN:
		return -EPIPE;
	case SNDRV_PCM_STATE_SUSPENDED:
		return -ESTRPIPE;
	case SNDRV_PCM_STATE_DISCONNECTED:
		return -ENODEV;
	default:
		return -EBADFD;
	}
}

static struct macho_audio_output_bank *macho_audio_bank(struct macho_audio_engine *eng,
							u64 loop)
{
	for (u32 i = 0; i < MACHO_AUDIO_OUTPUT_BANKS; i++) {
		if (eng->output[i].loop == loop)
			return &eng->output[i];
	}
	return NULL;
}

/* ring_lock protects mix ownership, input positions, and the published cursors. */
static void macho_audio_erase(struct macho_audio_engine *eng, u64 start, u64 end)
{
	u32 ch = eng->out_stream.channels;

	while (start < end) {
		u32 frame = start % MACHO_AUDIO_RING_FRAMES;
		u32 count = min_t(u64, end - start, MACHO_AUDIO_RING_FRAMES - frame);
		u64 loop = div_u64(start, MACHO_AUDIO_RING_FRAMES);
		struct macho_audio_output_bank *bank = macho_audio_bank(eng, loop);

		if (bank)
			memset(bank->samples + frame * ch, 0, count * ch * sizeof(s32));
		start += count;
	}
}

static s64 macho_audio_link_time(const struct macho_audio_pcm *io, u64 frame, u32 rate)
{
	struct snd_pcm_substream *sub = io->sub;
	struct snd_pcm_audio_tstamp_config config = {
		.type_requested = SNDRV_PCM_AUDIO_TSTAMP_TYPE_LINK,
	};
	struct snd_pcm_audio_tstamp_report report = {};
	struct timespec64 system = {}, link = {};
	u64 system_ns;
	u32 period;

	if (!rate || !sub->ops->get_time_info ||
	    !(sub->runtime->hw.info & SNDRV_PCM_INFO_HAS_LINK_ATIME))
		return 0;

	/* Read the pair under the same lock as an ALSA status query. */
	scoped_guard(pcm_stream_lock_irq, sub) {
		if (!snd_pcm_running(sub) ||
		    sub->ops->get_time_info(sub, &system, &link, &config, &report) ||
		    report.actual_type != SNDRV_PCM_AUDIO_TSTAMP_TYPE_LINK ||
		    !timespec64_valid_strict(&system) || !timespec64_valid_strict(&link))
			return 0;
		period = sub->runtime->period_size;
		system_ns = timespec64_to_ns(&system);
		/* Don't pair a stale system sample with a later period's link reading. */
		if (ktime_get_raw_ns() - system_ns > div_u64((u64)period * NSEC_PER_SEC, rate))
			return io->clock.latest.frames - frame < period ? -EAGAIN : 0;
	}
	return macho_audio_pcm_link_time(&io->clock, frame, system_ns, timespec64_to_ns(&link),
					 rate, MACHO_AUDIO_RING_FRAMES, period);
}

static void macho_audio_publish(struct macho_audio_engine *eng,
				const struct macho_audio_timeline *clock,
				const struct macho_audio_pcm *master, u32 rate, bool anchor)
{
	struct macho_audio_status_hw *status = eng->status_backing.status;
	u32 frame = clock->played % MACHO_AUDIO_RING_FRAMES;
	u64 loop = div_u64(clock->played, MACHO_AUDIO_RING_FRAMES);
	u64 boundary = clock->played - frame;
	u64 time = master->clock.start_ns;
	bool wrapped = (u32)loop != READ_ONCE(status->current_loop_count);

	/* Only the pump publishes the loop count. Never nest ALSA and ring locks. */
	if (!anchor && wrapped) {
		s64 link = macho_audio_link_time(master, boundary - clock->epoch, rate);

		if (link == -EAGAIN)
			wrapped = false;
		else if (link > 0 && link > status->last_loop_time)
			time = link;
		else
			time = macho_audio_pcm_wrap_time(&master->clock, boundary - clock->epoch,
							status->last_loop_time, rate);
	}

	guard(spinlock)(&eng->ring_lock);
	if (eng->out_stream.present)
		macho_audio_erase(eng, eng->played_frame, clock->played);
	eng->played_frame = clock->played;
	eng->write_head = clock->staged;
	WRITE_ONCE(status->erase_head_sample_frame, frame);
	if (anchor || wrapped)
		macho_audio_status_write(status, loop, time);
}

static snd_pcm_sframes_t macho_audio_write(struct macho_audio_engine *eng,
					 struct macho_audio_pcm *play,
					 struct macho_audio_timeline *clock,
					 s32 *mix, void *pcm_buf, u32 chunk)
{
	u32 pending = macho_audio_timeline_pending(clock);
	u32 ch = eng->out_stream.channels;
	u32 offset = 0;
	snd_pcm_sframes_t put;

	if (pending) {
		/* The converted block keeps the exact suffix across a short write. */
		offset = macho_audio_timeline_offset(clock);
	} else {
		u64 pos = clock->accepted;
		u32 copied = 0;

		scoped_guard(spinlock, &eng->ring_lock) {
			while (copied < chunk) {
				u32 frame = pos % MACHO_AUDIO_RING_FRAMES;
				u32 count = min(chunk - copied, MACHO_AUDIO_RING_FRAMES - frame);
				u64 loop = div_u64(pos, MACHO_AUDIO_RING_FRAMES);
				struct macho_audio_output_bank *bank = macho_audio_bank(eng, loop);
				size_t bytes = count * ch * sizeof(*mix);

				if (bank)
					memcpy(mix + copied * ch, bank->samples + frame * ch, bytes);
				else
					memset(mix + copied * ch, 0, bytes);
				pos += count;
				copied += count;
			}
			macho_audio_timeline_stage(clock, chunk);
			eng->write_head = clock->staged;
		}
		if (eng->use_sw_out_mute && atomic_read(&eng->sw_out_mute)) {
			memset(mix, 0, chunk * ch * sizeof(*mix));
		} else if (eng->use_sw_out_volume) {
			u32 step = clamp_t(u32, (u32)atomic_read(&eng->sw_out_volume), 0U, 100U);
			u32 gain_q16 = macho_audio_sw_gain_q16[step];

			if (gain_q16 == 0) {
				memset(mix, 0, chunk * ch * sizeof(*mix));
			} else if (gain_q16 < 65536U) {
				u32 total = chunk * ch;

				for (u32 i = 0; i < total; i++)
					mix[i] = (s32)(((s64)mix[i] * gain_q16) >> 16);
			}
		}
		convert_q28_to_hw(mix, pcm_buf, chunk * ch, eng->out_stream.alsa_format);
		pending = chunk;
	}
	put = __snd_pcm_lib_xfer(play->sub, pcm_buf + frames_to_bytes(play->sub->runtime, offset),
				true, pending, true);
	macho_audio_timeline_accept(clock, put);
	return put;
}

static int macho_audio_prime_output(struct macho_audio_engine *eng,
				     struct macho_audio_pcm *play,
				     struct macho_audio_timeline *clock,
				     s32 *mix, void *pcm_buf, u32 period)
{
	u32 size = min_t(snd_pcm_uframes_t, play->sub->runtime->buffer_size,
			 MACHO_AUDIO_QUEUE_FRAMES);

	while (clock->accepted - clock->epoch < size) {
		u32 chunk = min_t(u64, period, clock->epoch + size - clock->accepted);
		snd_pcm_sframes_t put;

		do {
			put = macho_audio_write(eng, play, clock, mix, pcm_buf, chunk);
			if (put <= 0)
				return put ?: -EIO;
		} while (macho_audio_timeline_pending(clock));
	}
	return 0;
}

static snd_pcm_sframes_t macho_audio_read(struct macho_audio_engine *eng,
					struct macho_audio_pcm *capture,
					s32 *mix, void *pcm_buf, u32 period)
{
	u32 ch = eng->in_stream.channels;
	u32 skipped, valid;
	snd_pcm_sframes_t frames;

	frames = __snd_pcm_lib_xfer(capture->sub, pcm_buf, true, period, true);
	if (frames <= 0)
		return frames;
	/* A capture trigger can precede the shared playback epoch. */
	skipped = min_t(u64, frames, capture->capture_skip);
	capture->capture_skip -= skipped;
	valid = frames - skipped;
	if (!valid)
		return frames;
	convert_hw_to_q31(pcm_buf + frames_to_bytes(capture->sub->runtime, skipped),
			  mix, valid * ch, eng->in_stream.alsa_format);
	guard(spinlock)(&eng->ring_lock);
	for (u32 i = 0; i < valid; i++) {
		u64 pos = capture->capture_frame + i;
		u32 frame = pos % MACHO_AUDIO_RING_FRAMES;

		memcpy(eng->in_ring + frame * ch, mix + i * ch, ch * sizeof(*mix));
		eng->in_position[frame] = pos;
	}
	capture->capture_frame += valid;
	eng->capture_head = capture->capture_frame;
	return frames;
}

static void macho_audio_capture_reset(struct macho_audio_engine *eng, u64 frame)
{
	guard(spinlock)(&eng->ring_lock);
	for (u32 i = 0; i < MACHO_AUDIO_RING_FRAMES; i++) {
		if (eng->in_position[i] >= frame)
			eng->in_position[i] = U64_MAX;
	}
	eng->capture_head = frame;
}

static bool macho_audio_pcm_stopped(struct macho_audio_engine *eng, struct snd_card *card)
{
	return READ_ONCE(eng->disconnected) || READ_ONCE(card->shutdown);
}

static void macho_audio_lose_capture(struct macho_audio_engine *eng,
				     struct macho_audio_pcm *capture)
{
	scoped_guard(spinlock, &eng->ring_lock)
		eng->pump_directions &= ~MACHO_AUDIO_CAPTURE;
	macho_audio_pcm_close(eng->pcm, capture);
}

static bool macho_audio_recoverable(int err)
{
	return err == -EPIPE || err == -ESTRPIPE;
}

static int macho_audio_prepare_again(struct macho_audio_pcm *io)
{
	int err;

	if (READ_ONCE(io->sub->runtime->state) == SNDRV_PCM_STATE_RUNNING) {
		err = snd_pcm_kernel_ioctl(io->sub, SNDRV_PCM_IOCTL_DROP, NULL);
		if (err)
			return err;
	}
	return snd_pcm_kernel_ioctl(io->sub, SNDRV_PCM_IOCTL_PREPARE, NULL);
}

static void macho_audio_align_capture(struct macho_audio_pcm *capture,
				      const struct macho_audio_pcm *play,
				      const struct macho_audio_timeline *clock, u32 rate)
{
	s64 offset = 0;

	if (play->sub) {
		s64 ns = (s64)(capture->clock.start_ns - play->clock.latest.time_ns);
		s32 rem;

		offset = (s64)play->clock.latest.frames + div_s64_rem(ns * rate, NSEC_PER_SEC, &rem);
		/* Round toward the preceding frame when capture starts first. */
		offset -= rem < 0;
	}
	capture->capture_frame = clock->epoch + max_t(s64, offset, 0);
	capture->capture_skip = max_t(s64, -offset, 0);
}

static int macho_audio_start_input(struct macho_audio_pcm *capture,
				   const struct macho_audio_pcm *play,
				   const struct macho_audio_timeline *clock, u32 rate)
{
	int err = macho_audio_pcm_start(capture);

	if (err)
		return err;
	macho_audio_align_capture(capture, play, clock, rate);
	return 0;
}

static int macho_audio_run(struct macho_audio_engine *eng, struct snd_card *card,
			   struct macho_audio_pcm *play, struct macho_audio_pcm *capture,
			   struct macho_audio_timeline *clock, s32 *mix, void *pcm_buf,
			   void *capture_buf, u32 out_period, u32 in_period, u32 rate)
{
	struct macho_audio_pcm *master = play->sub ? play : capture;
	struct snd_pcm_runtime *runtime = master->sub->runtime;
	u64 stop_frame = 0, stop_deadline = 0;
	bool recovering = false, capture_recovering = false, draining = false;
	int transfer_err = 0;

	while (!macho_audio_pcm_stopped(eng, card)) {
		bool stopping = kthread_should_stop();
		bool capture_more = false;
		snd_pcm_sframes_t moved;
		u32 period;
		int err, input_err = 0;

		if (stopping && (!READ_ONCE(eng->drain_on_stop) || !play->sub))
			return 0;
		err = macho_audio_pcm_observe(master, play->sub ? clock : NULL);
		err = err ?: transfer_err;
		macho_audio_timeline_consume(clock, master->clock.latest.frames, !!play->sub);
		if (clock->played > clock->epoch)
			recovering = false;
		macho_audio_publish(eng, clock, master, rate, false);
		if (stopping) {
			if (!stop_deadline) {
				/* Apple stops at the current hardware frame on its next loop. */
				stop_frame = clock->played + MACHO_AUDIO_RING_FRAMES;
				stop_deadline = ktime_get_raw_ns() +
					div_u64((stop_frame - clock->played + runtime->buffer_size) *
						NSEC_PER_SEC, rate);
			}
			if (clock->played >= stop_frame || err || ktime_get_raw_ns() >= stop_deadline)
				return 0;
			if (!draining && clock->accepted >= stop_frame) {
				err = snd_pcm_kernel_ioctl(play->sub, SNDRV_PCM_IOCTL_DRAIN, NULL);
				if (err && err != -EAGAIN)
					return err;
				draining = true;
				continue;
			}
		}
		if (macho_audio_recoverable(err)) {
			u64 base = macho_audio_timeline_recover(clock, MACHO_AUDIO_RING_FRAMES,
							       play->sub && err == -EPIPE);

			if (recovering)
				return err;
			err = macho_audio_prepare_again(master);
			if (err)
				return err;
			/* Finish capture reconfiguration while playback is still stopped. */
			if (play->sub && capture->sub && macho_audio_prepare_again(capture))
				macho_audio_lose_capture(eng, capture);
			if (capture->sub)
				macho_audio_capture_reset(eng, base);
			macho_audio_timeline_anchor(clock, base);
			if (play->sub) {
				err = macho_audio_prime_output(eng, play, clock, mix, pcm_buf,
							       out_period);
				if (err)
					return err;
				/* Start capture first so a failed trigger can also be closed here. */
				if (capture->sub && macho_audio_pcm_start(capture))
					macho_audio_lose_capture(eng, capture);
			}
			err = macho_audio_pcm_start(master);
			if (err)
				return err;
			if (capture->sub)
				macho_audio_align_capture(capture, play, clock, rate);
			/* A mid-loop trigger cannot timestamp the start of this loop. */
			macho_audio_publish(eng, clock, master, rate,
					    !(base % MACHO_AUDIO_RING_FRAMES));
			recovering = true;
			transfer_err = 0;
			capture_recovering = false;
			continue;
		}
		if (err)
			return err;

		if (capture->sub && !stopping) {
			if (play->sub)
				input_err = macho_audio_pcm_observe(capture, NULL);
			if (!input_err && capture->avail) {
				moved = macho_audio_read(eng, capture, mix, capture_buf, in_period);
				if (moved > 0) {
					capture_recovering = false;
					capture_more = !play->sub || moved < capture->avail;
				} else {
					input_err = moved;
				}
			}
			if (macho_audio_recoverable(input_err)) {
				if (!play->sub) {
					transfer_err = input_err;
					continue;
				}
				if (!capture_recovering) {
					input_err = macho_audio_prepare_again(capture);
					if (!input_err)
						input_err = macho_audio_start_input(capture, play, clock, rate);
					if (!input_err) {
						macho_audio_capture_reset(eng, capture->capture_frame);
						capture_recovering = true;
					}
				}
			}
			if (input_err && input_err != -EAGAIN) {
				if (!play->sub)
					return input_err;
				macho_audio_lose_capture(eng, capture);
			}
		}

		period = play->sub ? out_period : in_period;
		if (play->sub) {
			u32 pending = macho_audio_timeline_pending(clock);
			u64 end = clock->played + MACHO_AUDIO_QUEUE_FRAMES;
			u32 chunk;

			if (stopping)
				end = min(end, stop_frame);
			chunk = min_t(u64, period, end - min(clock->accepted, end));
			if ((pending || chunk) && master->avail >= (pending ?: chunk)) {
				moved = macho_audio_write(eng, play, clock, mix, pcm_buf, chunk);
				if (macho_audio_recoverable(moved)) {
					transfer_err = moved;
					continue;
				}
				if (moved > 0)
					continue;
				if (moved && moved != -EAGAIN)
					return moved;
			}
		}
		if (capture_more)
			continue;

		/* IRQ-driven pacing, with a high-res sub-period check for no-period-wakeup PCM. */
		__wait_event_hrtimeout(runtime->sleep,
			(!stopping && kthread_should_stop()) || macho_audio_pcm_stopped(eng, card) ||
			READ_ONCE(runtime->state) !=
				(draining ? SNDRV_PCM_STATE_DRAINING : SNDRV_PCM_STATE_RUNNING) ||
			READ_ONCE(runtime->status->hw_ptr) != master->hw_position,
			ns_to_ktime(max_t(u64, 500 * NSEC_PER_USEC,
					  div_u64((u64)period * NSEC_PER_SEC,
						  2ULL * max(1U, rate)))),
			(TASK_UNINTERRUPTIBLE | TASK_NOLOAD));
	}
	return -ENODEV;
}

static int macho_audio_pump_fn(void *data)
{
	struct macho_audio_engine *eng = data;
	struct snd_card *card = READ_ONCE(eng->card);
	struct snd_pcm *pcm = READ_ONCE(eng->pcm);
	struct macho_audio_pcm play = {}, capture = {};
	struct macho_audio_timeline clock = {};
	u32 rate = READ_ONCE(eng->sample_rate);
	u32 required = READ_ONCE(eng->pump_wanted);
	u32 out_period = 0, in_period = 0, count;
	s32 *mix = NULL;
	void *pcm_buf = NULL, *capture_buf = NULL;
	bool ready = false, lost = false;
	int err = -ENODEV;

	sched_set_fifo(current);
	current->timer_slack_ns = 0;
	if (!pcm || !card)
		goto out;
	scoped_guard(mutex, &pcm->open_mutex) {
		struct macho_audio_pcm *io[] = { &play, &capture };
		const struct macho_audio_stream_rt *stream[] = { &eng->out_stream, &eng->in_stream };
		int first = required == MACHO_AUDIO_CAPTURE ? SNDRV_PCM_STREAM_CAPTURE :
			    SNDRV_PCM_STREAM_PLAYBACK;
		bool half_duplex = pcm->info_flags & SNDRV_PCM_INFO_HALF_DUPLEX;

		/* n_disconnect marks the engine while holding this same mutex. */
		if (macho_audio_pcm_stopped(eng, card))
			goto out;
		if (half_duplex && required == (MACHO_AUDIO_PLAYBACK | MACHO_AUDIO_CAPTURE)) {
			err = -EBUSY;
			goto out;
		}
		for (int i = 0; i < 2; i++) {
			int dir = first ^ i;

			io[dir]->error = macho_audio_pcm_open(pcm, dir, stream[dir], rate, io[dir]);
			if (half_duplex && io[dir]->sub)
				break;
		}
	}
	err = macho_audio_pcm_result(&play, &capture, required);
	if (err)
		goto out;
	if (play.sub)
		out_period = min_t(snd_pcm_uframes_t, play.sub->runtime->period_size,
				   MACHO_AUDIO_QUEUE_FRAMES);
	if (capture.sub)
		in_period = min_t(snd_pcm_uframes_t, capture.sub->runtime->period_size,
				  MACHO_AUDIO_RING_FRAMES);
	count = max(out_period * eng->out_stream.channels, in_period * eng->in_stream.channels);
	mix = kvcalloc(count, sizeof(*mix), GFP_KERNEL);
	if (!mix) {
		err = -ENOMEM;
		goto out;
	}
	if (play.sub) {
		pcm_buf = kvcalloc(out_period * eng->out_stream.channels, sizeof(u32), GFP_KERNEL);
		if (!pcm_buf) {
			play.error = -ENOMEM;
			macho_audio_pcm_close(pcm, &play);
		}
	}
	if (capture.sub) {
		capture_buf = kvcalloc(in_period * eng->in_stream.channels, sizeof(u32), GFP_KERNEL);
		if (!capture_buf) {
			capture.error = -ENOMEM;
			macho_audio_pcm_close(pcm, &capture);
		}
	}
	err = macho_audio_pcm_result(&play, &capture, required);
	if (err)
		goto out;
	if (play.sub) {
		play.error = macho_audio_prime_output(eng, &play, &clock, mix, pcm_buf, out_period);
		if (!play.error)
			play.error = macho_audio_pcm_start(&play);
		if (play.error) {
			macho_audio_pcm_close(pcm, &play);
			macho_audio_timeline_anchor(&clock, 0);
		}
	}
	if (capture.sub) {
		capture.error = macho_audio_start_input(&capture, &play, &clock, rate);
		if (capture.error)
			macho_audio_pcm_close(pcm, &capture);
	}
	err = macho_audio_pcm_result(&play, &capture, required);
	if (err)
		goto out;
	macho_audio_publish(eng, &clock, play.sub ? &play : &capture, rate, true);
	scoped_guard(spinlock, &eng->ring_lock) {
		eng->pump_directions = (play.sub ? MACHO_AUDIO_PLAYBACK : 0) |
				       (capture.sub ? MACHO_AUDIO_CAPTURE : 0);
		WRITE_ONCE(eng->running, true);
	}
	eng->pump_result = 0;
	complete(&eng->pump_ready);
	ready = true;
	err = macho_audio_run(eng, card, &play, &capture, &clock, mix, pcm_buf,
			      capture_buf, out_period, in_period, rate);

out:
	if (ready && err && !macho_audio_pcm_stopped(eng, card)) {
		guard(spinlock)(&eng->ring_lock);
		if (eng->running) {
			WRITE_ONCE(eng->running, false);
			eng->pump_directions = 0;
			eng->io_generation++;
			macho_audio_status_write(eng->status_backing.status, 0, 0);
			WRITE_ONCE(eng->status_backing.status->erase_head_sample_frame, 0);
			lost = true;
		}
	}
	macho_audio_pcm_close(pcm, &play);
	macho_audio_pcm_close(pcm, &capture);
	kvfree(capture_buf);
	kvfree(pcm_buf);
	kvfree(mix);

	if (!ready) {
		eng->pump_result = err;
		complete(&eng->pump_ready);
	} else if (lost && !READ_ONCE(eng->disconnected)) {
		pr_warn_ratelimited("macho-audio: PCM stopped on %s: %d\n", eng->engine_uid, err);
		macho_io_notify_audio_engine_event(eng->engine_cookie,
						   MACHO_AUDIO_NOTIFY_ENGINE_STOPPED, 0);
	}

	/* The control path retains the task pointer until it joins us. */
	while (!kthread_should_stop()) {
		set_current_state(TASK_INTERRUPTIBLE);
		if (!kthread_should_stop())
			schedule();
		__set_current_state(TASK_RUNNING);
	}
	return 0;
}

static void macho_audio_probe_stream(struct snd_pcm *pcm, int dir,
				     struct macho_audio_stream_rt *st,
				     bool is_hdmi)
{
	static const struct {
		unsigned int rate;
		unsigned int mask;
	} std_rates[] = {
		{ 44100, SNDRV_PCM_RATE_44100 },
		{ 48000, SNDRV_PCM_RATE_48000 },
		{ 88200, SNDRV_PCM_RATE_88200 },
		{ 96000, SNDRV_PCM_RATE_96000 },
		{ 176400, SNDRV_PCM_RATE_176400 },
		{ 192000, SNDRV_PCM_RATE_192000 },
	};
	struct file dummy_file = { .f_flags = dir == SNDRV_PCM_STREAM_PLAYBACK ? O_WRONLY : O_RDONLY };
	struct snd_pcm_substream *sub = NULL;
	struct snd_pcm_hardware hw;

	if (pcm->streams[dir].substream_count == 0 || !pcm->streams[dir].substream)
		return;

	scoped_guard(mutex, &pcm->open_mutex) {
		if (snd_pcm_open_substream(pcm, dir, &dummy_file, &sub) < 0)
			return;
		hw = sub->runtime->hw;
		snd_pcm_release_substream(sub);
	}

	if (hw.formats & SNDRV_PCM_FMTBIT_S16_LE) {
		st->alsa_format = SNDRV_PCM_FORMAT_S16_LE;
		st->numeric_rep = MACHO_AUDIO_REP_SINT;
		st->bit_depth = 16;
		st->bit_width = 16;
	} else if (hw.formats & SNDRV_PCM_FMTBIT_S32_LE) {
		st->alsa_format = SNDRV_PCM_FORMAT_S32_LE;
		st->numeric_rep = MACHO_AUDIO_REP_SINT;
		st->bit_depth = 32;
		st->bit_width = 32;
	} else if (hw.formats & SNDRV_PCM_FMTBIT_S24_LE) {
		st->alsa_format = SNDRV_PCM_FORMAT_S24_LE;
		st->numeric_rep = MACHO_AUDIO_REP_SINT;
		st->bit_depth = 24;
		st->bit_width = 32;
	} else if (hw.formats & SNDRV_PCM_FMTBIT_FLOAT_LE) {
		st->alsa_format = SNDRV_PCM_FORMAT_FLOAT_LE;
		st->numeric_rep = MACHO_AUDIO_REP_FLOAT;
		st->bit_depth = 32;
		st->bit_width = 32;
	} else {
		return;
	}

	st->present = true;
	st->cookie = atomic64_inc_return(&macho_audio_next_cookie);
	st->stream_id = dir == SNDRV_PCM_STREAM_PLAYBACK ? 0U : 1U;
	st->direction = dir == SNDRV_PCM_STREAM_PLAYBACK ? 0U : 1U;
	st->sample_format = MACHO_AUDIO_FMT_LPCM;
	st->channels = (hw.channels_min <= 2 && hw.channels_max >= 2) ? 2U :
		       clamp_t(u32, hw.channels_min, 1U, MACHO_AUDIO_MAX_CHANNELS);
	if (dir == SNDRV_PCM_STREAM_PLAYBACK)
		st->terminal_type = is_hdmi ? 0x0602U : 0x0301U;
	else
		st->terminal_type = 0x0201U;

	st->rate_count = 0;
	for (unsigned int i = 0; i < ARRAY_SIZE(std_rates) &&
				 st->rate_count < MACHO_AUDIO_MAX_RATES; i++) {
		unsigned int r = std_rates[i].rate;

		if (r < hw.rate_min || r > hw.rate_max)
			continue;
		if ((hw.rates & std_rates[i].mask) ||
		    (hw.rates & SNDRV_PCM_RATE_CONTINUOUS))
			st->rates[st->rate_count++] = r;
	}
	if (st->rate_count == 0)
		st->rates[st->rate_count++] = clamp_t(u32, 48000U,
						      hw.rate_min ?: 48000U,
						      hw.rate_max ?: 48000U);
}

static struct snd_kcontrol *macho_audio_find_kctl_locked(struct snd_card *card,
							 const char *name)
{
	struct snd_kcontrol *kctl;

	list_for_each_entry(kctl, &card->controls, list) {
		if (kctl->id.iface == SNDRV_CTL_ELEM_IFACE_MIXER &&
		    kctl->id.index == 0 &&
		    !strcmp(kctl->id.name, name))
			return kctl;
	}
	return NULL;
}

static int macho_audio_kctl_rw_locked(struct snd_card *card, struct snd_kcontrol *kctl,
				      bool write, s32 *io_val, s32 *out_min, s32 *out_max)
{
	struct snd_ctl_elem_info *info __free(kfree) = kzalloc_obj(*info);
	struct snd_ctl_elem_value *val __free(kfree) = kzalloc_obj(*val);
	unsigned int count;
	int err;

	if (!info || !val || !kctl->info || !kctl->get)
		return -EINVAL;
	info->id = kctl->id;
	err = kctl->info(kctl, info);
	if (err < 0)
		return err;
	if (info->type != SNDRV_CTL_ELEM_TYPE_INTEGER &&
	    info->type != SNDRV_CTL_ELEM_TYPE_BOOLEAN)
		return -EINVAL;

	count = clamp_t(unsigned int, info->count, 1U, 8U);
	if (out_min)
		*out_min = info->type == SNDRV_CTL_ELEM_TYPE_BOOLEAN ? 0 :
			   (s32)info->value.integer.min;
	if (out_max)
		*out_max = info->type == SNDRV_CTL_ELEM_TYPE_BOOLEAN ? 1 :
			   (s32)info->value.integer.max;

	val->id = kctl->id;
	err = kctl->get(kctl, val);
	if (err < 0)
		return err;

	if (write) {
		if (!kctl->put)
			return -EPERM;
		for (unsigned int c = 0; c < count; c++)
			val->value.integer.value[c] = *io_val;
		err = kctl->put(kctl, val);
		if (err < 0)
			return err;
		if (err > 0)
			snd_ctl_notify_one(card, SNDRV_CTL_EVENT_MASK_VALUE, kctl, 0);
	} else if (io_val) {
		*io_val = (s32)val->value.integer.value[0];
	}
	return 0;
}

static void macho_audio_init_and_bind_controls(struct macho_audio_engine *eng)
{
	static const char * const unmute_switches[] = {
		"Master Playback Switch",
		"PCM Playback Switch",
		"Speaker Playback Switch",
		"Headphone Playback Switch",
		"Front Playback Switch",
		"Capture Switch",
	};
	static const char * const init_volumes[] = {
		"Master Playback Volume",
		"PCM Playback Volume",
		"Speaker Playback Volume",
		"Headphone Playback Volume",
		"Front Playback Volume",
		"Capture Volume",
	};
	static const char * const out_vol_candidates[] = {
		"Master Playback Volume",
		"PCM Playback Volume",
		"Speaker Playback Volume",
		"Headphone Playback Volume",
		"Front Playback Volume",
	};
	static const char * const out_mute_candidates[] = {
		"Master Playback Switch",
		"PCM Playback Switch",
		"Speaker Playback Switch",
		"Headphone Playback Switch",
	};
	static const char * const in_vol_candidates[] = {
		"Capture Volume",
		"Mic Capture Volume",
	};
	static const char * const in_mute_candidates[] = {
		"Capture Switch",
	};
	struct snd_card *card = eng->card;
	unsigned int def_pct = clamp_t(unsigned int, READ_ONCE(macho_audio_default_volume), 0U, 100U);
	bool has_out_vol = false, has_out_mute = false;

	if (eng->transport_type == MACHO_AUDIO_TRANSPORT_HDMI)
		return;

	if (eng->pcm->device == 0) {
		guard(rwsem_write)(&card->controls_rwsem);
		if (card->shutdown)
			return;

		/* Ensure codec analog paths start unmuted at default_volume hardware gain. */
		for (unsigned int i = 0; i < ARRAY_SIZE(unmute_switches); i++) {
			struct snd_kcontrol *kctl = macho_audio_find_kctl_locked(card, unmute_switches[i]);
			s32 one = 1;

			if (kctl)
				macho_audio_kctl_rw_locked(card, kctl, true, &one, NULL, NULL);
		}
		for (unsigned int i = 0; i < ARRAY_SIZE(init_volumes); i++) {
			struct snd_kcontrol *kctl = macho_audio_find_kctl_locked(card, init_volumes[i]);
			s32 cur = 0, lo = 0, hi = 0;

			if (kctl && macho_audio_kctl_rw_locked(card, kctl, false, &cur, &lo, &hi) == 0 &&
			    hi > lo && cur <= lo) {
				s32 target = lo + (s32)DIV_ROUND_CLOSEST((u64)(hi - lo) * def_pct, 100U);

				macho_audio_kctl_rw_locked(card, kctl, true, &target, NULL, NULL);
			}
		}

		if (eng->out_stream.present) {
			for (unsigned int i = 0; i < ARRAY_SIZE(out_vol_candidates); i++) {
				struct snd_kcontrol *kctl = macho_audio_find_kctl_locked(card, out_vol_candidates[i]);
				s32 cur = 0, lo = 0, hi = 0;

				if (!kctl || macho_audio_kctl_rw_locked(card, kctl, false, &cur, &lo, &hi) < 0 ||
				    hi <= lo)
					continue;
				eng->controls[eng->control_count] = (struct macho_audio_control_rt){
					.cookie = atomic64_inc_return(&macho_audio_next_cookie),
					.control_id = eng->control_count + 1,
					.type = MACHO_AUDIO_CTL_TYPE_LEVEL,
					.subtype = MACHO_AUDIO_CTL_SUB_VOLUME,
					.usage = MACHO_AUDIO_CTL_USAGE_OUT,
					.elem_id = kctl->id,
					.min_value = lo,
					.max_value = hi,
					.min_db_fixed = -64 * 65536,
					.max_db_fixed = 0,
					.cached_value = cur,
				};
				eng->control_count++;
				has_out_vol = true;
				break;
			}
			for (unsigned int i = 0; i < ARRAY_SIZE(out_mute_candidates); i++) {
				struct snd_kcontrol *kctl = macho_audio_find_kctl_locked(card, out_mute_candidates[i]);
				s32 sw = 1;

				if (!kctl || macho_audio_kctl_rw_locked(card, kctl, false, &sw, NULL, NULL) < 0)
					continue;
				eng->controls[eng->control_count] = (struct macho_audio_control_rt){
					.cookie = atomic64_inc_return(&macho_audio_next_cookie),
					.control_id = eng->control_count + 1,
					.type = MACHO_AUDIO_CTL_TYPE_TOGGLE,
					.subtype = MACHO_AUDIO_CTL_SUB_MUTE,
					.usage = MACHO_AUDIO_CTL_USAGE_OUT,
					.elem_id = kctl->id,
					.invert_bool = true,
					.min_value = 0,
					.max_value = 1,
					.cached_value = sw ? 0 : 1,
				};
				eng->control_count++;
				has_out_mute = true;
				break;
			}
		}

		if (eng->in_stream.present) {
			for (unsigned int i = 0; i < ARRAY_SIZE(in_vol_candidates); i++) {
				struct snd_kcontrol *kctl = macho_audio_find_kctl_locked(card, in_vol_candidates[i]);
				s32 cur = 0, lo = 0, hi = 0;

				if (!kctl || macho_audio_kctl_rw_locked(card, kctl, false, &cur, &lo, &hi) < 0 ||
				    hi <= lo)
					continue;
				eng->controls[eng->control_count] = (struct macho_audio_control_rt){
					.cookie = atomic64_inc_return(&macho_audio_next_cookie),
					.control_id = eng->control_count + 1,
					.type = MACHO_AUDIO_CTL_TYPE_LEVEL,
					.subtype = MACHO_AUDIO_CTL_SUB_VOLUME,
					.usage = MACHO_AUDIO_CTL_USAGE_IN,
					.elem_id = kctl->id,
					.min_value = lo,
					.max_value = hi,
					.min_db_fixed = -48 * 65536,
					.max_db_fixed = 12 * 65536,
					.cached_value = cur,
				};
				eng->control_count++;
				break;
			}
			for (unsigned int i = 0; i < ARRAY_SIZE(in_mute_candidates); i++) {
				struct snd_kcontrol *kctl = macho_audio_find_kctl_locked(card, in_mute_candidates[i]);
				s32 sw = 1;

				if (!kctl || macho_audio_kctl_rw_locked(card, kctl, false, &sw, NULL, NULL) < 0)
					continue;
				eng->controls[eng->control_count] = (struct macho_audio_control_rt){
					.cookie = atomic64_inc_return(&macho_audio_next_cookie),
					.control_id = eng->control_count + 1,
					.type = MACHO_AUDIO_CTL_TYPE_TOGGLE,
					.subtype = MACHO_AUDIO_CTL_SUB_MUTE,
					.usage = MACHO_AUDIO_CTL_USAGE_IN,
					.elem_id = kctl->id,
					.invert_bool = true,
					.min_value = 0,
					.max_value = 1,
					.cached_value = sw ? 0 : 1,
				};
				eng->control_count++;
				break;
			}
		}
	}

	/*
	 * For playback engines without ALSA hardware mixer controls (e.g. T2 BCE
	 * VHCI PCM, USB/virtio PCMs), publish software IOAudioLevelControl and
	 * IOAudioToggleControl backed by Q16 sample attenuation in macho_audio_write().
	 */
	if (eng->out_stream.present) {
		if (!has_out_vol && eng->control_count < MACHO_AUDIO_MAX_CONTROLS) {
			s32 init_step = macho_audio_pct_to_sw_step(def_pct);

			atomic_set(&eng->sw_out_volume, init_step);
			eng->use_sw_out_volume = true;
			eng->controls[eng->control_count] = (struct macho_audio_control_rt){
				.cookie = atomic64_inc_return(&macho_audio_next_cookie),
				.control_id = eng->control_count + 1,
				.type = MACHO_AUDIO_CTL_TYPE_LEVEL,
				.subtype = MACHO_AUDIO_CTL_SUB_VOLUME,
				.usage = MACHO_AUDIO_CTL_USAGE_OUT,
				.is_software = true,
				.min_value = 0,
				.max_value = 100,
				.min_db_fixed = -45 * 65536,
				.max_db_fixed = 0,
				.cached_value = init_step,
			};
			eng->control_count++;
		}
		if (!has_out_mute && eng->control_count < MACHO_AUDIO_MAX_CONTROLS) {
			atomic_set(&eng->sw_out_mute, 0);
			eng->use_sw_out_mute = true;
			eng->controls[eng->control_count] = (struct macho_audio_control_rt){
				.cookie = atomic64_inc_return(&macho_audio_next_cookie),
				.control_id = eng->control_count + 1,
				.type = MACHO_AUDIO_CTL_TYPE_TOGGLE,
				.subtype = MACHO_AUDIO_CTL_SUB_MUTE,
				.usage = MACHO_AUDIO_CTL_USAGE_OUT,
				.is_software = true,
				.min_value = 0,
				.max_value = 1,
				.cached_value = 0,
			};
			eng->control_count++;
		}
	}
}

static bool macho_audio_rate_supported(const struct macho_audio_stream_rt *stream, u32 rate)
{
	if (!stream->present)
		return true;
	for (u32 i = 0; i < stream->rate_count; i++) {
		if (stream->rates[i] == rate)
			return true;
	}
	return false;
}

static bool macho_audio_can_set_rate(struct macho_audio_engine *eng, u32 dirs, u32 rate)
{
	return (!(dirs & MACHO_AUDIO_PLAYBACK) || macho_audio_rate_supported(&eng->out_stream, rate)) &&
	       (!(dirs & MACHO_AUDIO_CAPTURE) || macho_audio_rate_supported(&eng->in_stream, rate));
}

static u32 macho_audio_pick_default_rate(const struct macho_audio_stream_rt *out_st,
					 const struct macho_audio_stream_rt *in_st)
{
	const struct macho_audio_stream_rt *primary = out_st->present ? out_st : in_st;
	const struct macho_audio_stream_rt *other = out_st->present ? in_st : out_st;

	if (macho_audio_rate_supported(primary, 48000) && macho_audio_rate_supported(other, 48000))
		return 48000;
	if (macho_audio_rate_supported(primary, 44100) && macho_audio_rate_supported(other, 44100))
		return 44100;
	for (u32 i = 0; i < primary->rate_count; i++) {
		if (macho_audio_rate_supported(other, primary->rates[i]))
			return primary->rates[i];
	}
	return primary->rate_count ? primary->rates[0] : 48000U;
}

static void macho_audio_disconnect_work_fn(struct work_struct *work);

static int macho_audio_pcm_register(struct snd_pcm *pcm)
{
	struct snd_card *card;
	struct macho_audio_engine *eng;
	const char *bus_name = NULL;
	bool is_hdmi = false;
	u32 out_ch, in_ch;

	if (!pcm || pcm->internal || !pcm->card)
		return 0;
	card = pcm->card;

	if (strstr(pcm->name, "HDMI") || strstr(pcm->id, "HDMI") ||
	    strstr(pcm->name, "DisplayPort"))
		is_hdmi = true;

	eng = kzalloc_obj(*eng, GFP_KERNEL);
	if (!eng)
		return -ENOMEM;

	refcount_set(&eng->refs, 1);
	INIT_LIST_HEAD(&eng->node);
	INIT_LIST_HEAD(&eng->clients);
	mutex_init(&eng->config_lock);
	mutex_init(&eng->state_lock);
	INIT_WORK(&eng->disconnect_work, macho_audio_disconnect_work_fn);
	init_completion(&eng->pump_ready);
	spin_lock_init(&eng->ring_lock);
	eng->device_cookie = atomic64_inc_return(&macho_audio_next_cookie);
	eng->engine_cookie = atomic64_inc_return(&macho_audio_next_cookie);

	macho_audio_probe_stream(pcm, SNDRV_PCM_STREAM_PLAYBACK, &eng->out_stream, is_hdmi);
	macho_audio_probe_stream(pcm, SNDRV_PCM_STREAM_CAPTURE, &eng->in_stream, is_hdmi);
	if (!eng->out_stream.present && !eng->in_stream.present) {
		kfree(eng);
		return 0;
	}

	eng->card = card;
	eng->pcm = pcm;
	eng->card_number = card->number;

	if (card->dev && card->dev->bus)
		bus_name = card->dev->bus->name;

	if (is_hdmi) {
		eng->transport_type = MACHO_AUDIO_TRANSPORT_HDMI;
	} else if (bus_name && !strcmp(bus_name, "usb")) {
		eng->transport_type = MACHO_AUDIO_TRANSPORT_USB;
	} else if (bus_name && !strcmp(bus_name, "virtio")) {
		eng->transport_type = MACHO_AUDIO_TRANSPORT_VIRTUAL;
	} else if (strstr(card->driver, "HDA") || strstr(card->driver, "ICH") ||
		   card->number == 0) {
		eng->transport_type = MACHO_AUDIO_TRANSPORT_BUILTIN;
	} else {
		eng->transport_type = MACHO_AUDIO_TRANSPORT_PCI;
	}

	eng->can_be_defaults = (eng->in_stream.present ? 0x1U : 0U) |
			       (eng->out_stream.present ? (is_hdmi ? 0x2U : 0x6U) : 0U);
	eng->sample_rate = macho_audio_pick_default_rate(&eng->out_stream, &eng->in_stream);

	if (pcm->name[0] && card->shortname[0] && strcmp(pcm->name, card->shortname) != 0)
		snprintf(eng->device_name, sizeof(eng->device_name), "%s (%s)",
			 card->shortname, pcm->name);
	else if (card->shortname[0])
		strscpy(eng->device_name, card->shortname, sizeof(eng->device_name));
	else if (pcm->name[0])
		strscpy(eng->device_name, pcm->name, sizeof(eng->device_name));
	else
		snprintf(eng->device_name, sizeof(eng->device_name), "Audio Device %d",
			 card->number);

	strscpy(eng->short_name, card->shortname[0] ? card->shortname : eng->device_name,
		sizeof(eng->short_name));
	strscpy(eng->manufacturer, card->driver[0] ? card->driver : "Linux ALSA",
		sizeof(eng->manufacturer));
	snprintf(eng->model_id, sizeof(eng->model_id), "ALSA:%s:%d:%d",
		 card->driver[0] ? card->driver : "PCM", card->number, pcm->device);
	snprintf(eng->engine_uid, sizeof(eng->engine_uid), "DarwinAudioEngine:%s:%d:%d",
		 card->driver[0] ? card->driver : "PCM", card->number, pcm->device);

	out_ch = eng->out_stream.channels;
	in_ch = eng->in_stream.channels;
	for (u32 i = 0; i < MACHO_AUDIO_OUTPUT_BANKS; i++)
		eng->output[i].loop = U64_MAX;
	if (out_ch)
		eng->output[0].samples = kvcalloc(MACHO_AUDIO_RING_FRAMES * out_ch,
						 sizeof(s32), GFP_KERNEL);
	if (in_ch) {
		eng->in_ring = kvcalloc(MACHO_AUDIO_RING_FRAMES * in_ch, sizeof(s32), GFP_KERNEL);
		eng->in_position = kvmalloc_array(MACHO_AUDIO_RING_FRAMES, sizeof(u64), GFP_KERNEL);
		if (eng->in_position)
			memset(eng->in_position, 0xff, MACHO_AUDIO_RING_FRAMES * sizeof(u64));
	}
	if ((out_ch && !eng->output[0].samples) || (in_ch && (!eng->in_ring || !eng->in_position)) ||
	    macho_audio_backing_init(&eng->status_backing) < 0) {
		macho_audio_engine_put(eng);
		return -ENOMEM;
	}

	macho_audio_init_and_bind_controls(eng);

	scoped_guard(mutex, &macho_audio_mutex) {
		struct macho_audio_engine *existing;

		list_for_each_entry(existing, &macho_audio_engines, node) {
			if (existing->pcm == pcm) {
				macho_audio_engine_put(eng);
				return 0;
			}
		}
		list_add_tail(&eng->node, &macho_audio_engines);
		atomic64_inc(&macho_audio_generation);
	}

	pr_info("macho-audio: published IOAudioEngine '%s' (uid=%s rate=%u out=%u in=%u ctls=%u)\n",
		eng->device_name, eng->engine_uid, eng->sample_rate,
		eng->out_stream.present ? eng->out_stream.channels : 0,
		eng->in_stream.present ? eng->in_stream.channels : 0,
		eng->control_count);

	schedule_work(&macho_audio_topology_work);
	return 0;
}

static bool macho_audio_stop_pump_locked(struct macho_audio_engine *eng, bool drain)
{
	struct task_struct *task = eng->pump_task;
	bool was_running;

	eng->pump_task = NULL;
	scoped_guard(spinlock, &eng->ring_lock) {
		was_running = READ_ONCE(eng->running);
		WRITE_ONCE(eng->drain_on_stop, drain && was_running);
		WRITE_ONCE(eng->running, false);
		eng->pump_directions = 0;
		eng->io_generation++;
	}
	if (task) {
		kthread_stop(task);
		macho_audio_card_put(eng->card);
	}
	guard(spinlock)(&eng->ring_lock);
	for (u32 i = 0; i < MACHO_AUDIO_OUTPUT_BANKS; i++)
		eng->output[i].loop = U64_MAX;
	if (eng->in_position)
		memset(eng->in_position, 0xff, MACHO_AUDIO_RING_FRAMES * sizeof(u64));
	eng->played_frame = 0;
	eng->write_head = 0;
	eng->capture_head = 0;
	WRITE_ONCE(eng->status_backing.status->erase_head_sample_frame, 0);
	macho_audio_status_write(eng->status_backing.status, 0, 0);
	return was_running;
}

static int macho_audio_start_pump_locked(struct macho_audio_engine *eng, u32 required)
{
	struct task_struct *task;
	struct snd_card *card;

	scoped_guard(mutex, &macho_audio_mutex)
		card = macho_audio_card_get_locked(eng);
	if (!card)
		return -ENODEV;
	if (eng->pump_task)
		macho_audio_stop_pump_locked(eng, false);
	reinit_completion(&eng->pump_ready);
	WRITE_ONCE(eng->pump_wanted, required);
	task = kthread_run(macho_audio_pump_fn, eng,
			   "macho-audio/%d", eng->card_number);
	if (IS_ERR(task)) {
		macho_audio_card_put(card);
		return PTR_ERR(task);
	}
	eng->pump_task = task;
	wait_for_completion(&eng->pump_ready);
	if (READ_ONCE(eng->disconnected))
		eng->pump_result = -ENODEV;
	if (eng->pump_result)
		macho_audio_stop_pump_locked(eng, false);
	return eng->pump_result;
}

static void macho_audio_disconnect_work_fn(struct work_struct *work)
{
	struct macho_audio_engine *eng =
		container_of(work, struct macho_audio_engine, disconnect_work);
	struct macho_audio_client *client;
	bool was_running = false;
	LIST_HEAD(buffers);

	scoped_guard(mutex, &eng->state_lock) {
		was_running = eng->paused;
		WRITE_ONCE(eng->paused, false);
		was_running |= macho_audio_stop_pump_locked(eng, false);
		WRITE_ONCE(eng->pcm, NULL);
		WRITE_ONCE(eng->card, NULL);
		list_for_each_entry(client, &eng->clients, node) {
			guard(mutex)(&client->buf_lock);
			list_splice_tail_init(&client->buffers, &buffers);
		}
	}
	macho_audio_buffer_list_release(&buffers);
	if (was_running)
		macho_io_notify_audio_engine_event(eng->engine_cookie,
						   MACHO_AUDIO_NOTIFY_ENGINE_STOPPED, 0);
	macho_audio_engine_put(eng);
}

static int macho_audio_pcm_disconnect(struct snd_pcm *pcm)
{
	struct macho_audio_engine *found = NULL;

	/*
	 * snd_pcm_dev_disconnect() invokes n_disconnect while holding
	 * pcm->open_mutex. Never join pump_task synchronously here, because
	 * pump_task acquires pcm->open_mutex on teardown; defer teardown to
	 * disconnect_work after snd_pcm_dev_disconnect() releases open_mutex.
	 */
	scoped_guard(mutex, &macho_audio_mutex) {
		struct macho_audio_engine *eng;

		list_for_each_entry(eng, &macho_audio_engines, node) {
			if (eng->pcm == pcm) {
				list_del_init(&eng->node);
				WRITE_ONCE(eng->disconnected, true);
				found = eng;
				atomic64_inc(&macho_audio_generation);
				break;
			}
		}
	}
	if (found) {
		schedule_work(&found->disconnect_work);
		schedule_work(&macho_audio_topology_work);
	}
	return 0;
}

static void macho_audio_fill_stream_snap(const struct macho_audio_stream_rt *rt,
					 struct macho_audio_stream_snap *snap)
{
	*snap = (struct macho_audio_stream_snap){
		.cookie = rt->cookie,
		.stream_id = rt->stream_id,
		.direction = rt->direction,
		.channels = rt->channels,
		.sample_format = rt->sample_format,
		.numeric_rep = rt->numeric_rep,
		.bit_depth = rt->bit_depth,
		.bit_width = rt->bit_width,
		.terminal_type = rt->terminal_type,
		.rate_count = rt->rate_count,
	};
	memcpy(snap->rates, rt->rates, rt->rate_count * sizeof(u32));
}

static void macho_audio_fill_control_snap(const struct macho_audio_control_rt *rt,
					  struct macho_audio_control_snap *snap)
{
	*snap = (struct macho_audio_control_snap){
		.cookie = rt->cookie,
		.control_id = rt->control_id,
		.type = rt->type,
		.subtype = rt->subtype,
		.usage = rt->usage,
		.channel_id = 0,
		.channel_number = 0,
		.value = READ_ONCE(rt->cached_value),
		.min_value = rt->min_value,
		.max_value = rt->max_value,
		.min_db_fixed = rt->min_db_fixed,
		.max_db_fixed = rt->max_db_fixed,
	};
}

static void macho_audio_fill_engine_snap(struct macho_audio_engine *eng,
					 struct macho_audio_engine_snap *snap)
{
	memset(snap, 0, sizeof(*snap));
	snap->device_cookie = eng->device_cookie;
	snap->engine_cookie = eng->engine_cookie;
	strscpy(snap->device_name, eng->device_name, sizeof(snap->device_name));
	strscpy(snap->short_name, eng->short_name, sizeof(snap->short_name));
	strscpy(snap->manufacturer, eng->manufacturer, sizeof(snap->manufacturer));
	strscpy(snap->model_id, eng->model_id, sizeof(snap->model_id));
	strscpy(snap->engine_uid, eng->engine_uid, sizeof(snap->engine_uid));
	snap->transport_type = eng->transport_type;
	snap->can_be_defaults = eng->can_be_defaults;
	snap->state = READ_ONCE(eng->paused) ? 2U : (READ_ONCE(eng->running) ? 1U : 0U);
	snap->sample_rate = READ_ONCE(eng->sample_rate);
	snap->num_sample_frames = MACHO_AUDIO_RING_FRAMES;
	snap->sample_offset = MACHO_AUDIO_SAMPLE_OFFSET +
			      (eng->out_stream.present ? MACHO_AUDIO_QUEUE_FRAMES : 0);
	snap->input_sample_offset = MACHO_AUDIO_SAMPLE_OFFSET;
	snap->output_latency = MACHO_AUDIO_LATENCY_FRAMES;
	snap->input_latency = MACHO_AUDIO_PERIOD_FRAMES;

	if (eng->out_stream.present)
		macho_audio_fill_stream_snap(&eng->out_stream,
					     &snap->streams[snap->stream_count++]);
	if (eng->in_stream.present)
		macho_audio_fill_stream_snap(&eng->in_stream,
					     &snap->streams[snap->stream_count++]);

	snap->control_count = eng->control_count;
	for (u32 i = 0; i < eng->control_count; i++)
		macho_audio_fill_control_snap(&eng->controls[i], &snap->controls[i]);
}

u64 macho_audio_topology_generation(void)
{
	return atomic64_read(&macho_audio_generation);
}

int macho_audio_snapshot(struct macho_audio_engine_snap *out, unsigned int max_engines)
{
	struct macho_audio_engine *eng;
	unsigned int n = 0;

	guard(mutex)(&macho_audio_mutex);
	list_for_each_entry(eng, &macho_audio_engines, node) {
		if (n >= max_engines)
			break;
		if (eng->disconnected)
			continue;
		macho_audio_fill_engine_snap(eng, &out[n++]);
	}
	return n;
}

int macho_audio_engine_single_snapshot(u64 engine_cookie, struct macho_audio_engine_snap *out)
{
	struct macho_audio_engine *eng;

	guard(mutex)(&macho_audio_mutex);
	list_for_each_entry(eng, &macho_audio_engines, node) {
		if (eng->engine_cookie == engine_cookie && !eng->disconnected) {
			macho_audio_fill_engine_snap(eng, out);
			return 0;
		}
	}
	return -ENOENT;
}

int macho_audio_stream_single_snapshot(u64 stream_cookie, struct macho_audio_stream_snap *out,
				       u32 *out_sample_rate)
{
	struct macho_audio_engine *eng;

	guard(mutex)(&macho_audio_mutex);
	list_for_each_entry(eng, &macho_audio_engines, node) {
		if (eng->disconnected)
			continue;
		if (eng->out_stream.present && eng->out_stream.cookie == stream_cookie) {
			macho_audio_fill_stream_snap(&eng->out_stream, out);
			if (out_sample_rate)
				*out_sample_rate = READ_ONCE(eng->sample_rate);
			return 0;
		}
		if (eng->in_stream.present && eng->in_stream.cookie == stream_cookie) {
			macho_audio_fill_stream_snap(&eng->in_stream, out);
			if (out_sample_rate)
				*out_sample_rate = READ_ONCE(eng->sample_rate);
			return 0;
		}
	}
	return -ENOENT;
}

int macho_audio_control_single_snapshot(u64 control_cookie, struct macho_audio_control_snap *out)
{
	struct macho_audio_engine *eng;

	guard(mutex)(&macho_audio_mutex);
	list_for_each_entry(eng, &macho_audio_engines, node) {
		if (eng->disconnected)
			continue;
		for (u32 i = 0; i < eng->control_count; i++) {
			if (eng->controls[i].cookie == control_cookie) {
				macho_audio_fill_control_snap(&eng->controls[i], out);
				return 0;
			}
		}
	}
	return -ENOENT;
}

int macho_audio_engine_open(u64 engine_cookie, struct mm_struct *owner_mm,
			    struct macho_audio_client **out_client)
{
	struct macho_audio_engine *eng = NULL, *iter;
	struct macho_audio_client *client;
	u32 max_ch;

	scoped_guard(mutex, &macho_audio_mutex) {
		list_for_each_entry(iter, &macho_audio_engines, node) {
			if (iter->engine_cookie == engine_cookie && !iter->disconnected) {
				refcount_inc(&iter->refs);
				eng = iter;
				break;
			}
		}
	}
	if (!eng)
		return -ENODEV;

	max_ch = max(eng->out_stream.present ? eng->out_stream.channels : 2U,
		     eng->in_stream.present ? eng->in_stream.channels : 2U);
	client = kzalloc_obj(*client, GFP_KERNEL_ACCOUNT);
	if (!client) {
		macho_audio_engine_put(eng);
		return -ENOMEM;
	}
	client->io_staging = kvcalloc(MACHO_AUDIO_RING_FRAMES * max_ch,
				      sizeof(u32), GFP_KERNEL_ACCOUNT);
	if (!client->io_staging) {
		kfree(client);
		macho_audio_engine_put(eng);
		return -ENOMEM;
	}

	client->engine = eng;
	client->connection_id = atomic_inc_return(&macho_audio_next_conn_id);
	mutex_init(&client->buf_lock);
	INIT_LIST_HEAD(&client->buffers);
	scoped_guard(mutex, &eng->state_lock) {
		if (!READ_ONCE(eng->disconnected)) {
			mmgrab(owner_mm);
			client->owner_mm = owner_mm;
			list_add_tail(&client->node, &eng->clients);
			*out_client = client;
			return 0;
		}
	}
	kvfree(client->io_staging);
	kfree(client);
	macho_audio_engine_put(eng);
	return -ENODEV;
}

void macho_audio_engine_close(struct macho_audio_client *client)
{
	LIST_HEAD(buffers);

	if (!client)
		return;
	(void)macho_audio_client_stop(client);
	scoped_guard(mutex, &client->engine->state_lock) {
		guard(mutex)(&client->buf_lock);
		list_del(&client->node);
		list_splice_init(&client->buffers, &buffers);
	}
	macho_audio_buffer_list_release(&buffers);
	mmdrop(client->owner_mm);
	kvfree(client->io_staging);
	macho_audio_engine_put(client->engine);
	kfree(client);
}

u64 macho_audio_client_engine_cookie(const struct macho_audio_client *client)
{
	return client && client->engine ? client->engine->engine_cookie : 0;
}

u32 macho_audio_client_connection_id(const struct macho_audio_client *client)
{
	return client ? client->connection_id : 0;
}

struct file *macho_audio_client_status_file(struct macho_audio_client *client, size_t *out_size)
{
	if (!client || !client->engine || !client->engine->status_backing.file)
		return NULL;
	if (out_size)
		*out_size = PAGE_SIZE;
	return get_file(client->engine->status_backing.file);
}

static u32 macho_audio_required_directions(struct macho_audio_engine *eng)
{
	return (eng->direction_clients[SNDRV_PCM_STREAM_PLAYBACK] ? MACHO_AUDIO_PLAYBACK : 0) |
	       (eng->direction_clients[SNDRV_PCM_STREAM_CAPTURE] ? MACHO_AUDIO_CAPTURE : 0);
}

static void macho_audio_set_client_directions(struct macho_audio_client *client, u32 directions)
{
	struct macho_audio_engine *eng = client->engine;

	for (u32 dir = 0; dir < ARRAY_SIZE(eng->direction_clients); dir++) {
		if (client->directions & BIT(dir))
			eng->direction_clients[dir]--;
		if (directions & BIT(dir))
			eng->direction_clients[dir]++;
	}
	client->directions = directions;
}

/* Online registration attaches to a direction already served by the pump. */
static bool macho_audio_buffer_direction_ready(struct macho_audio_client *client, u32 stream_id)
{
	struct macho_audio_engine *eng = client->engine;

	return !client->started || !eng->running || (eng->pump_directions & BIT(stream_id));
}

static u32 macho_audio_client_directions(struct macho_audio_client *client)
{
	struct macho_audio_client_buf *buf;
	u32 directions = 0;

	list_for_each_entry(buf, &client->buffers, node)
		directions |= BIT(buf->stream_id);
	return directions;
}

static struct macho_audio_client_buf *
macho_audio_buffer_prepare(struct mm_struct *mm, u32 stream_id, u64 user_addr,
			   u32 byte_size, u32 buffer_set_id)
{
	struct macho_audio_client_buf *buf;
	struct mem_cgroup *memcg, *old_memcg;
	unsigned long start, nr_pages;
	u64 end;
	long pinned;
	int locked = 1, err;

	if (check_add_overflow(user_addr, (u64)byte_size, &end) ||
	    end > READ_ONCE(mm->task_size))
		return ERR_PTR(-EFAULT);
	start = user_addr & PAGE_MASK;
	nr_pages = DIV_ROUND_UP(end - start, PAGE_SIZE);
	if (!mmget_not_zero(mm))
		return ERR_PTR(-ENODEV);

	memcg = get_mem_cgroup_from_mm(mm);
	old_memcg = set_active_memcg(memcg);
	buf = kzalloc_obj(*buf, GFP_KERNEL_ACCOUNT);
	if (buf)
		buf->pages = kvcalloc(nr_pages, sizeof(*buf->pages), GFP_KERNEL_ACCOUNT);
	set_active_memcg(old_memcg);
	mem_cgroup_put(memcg);
	if (!buf || !buf->pages) {
		err = -ENOMEM;
		goto fail;
	}

	mmgrab(mm);
	buf->owner_mm = mm;
	buf->user_addr = user_addr;
	buf->byte_size = byte_size;
	buf->stream_id = stream_id;
	buf->buffer_set_id = buffer_set_id;

	if (mmap_read_lock_killable(mm)) {
		err = -EINTR;
		goto fail;
	}
	/* Both IOAudio directions prepare the descriptor with kIODirectionOutIn. */
	pinned = pin_user_pages_remote(mm, start, nr_pages, FOLL_LONGTERM | FOLL_WRITE,
				       buf->pages, &locked);
	if (locked)
		mmap_read_unlock(mm);
	if (pinned <= 0) {
		err = pinned ? pinned : -EFAULT;
		goto fail;
	}
	buf->nr_pages = pinned;
	for (unsigned int i = 0; i < buf->nr_pages; i++) {
		if (!is_zero_folio(page_folio(buf->pages[i])))
			buf->accounted_pages++;
	}
	atomic64_add(buf->accounted_pages, &mm->pinned_vm);
	if (pinned != nr_pages) {
		err = -EFAULT;
		goto fail;
	}
	buf->mapping = vmap(buf->pages, buf->nr_pages, VM_MAP,
			    stream_id == SNDRV_PCM_STREAM_CAPTURE ? PAGE_KERNEL : PAGE_KERNEL_RO);
	if (!buf->mapping) {
		err = -ENOMEM;
		goto fail;
	}

	/* Owner teardown can drain this request, so do not run it inline here. */
	mmput_async(mm);
	return buf;

fail:
	macho_audio_buffer_release(buf);
	mmput_async(mm);
	return ERR_PTR(err);
}

int macho_audio_client_register_buffer(struct macho_audio_client *client, u32 stream_id,
				       u64 user_addr, u32 byte_size, u32 buffer_set_id)
{
	struct macho_audio_engine *eng;
	struct macho_audio_client_buf *buf, *existing, *replaced = NULL;
	int err = 0;

	if (!client || !client->engine || !user_addr ||
	    byte_size <= sizeof(struct macho_audio_buf_desc_hdr))
		return -EINVAL;
	eng = client->engine;
	if (READ_ONCE(eng->disconnected))
		return -ENODEV;
	if (!((eng->out_stream.present && eng->out_stream.stream_id == stream_id) ||
	      (eng->in_stream.present && eng->in_stream.stream_id == stream_id)))
		return -EINVAL;

	buf = macho_audio_buffer_prepare(client->owner_mm, stream_id, user_addr, byte_size,
					 buffer_set_id);
	if (IS_ERR(buf))
		return PTR_ERR(buf);

	scoped_guard(mutex, &eng->state_lock) {
		guard(mutex)(&client->buf_lock);
		guard(spinlock)(&eng->ring_lock);
		if (READ_ONCE(eng->disconnected)) {
			err = -ENODEV;
			goto out;
		}
		if (!macho_audio_buffer_direction_ready(client, stream_id)) {
			err = -EBUSY;
			goto out;
		}
		list_for_each_entry(existing, &client->buffers, node) {
			if (existing->buffer_set_id != buffer_set_id ||
			    existing->stream_id != stream_id)
				continue;
			buf->next_output = existing->next_output;
			buf->engine_generation = existing->engine_generation;
			buf->client_generation = existing->client_generation;
			list_replace_init(&existing->node, &buf->node);
			replaced = existing;
			break;
		}
		if (!replaced) {
			u32 directions = client->directions | BIT(stream_id);

			list_add_tail(&buf->node, &client->buffers);
			if (client->started)
				macho_audio_set_client_directions(client, directions);
		}
		buf = NULL;
	}

out:
	macho_audio_buffer_release(buf);
	macho_audio_buffer_release(replaced);
	return err;
}

int macho_audio_client_unregister_buffer(struct macho_audio_client *client,
					 u64 user_addr, u32 buffer_set_id)
{
	struct macho_audio_client_buf *buf, *next;
	LIST_HEAD(buffers);

	if (!client)
		return -EINVAL;
	scoped_guard(mutex, &client->engine->state_lock) {
		guard(mutex)(&client->buf_lock);
		list_for_each_entry_safe(buf, next, &client->buffers, node) {
			if (buf->buffer_set_id == buffer_set_id &&
			    (!user_addr || buf->user_addr == user_addr))
				list_move_tail(&buf->node, &buffers);
		}
		if (client->started) {
			u32 directions = macho_audio_client_directions(client);

			macho_audio_set_client_directions(client, directions);
		}
	}
	macho_audio_buffer_list_release(&buffers);
	return 0;
}

int macho_audio_client_start(struct macho_audio_client *client)
{
	struct macho_audio_engine *eng;
	u32 required;
	bool notify_started = false;
	int err = 0;

	if (!client || !client->engine)
		return -EINVAL;
	eng = client->engine;

	scoped_guard(mutex, &eng->config_lock) {
		guard(mutex)(&eng->state_lock);
		if (READ_ONCE(eng->disconnected))
			return -ENODEV;
		guard(mutex)(&client->buf_lock);
		required = macho_audio_client_directions(client);
		if (!READ_ONCE(eng->running)) {
			err = macho_audio_start_pump_locked(eng, required | macho_audio_required_directions(eng));
			if (err)
				return err;
			notify_started = true;
		} else {
			guard(spinlock)(&eng->ring_lock);
			if (required & ~eng->pump_directions)
				return -EBUSY;
		}
		macho_audio_set_client_directions(client, required);
		if (!client->started) {
			guard(spinlock)(&eng->ring_lock);
			eng->active_clients++;
			client->started = true;
			client->io_generation++;
		}
	}

	if (notify_started)
		macho_io_notify_audio_engine_event(eng->engine_cookie,
						   MACHO_AUDIO_NOTIFY_ENGINE_STARTED, 0);
	return 0;
}

int macho_audio_client_stop(struct macho_audio_client *client)
{
	struct macho_audio_engine *eng;
	bool notify_stopped = false;

	if (!client || !client->engine)
		return -EINVAL;
	eng = client->engine;

	scoped_guard(mutex, &eng->state_lock) {
		if (!client->started)
			return 0;
		macho_audio_set_client_directions(client, 0);
		scoped_guard(spinlock, &eng->ring_lock) {
			client->started = false;
			client->io_generation++;
		}
		if (eng->active_clients > 0 && --eng->active_clients == 0 && !eng->paused) {
			notify_stopped = macho_audio_stop_pump_locked(eng, true) &&
					 !READ_ONCE(eng->disconnected);
		}
	}

	if (notify_stopped)
		macho_io_notify_audio_engine_event(eng->engine_cookie,
						   MACHO_AUDIO_NOTIFY_ENGINE_STOPPED, 0);
	return 0;
}

static int macho_audio_io_active(struct macho_audio_client *client)
{
	struct macho_audio_engine *eng = client->engine;

	if (READ_ONCE(eng->disconnected))
		return -ENODEV;
	if (!READ_ONCE(eng->running) || !client->started)
		return -EIO;
	return 0;
}

/* Allocate extra storage only while different logical loops coexist. */
static int macho_audio_grow_output(struct macho_audio_engine *eng, u32 ch)
{
	s32 *samples __free(kvfree) = kvcalloc(MACHO_AUDIO_RING_FRAMES * ch, sizeof(*samples),
					      GFP_KERNEL_ACCOUNT);

	if (!samples)
		return -ENOMEM;
	guard(spinlock)(&eng->ring_lock);
	for (u32 i = 0; i < MACHO_AUDIO_OUTPUT_BANKS; i++) {
		if (!eng->output[i].samples) {
			eng->output[i].samples = no_free_ptr(samples);
			break;
		}
	}
	return 0;
}

static struct macho_audio_output_bank *macho_audio_claim_bank(struct macho_audio_engine *eng,
							      u64 loop, u64 current_loop, u32 ch)
{
	struct macho_audio_output_bank *bank = macho_audio_bank(eng, loop);

	if (bank)
		return bank;
	for (u32 i = 0; i < MACHO_AUDIO_OUTPUT_BANKS; i++) {
		bank = &eng->output[i];
		if (!bank->samples || (bank->loop != U64_MAX && bank->loop >= current_loop))
			continue;
		memset(bank->samples, 0, MACHO_AUDIO_RING_FRAMES * ch * sizeof(s32));
		bank->loop = loop;
		return bank;
	}
	return NULL;
}

static int macho_audio_mix_client(struct macho_audio_client *client,
				  struct macho_audio_client_buf *buf, u32 first, u32 loop,
				  u32 frames, u64 engine_gen, u64 client_gen)
{
	struct macho_audio_engine *eng = client->engine;
	u32 ch = eng->out_stream.channels;
	struct macho_audio_output_bank *bank[2];
	u64 pos, begin, end, current_loop, first_loop, last_loop, next = 0;
	s32 distance;
	int err;

	guard(spinlock)(&eng->ring_lock);
	err = macho_audio_io_active(client);
	if (err)
		return err;
	if (!(eng->pump_directions & MACHO_AUDIO_PLAYBACK))
		return -EIO;
	if (engine_gen != eng->io_generation || client_gen != client->io_generation)
		return -EIO;
	current_loop = div_u64(eng->played_frame, MACHO_AUDIO_RING_FRAMES);
	distance = loop - (u32)current_loop;
	if (distance < 0 || distance > MACHO_AUDIO_MAX_LOOP_AHEAD)
		return -ETIME;
	pos = (current_loop + distance) * MACHO_AUDIO_RING_FRAMES + first;
	end = pos + frames;
	if (buf->engine_generation == engine_gen && buf->client_generation == client_gen)
		next = buf->next_output;
	if (end < next)
		return -ETIME;
	/* A committed or staged prefix can no longer be changed by another client. */
	begin = max3(pos, eng->write_head, next);
	if (begin >= end)
		return end == next ? 0 : -ETIME;
	first_loop = div_u64(begin, MACHO_AUDIO_RING_FRAMES);
	last_loop = div_u64(end - 1, MACHO_AUDIO_RING_FRAMES);
	for (u64 l = first_loop; l <= last_loop; l++) {
		bank[l - first_loop] = macho_audio_claim_bank(eng, l, current_loop, ch);
		if (!bank[l - first_loop])
			return -ENOSPC;
	}
	for (u64 p = begin; p < end;) {
		u32 frame = p % MACHO_AUDIO_RING_FRAMES;
		u32 count = min_t(u64, end - p, MACHO_AUDIO_RING_FRAMES - frame);
		u64 l = div_u64(p, MACHO_AUDIO_RING_FRAMES);
		u32 *src = client->io_staging + (p - pos) * ch;
		s32 *dst = bank[l - first_loop]->samples + frame * ch;

		for (u32 i = 0; i < count * ch; i++)
			dst[i] = sat_add_q28(dst[i], ieee754_u32_to_q28(src[i]));
		p += count;
	}
	buf->engine_generation = engine_gen;
	buf->client_generation = client_gen;
	buf->next_output = end;
	return 0;
}

static int macho_audio_client_input(struct macho_audio_client *client, u32 first,
				    u32 frames, u64 engine_gen, u64 client_gen)
{
	struct macho_audio_engine *eng = client->engine;
	u32 ch = eng->in_stream.channels;
	u64 head;
	int err;

	guard(spinlock)(&eng->ring_lock);
	err = macho_audio_io_active(client);
	if (err)
		return err;
	if (!(eng->pump_directions & MACHO_AUDIO_CAPTURE))
		return -EIO;
	if (engine_gen != eng->io_generation || client_gen != client->io_generation)
		return -EIO;
	/* IOAudio's input trap addresses the latest capture ring by sample frame. */
	head = eng->capture_head;
	for (u32 i = 0; i < frames; i++) {
		u32 at = (first + i) % MACHO_AUDIO_RING_FRAMES;
		u32 *dst = client->io_staging + i * ch;
		u64 pos = eng->in_position[at];

		if (pos < head && head - pos <= MACHO_AUDIO_RING_FRAMES) {
			for (u32 c = 0; c < ch; c++)
				dst[c] = q31_to_ieee754_u32(eng->in_ring[at * ch + c]);
		} else {
			memset(dst, 0, ch * sizeof(*dst));
		}
	}
	return 0;
}

int macho_audio_client_perform_io(struct macho_audio_client *client, u32 first_sample_frame,
				  u32 loop_count, bool input_io, u32 buffer_set_id)
{
	struct macho_audio_engine *eng;
	const struct macho_audio_stream_rt *stream;
	struct macho_audio_client_buf *buf;
	struct macho_audio_buf_desc_hdr hdr;
	void *base, *payload;
	u32 ch, frames, max_payload, payload_bytes;
	u64 engine_gen, client_gen;
	int err;

	if (!client || !client->engine || first_sample_frame >= MACHO_AUDIO_RING_FRAMES)
		return -EINVAL;
	eng = client->engine;
	stream = input_io ? &eng->in_stream : &eng->out_stream;
	ch = stream->channels;

	guard(mutex)(&client->buf_lock);
	scoped_guard(spinlock, &eng->ring_lock) {
		err = macho_audio_io_active(client);
		if (err)
			return err;
		engine_gen = eng->io_generation;
		client_gen = client->io_generation;
	}
	list_for_each_entry(buf, &client->buffers, node) {
		if (stream->present && buf->buffer_set_id == buffer_set_id &&
		    buf->stream_id == stream->stream_id)
			goto found;
	}
	/* The active engine accepts an empty buffer set as a no-op. */
	return 0;

found:
	base = buf->mapping + offset_in_page(buf->user_addr);
	memcpy(&hdr, base, sizeof(hdr));
	max_payload = buf->byte_size - sizeof(hdr);
	payload = base + sizeof(hdr);
	frames = hdr.actual_frames;
	if (input_io && !frames)
		frames = (hdr.nominal_bytes ?: max_payload) / (ch * sizeof(u32));
	if (!frames)
		return 0;
	frames = min(frames, MACHO_AUDIO_RING_FRAMES);
	payload_bytes = frames * ch * sizeof(u32);
	if (payload_bytes > max_payload ||
	    (!input_io && hdr.actual_bytes && payload_bytes > hdr.actual_bytes))
		return -EINVAL;

	if (input_io) {
		err = macho_audio_client_input(client, first_sample_frame, frames, engine_gen, client_gen);
		if (err)
			return err;
		memcpy(payload, client->io_staging, payload_bytes);
		buf->captured_bytes = max(buf->captured_bytes, payload_bytes);
		return 0;
	}
	memcpy(client->io_staging, payload, payload_bytes);
	do {
		err = macho_audio_mix_client(client, buf, first_sample_frame, loop_count, frames,
					    engine_gen, client_gen);
		if (err != -ENOSPC)
			return err;
		err = macho_audio_grow_output(eng, ch);
	} while (!err);
	return err;
}

int macho_audio_control_set_value(u64 control_cookie, s32 new_value,
				  u64 *out_engine_cookie, bool *out_changed)
{
	struct macho_audio_engine *eng = NULL, *iter;
	struct macho_audio_control_rt *ctl = NULL;
	struct snd_card *card = NULL;
	s32 clamped, hw_val;
	int err = 0;

	scoped_guard(mutex, &macho_audio_mutex) {
		list_for_each_entry(iter, &macho_audio_engines, node) {
			if (iter->disconnected)
				continue;
			for (u32 i = 0; i < iter->control_count; i++) {
				if (iter->controls[i].cookie == control_cookie) {
					card = macho_audio_card_get_locked(iter);
					if (!card)
						return -ENODEV;
					refcount_inc(&iter->refs);
					eng = iter;
					ctl = &iter->controls[i];
					break;
				}
			}
			if (eng)
				break;
		}
	}
	if (!eng || !ctl)
		return -ENOENT;

	clamped = clamp_t(s32, new_value, ctl->min_value, ctl->max_value);
	hw_val = ctl->invert_bool ? (clamped ? 0 : 1) : clamped;

	scoped_guard(mutex, &eng->state_lock) {
		if (READ_ONCE(eng->disconnected) || READ_ONCE(card->shutdown)) {
			err = -ENODEV;
		} else if (ctl->is_software) {
			if (ctl->type == MACHO_AUDIO_CTL_TYPE_LEVEL)
				atomic_set(&eng->sw_out_volume, clamped);
			else if (ctl->type == MACHO_AUDIO_CTL_TYPE_TOGGLE)
				atomic_set(&eng->sw_out_mute, clamped);
		} else {
			guard(rwsem_write)(&card->controls_rwsem);
			if (card->shutdown) {
				err = -ENODEV;
			} else {
				struct snd_kcontrol *kctl = snd_ctl_find_id(card,
									    &ctl->elem_id);

				if (!kctl)
					err = -ENOENT;
				else
					err = macho_audio_kctl_rw_locked(card, kctl, true,
									 &hw_val, NULL, NULL);
			}
		}
	}

	if (!err) {
		s32 prev = xchg(&ctl->cached_value, clamped);

		if (out_engine_cookie)
			*out_engine_cookie = eng->engine_cookie;
		if (out_changed)
			*out_changed = (prev != clamped);
	}
	macho_audio_card_put(card);
	macho_audio_engine_put(eng);
	return err;
}

int macho_audio_control_get_value(u64 control_cookie, s32 *out_value)
{
	struct macho_audio_control_snap snap;
	int err = macho_audio_control_single_snapshot(control_cookie, &snap);

	if (!err && out_value)
		*out_value = snap.value;
	return err;
}

int macho_audio_stream_set_rate(u64 stream_cookie, u32 new_rate,
				u64 *out_engine_cookie, bool *out_changed)
{
	struct macho_audio_engine *eng = NULL, *iter;
	u32 direction;
	bool changed = false;
	int err = 0;

	scoped_guard(mutex, &macho_audio_mutex) {
		list_for_each_entry(iter, &macho_audio_engines, node) {
			if (iter->disconnected)
				continue;
			if ((iter->out_stream.present && iter->out_stream.cookie == stream_cookie) ||
			    (iter->in_stream.present && iter->in_stream.cookie == stream_cookie)) {
				refcount_inc(&iter->refs);
				eng = iter;
				break;
			}
		}
	}
	if (!eng)
		return -ENOENT;
	direction = eng->out_stream.cookie == stream_cookie ? MACHO_AUDIO_PLAYBACK : MACHO_AUDIO_CAPTURE;

	scoped_guard(mutex, &eng->config_lock) {
		bool was_running = false;

		scoped_guard(mutex, &eng->state_lock) {
			u32 dirs = direction | macho_audio_required_directions(eng);

			if (READ_ONCE(eng->disconnected)) {
				err = -ENODEV;
				goto put;
			}
			if (!macho_audio_can_set_rate(eng, dirs, new_rate)) {
				err = -EINVAL;
				goto put;
			}
			if (eng->sample_rate != new_rate) {
				was_running = eng->running;
				if (was_running) {
					macho_audio_stop_pump_locked(eng, false);
					WRITE_ONCE(eng->paused, true);
				} else {
					WRITE_ONCE(eng->sample_rate, new_rate);
				}
				changed = true;
			}
		}

		if (changed) {
			if (was_running) {
				bool notify_resumed = false, notify_stopped = false;

				macho_io_notify_audio_engine_event(eng->engine_cookie,
								   MACHO_AUDIO_NOTIFY_ENGINE_PAUSED,
								   stream_cookie);
				WRITE_ONCE(eng->sample_rate, new_rate);
				macho_io_notify_audio_engine_event(eng->engine_cookie,
								   MACHO_AUDIO_NOTIFY_FORMAT_CHANGE,
								   stream_cookie);
				macho_io_notify_audio_engine_event(eng->engine_cookie,
								   MACHO_AUDIO_NOTIFY_RATE_CHANGE,
								   stream_cookie);

				scoped_guard(mutex, &eng->state_lock) {
					WRITE_ONCE(eng->paused, false);
					if (eng->active_clients > 0 && !eng->disconnected) {
						err = macho_audio_start_pump_locked(eng,
								macho_audio_required_directions(eng));
						notify_resumed = !err;
						notify_stopped = err && !READ_ONCE(eng->disconnected);
					} else if (!eng->disconnected) {
						notify_stopped = true;
					}
				}
				if (notify_resumed)
					macho_io_notify_audio_engine_event(eng->engine_cookie,
									   MACHO_AUDIO_NOTIFY_ENGINE_RESUMED,
									   stream_cookie);
				else if (notify_stopped)
					macho_io_notify_audio_engine_event(eng->engine_cookie,
									   MACHO_AUDIO_NOTIFY_ENGINE_STOPPED,
									   stream_cookie);
			} else {
				macho_io_notify_audio_engine_event(eng->engine_cookie,
								   MACHO_AUDIO_NOTIFY_FORMAT_CHANGE,
								   stream_cookie);
				macho_io_notify_audio_engine_event(eng->engine_cookie,
								   MACHO_AUDIO_NOTIFY_RATE_CHANGE,
								   stream_cookie);
			}
		}
	}

	if (out_engine_cookie)
		*out_engine_cookie = eng->engine_cookie;
	if (out_changed)
		*out_changed = changed;
put:
	macho_audio_engine_put(eng);
	return err;
}

static struct snd_pcm_notify macho_audio_pcm_notify = {
	.n_register = macho_audio_pcm_register,
	.n_disconnect = macho_audio_pcm_disconnect,
	.n_unregister = macho_audio_pcm_disconnect,
};

static int __init macho_audio_init(void)
{
	return snd_pcm_notify(&macho_audio_pcm_notify, 0);
}
late_initcall(macho_audio_init);
