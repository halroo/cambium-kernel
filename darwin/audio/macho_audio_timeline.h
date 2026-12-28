/* SPDX-License-Identifier: GPL-2.0-only OR MIT */
#ifndef __SOUND_CORE_MACHO_AUDIO_TIMELINE_H
#define __SOUND_CORE_MACHO_AUDIO_TIMELINE_H

struct macho_audio_pcm_sample {
	u64 frames;
	u64 time_ns;
};

struct macho_audio_pcm_clock {
	u64 start_ns;
	struct macho_audio_pcm_sample previous;
	struct macho_audio_pcm_sample latest;
};

static inline void macho_audio_pcm_clock_start(struct macho_audio_pcm_clock *clock, u64 time_ns)
{
	*clock = (struct macho_audio_pcm_clock) {
		.start_ns = time_ns,
		.previous.time_ns = time_ns,
		.latest.time_ns = time_ns,
	};
}

static inline void macho_audio_pcm_clock_update(struct macho_audio_pcm_clock *clock,
						u64 frames, u64 time_ns)
{
	if (frames <= clock->latest.frames)
		return;
	clock->previous = clock->latest;
	clock->latest = (struct macho_audio_pcm_sample) { .frames = frames, .time_ns = time_ns };
}

/*
 * The DMA pointer can lead the physical link by a FIFO fill. Retry on the
 * next pump pass if the link is still within one period of the boundary.
 * Zero selects pointer interpolation for absent or incoherent clocks.
 */
static inline s64 macho_audio_pcm_link_time(const struct macho_audio_pcm_clock *clock,
					   u64 frame, u64 system_ns, u64 link_ns,
					   u32 rate, u32 ring_frames, u32 period)
{
	u64 frame_ns, age;

	if (!rate || !link_ns || frame > clock->latest.frames ||
	    system_ns < clock->latest.time_ns || system_ns < clock->start_ns)
		return 0;
	frame_ns = mul_u64_u64_div_u64(frame, NSEC_PER_SEC, rate);
	if (link_ns < frame_ns) {
		if (frame_ns - link_ns <= div_u64((u64)period * NSEC_PER_SEC, rate) &&
		    clock->latest.frames - frame < period)
			return -EAGAIN;
		return 0;
	}
	age = link_ns - frame_ns;
	if (age > div_u64((u64)ring_frames * NSEC_PER_SEC, rate) ||
	    age > system_ns - clock->start_ns)
		return 0;
	return system_ns - age;
}

static inline u64 macho_audio_pcm_wrap_time(const struct macho_audio_pcm_clock *clock,
					   u64 frame, u64 last_ns, u32 rate)
{
	const struct macho_audio_pcm_sample *prev = &clock->previous;
	const struct macho_audio_pcm_sample *latest = &clock->latest;
	u64 floor = max(last_ns, clock->start_ns);
	u64 frames_after, elapsed;

	/* An unusable sample cannot advance the published timestamp. */
	if (frame > latest->frames || latest->time_ns < floor || latest->time_ns <= prev->time_ns)
		return floor;
	if (frame == latest->frames)
		return latest->time_ns;
	if (frame >= prev->frames && prev->time_ns && prev->time_ns >= clock->start_ns) {
		/*
		 * ALSA reads the pointer and time in sequence. This estimates the
		 * wrap within the two reports without smoothing their clock.
		 */
		u64 offset = mul_u64_u64_div_u64(frame - prev->frames,
						latest->time_ns - prev->time_ns,
						latest->frames - prev->frames);

		return max(floor, prev->time_ns + offset);
	}

	/* No reliable bracket. Retain the nominal-rate estimate as a fallback. */
	frames_after = latest->frames - frame;
	if (!rate || frames_after > div_u64(U64_MAX, NSEC_PER_SEC))
		return floor;
	elapsed = div_u64(frames_after * NSEC_PER_SEC, rate);
	return latest->time_ns - min(elapsed, latest->time_ns - floor);
}

/* Logical playback positions, independent of ALSA's trigger-local pointers. */
struct macho_audio_timeline {
	u64 epoch;
	u64 played;
	u64 accepted;
	u64 stage_base;
	u64 staged;
};

static inline void macho_audio_timeline_anchor(struct macho_audio_timeline *t,
					       u64 frame)
{
	*t = (struct macho_audio_timeline) {
		.epoch = frame, .played = frame, .accepted = frame,
		.stage_base = frame, .staged = frame,
	};
}

static inline u64 macho_audio_timeline_recover(const struct macho_audio_timeline *t,
					       u32 ring_frames, bool underrun)
{
	/*
	 * Once DMA has exhausted the accepted output, the next mix frame
	 * is known. Rounding it up would discard the rest of the ring,
	 * including samples already mixed for the next write.
	 */
	if (underrun && t->played == t->accepted)
		return t->played;
	/* Other discontinuities still need a new zero timestamp. */
	return round_up(t->played, (u64)ring_frames);
}

static inline void macho_audio_timeline_consume(struct macho_audio_timeline *t,
						u64 hw_frames, bool playback)
{
	u64 frame = t->epoch + hw_frames;

	if (playback)
		frame = min(frame, t->accepted);
	t->played = max(t->played, frame);
}

static inline void macho_audio_timeline_stage(struct macho_audio_timeline *t, u32 frames)
{
	t->stage_base = t->accepted;
	t->staged = t->accepted + frames;
}

/* ALSA wraps both pointers at boundary, independently of the DMA ring. */
static inline u64 macho_audio_gap_target(u64 hw_position, u32 lead, u64 boundary)
{
	u64 next = hw_position + lead;

	return next >= boundary ? next - boundary : next;
}

/* DMA crossed a silent gap. Keep any unwritten suffix still in the future. */
static inline void macho_audio_timeline_skip(struct macho_audio_timeline *t, u64 hw_frames)
{
	t->accepted = max(t->accepted, t->epoch + hw_frames);
	if (t->accepted >= t->staged)
		macho_audio_timeline_stage(t, 0);
}

static inline u32 macho_audio_timeline_offset(const struct macho_audio_timeline *t)
{
	return t->accepted - t->stage_base;
}

static inline u32 macho_audio_timeline_pending(const struct macho_audio_timeline *t)
{
	return t->staged - t->accepted;
}

static inline u32 macho_audio_timeline_accept(struct macho_audio_timeline *t, long frames)
{
	u32 accepted = frames > 0 ? min_t(u64, frames, macho_audio_timeline_pending(t)) : 0;

	t->accepted += accepted;
	return accepted;
}

#endif
