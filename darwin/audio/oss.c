// SPDX-License-Identifier: GPL-2.0-only OR MIT
/*
 * Darwin OSS /dev/dsp0 default playback format hook.
 */
#include <linux/darwin.h>
#include <linux/darwin_state.h>
#include <linux/dcache.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/mm_types.h>
#include <linux/sched.h>
#include <linux/soundcard.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <sound/pcm.h>

/*
 * The administrator opts in by providing a real OSS PCM device named dsp0.
 * The VFS has already checked DAC, LSM and device access before ->open().
 */
void darwin_snd_pcm_oss_init_substream(struct file *file,
				       struct snd_pcm_substream *substream,
				       int stream)
{
	struct dentry *dentry;
	bool dsp0;

	if (stream != SNDRV_PCM_STREAM_PLAYBACK ||
	    !darwin_mm_is_macho(current->mm) ||
	    (file->f_mode & (FMODE_READ | FMODE_WRITE)) != FMODE_WRITE)
		return;

	dentry = file_dentry(file);
	spin_lock(&dentry->d_lock);
	dsp0 = dentry->d_name.len == 4 && !memcmp(dentry->d_name.name, "dsp0", 4);
	spin_unlock(&dentry->d_lock);
	if (!dsp0)
		return;

	substream->runtime->oss.format = AFMT_S16_LE;
	substream->runtime->oss.rate = 48000;
	substream->runtime->oss.channels = 2;
}
EXPORT_SYMBOL_GPL(darwin_snd_pcm_oss_init_substream);
