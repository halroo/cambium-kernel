/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef AAUDIO_PCM_H
#define AAUDIO_PCM_H

#include <linux/ktime.h>
#include <linux/types.h>

struct aaudio_subdevice;
struct aaudio_apple_description;
struct snd_pcm_hardware;
struct work_struct;

int aaudio_create_hw_info(struct aaudio_apple_description *desc, struct snd_pcm_hardware *alsa_hw, size_t buf_size);
int aaudio_create_pcm(struct aaudio_subdevice *sdev);

void aaudio_ts_work_fn(struct work_struct *ws);
void aaudio_handle_timestamp(struct aaudio_subdevice *sdev, ktime_t os_timestamp, u64 dev_timestamp);

#endif //AAUDIO_PCM_H
