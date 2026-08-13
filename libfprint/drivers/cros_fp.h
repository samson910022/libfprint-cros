/*
 * ChromeOS Fingerprint driver for libfprint
 *
 * Copyright (C) 2023 WeirdTreeThing <bradyn127@protonmail.com>
 * Copyright (C) 2026 cros_fp contributors
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#pragma once

#include "fpi-device.h"

G_DECLARE_FINAL_TYPE (FpiDeviceCrosFp, fpi_device_cros_fp, FPI, DEVICE_CROSFP, FpDevice)

/* ------------------------------------------------------------------ *
 *  Instance data
 * ------------------------------------------------------------------ */

struct _FpiDeviceCrosFp
{
  FpDevice parent;

  int fd;

  /* protocol info (from EC_CMD_GET_PROTOCOL_INFO) */
  guint16 max_response_packet_size;

  /* sensor info (from EC_CMD_FP_INFO, either v2 or v3) */
  guint32 vendor_id;
  guint32 product_id;
  guint32 model_id;
  guint32 version;
  guint32 frame_size;
  guint32 pixel_format;
  guint16 width;
  guint16 height;
  guint16 bpp;
  guint16 errors;
  guint32 template_size;
  guint16 template_max;
  guint16 template_valid;
  guint32 template_dirty;
  guint32 template_version;

  /* sequential state machine driving the current operation */
  FpiSsm *ssm;

  /* enrolled print to hand over on completion (owned by the driver, given
   * to fpi_device_enroll_complete() via the SSM completion callback) */
  FpPrint *op_print;

  /* persistent poll counters for the active operation */
  gint   context_tries;        /* remaining FP_CONTEXT GET_RESULT tries */
  gint   reset_sensor_polls;   /* remaining open-flow reset polls */
  gint64 boot_wait_start;      /* monotonic time when the boot wait started */

  /* absolute deadline (g_get_monotonic_time, microseconds) for the active
   * enroll/verify/identify operation, used to bound waits. */
  gint64 op_deadline;
};
