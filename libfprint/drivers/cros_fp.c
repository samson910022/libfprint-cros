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

#define FP_COMPONENT "cros_fp"

/* ChromeOS Fingerprint driver for libfprint
 *
 * Talks to the ChromeOS Fingerprint MCU (FPMCU, e.g. bloonchipper) through
 * the kernel's cros_ec chardev (/dev/cros_fp) using EC host commands
 * (EC_CMD_FP_*) and MKBP fingerprint events. Enrolled templates are
 * encrypted on the sensor but stored by fprintd (FPI_PRINT_RAW), so the
 * sensor's own flash storage is not used; each verify/identify uploads the
 * templates into the sensor's volatile slots.
 *
 * This driver is used on ChromeOS laptops running a non-ChromeOS Linux
 * (e.g. chrultrabook / Dratini). libfprint has no automatic discovery
 * mechanism for /dev chardev devices, so the driver is registered as a
 * virtual device and must be enabled explicitly:
 *
 *   # systemctl edit fprintd
 *   [Service]
 *   Environment=FP_CROS_FP=1
 *
 * fprintd then needs read/write access to /dev/cros_fp (created by the
 * cros_ec kernel driver). On many installations a udev rule is required:
 *
 *   # /etc/udev/rules.d/99-cros-fp.rules
 *   KERNEL=="cros_fp", MODE="0660", GROUP="plugdev"
 *
 * IMPORTANT: The FP_MODE_RESET_SENSOR path clears the sensor's volatile
 * context (and thus any templates uploaded by other software) whenever an
 * operation starts; this is expected behaviour.
 */

#include "drivers_api.h"
#include "cros_fp.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <linux/ioctl.h>

#define CROS_FP_PATH "/dev/cros_fp"

/* ------------------------------------------------------------------ *
 *  EC host-command transport (over the /dev/cros_fp char device)
 * ------------------------------------------------------------------ */

#define CROS_EC_IOC_MAGIC 0xEC
#define CROS_EC_DEV_IOCXCMD _IOWR(CROS_EC_IOC_MAGIC, 0, struct cros_ec_command)
#define CROS_EC_DEV_IOCEVENTMASK _IO(CROS_EC_IOC_MAGIC, 2)

struct cros_ec_command
{
  guint32 version;
  guint32 command;
  guint32 outsize;
  guint32 insize;
  guint32 result;
  guint8  data[];
};

/* ------------------------------------------------------------------ *
 *  EC command / result codes (subset of ec_commands.h)
 * ------------------------------------------------------------------ */

#define EC_RES_SUCCESS 0
#define EC_RES_ACCESS_DENIED 4
#define EC_RES_INVALID_VERSION 6
#define EC_RES_BUSY 16

#define EC_CMD_GET_PROTOCOL_INFO 0x000B
#define EC_CMD_FP_MODE           0x0402
#define EC_CMD_FP_INFO           0x0403
#define EC_CMD_FP_FRAME          0x0404
#define EC_CMD_FP_TEMPLATE       0x0405
#define EC_CMD_FP_CONTEXT        0x0406
#define EC_CMD_FP_SET_SEED       0x0408
#define EC_CMD_FP_ENC_STATUS     0x0409
#define EC_CMD_GET_UPTIME_INFO   0x0121

/* FP_MODE bit definitions */
#define FP_MODE_RESET            0
#define FP_MODE_DEEPSLEEP        (1u << 0)
#define FP_MODE_FINGER_DOWN      (1u << 1)
#define FP_MODE_FINGER_UP        (1u << 2)
#define FP_MODE_CAPTURE          (1u << 3)
#define FP_MODE_ENROLL_SESSION   (1u << 4)
#define FP_MODE_ENROLL_IMAGE     (1u << 5)
#define FP_MODE_MATCH            (1u << 6)
#define FP_MODE_RESET_SENSOR     (1u << 7)
#define FP_MODE_SENSOR_MAINTENANCE (1u << 8)
#define FP_MODE_DONT_CHANGE      (1u << 31)

/* Fingerprint MKBP events (EC_MKBP_EVENT_FINGERPRINT = 5) */
#define EC_MKBP_EVENT_FINGERPRINT 5
#define EC_MKBP_FP_ERRCODE(f)       ((f) & 0x0000000F)
#define EC_MKBP_FP_ENROLL_PROGRESS(f) (((f) & 0x00000FF0) >> 4)
#define EC_MKBP_FP_MATCH_IDX(f)     (((f) & 0x0000F000) >> 12)
#define EC_MKBP_FP_ENROLL         (1u << 27)
#define EC_MKBP_FP_MATCH          (1u << 28)
#define EC_MKBP_FP_FINGER_DOWN    (1u << 29)
#define EC_MKBP_FP_FINGER_UP      (1u << 30)
#define EC_MKBP_FP_IMAGE_READY    (1u << 31)

/* enroll error codes (EC_MKBP_FP_ERRCODE when EC_MKBP_FP_ENROLL) */
#define EC_MKBP_FP_ERR_ENROLL_OK                0
#define EC_MKBP_FP_ERR_ENROLL_LOW_QUALITY       1
#define EC_MKBP_FP_ERR_ENROLL_IMMOBILE          2
#define EC_MKBP_FP_ERR_ENROLL_LOW_COVERAGE      3
#define EC_MKBP_FP_ERR_ENROLL_INTERNAL          5

/* match error codes (EC_MKBP_FP_ERRCODE when EC_MKBP_FP_MATCH) */
#define EC_MKBP_FP_ERR_MATCH_NO                 0
#define EC_MKBP_FP_ERR_MATCH_NO_INTERNAL        6
#define EC_MKBP_FP_ERR_MATCH_NO_TEMPLATES       7
#define EC_MKBP_FP_ERR_MATCH_NO_LOW_QUALITY     2
#define EC_MKBP_FP_ERR_MATCH_NO_LOW_COVERAGE    4
#define EC_MKBP_FP_ERR_MATCH_YES                1
#define EC_MKBP_FP_ERR_MATCH_YES_UPDATED        3
#define EC_MKBP_FP_ERR_MATCH_YES_UPDATE_FAILED  5

/* frame / template definitions */
#define FP_FRAME_INDEX_SHIFT       28
#define FP_TEMPLATE_COMMIT         0x80000000
#define FP_TEMPLATE_FORMAT_VERSION 4
#define FP_CONTEXT_TPM_BYTES       32
#define FP_CONTEXT_USERID_BYTES    32

/* encryption status bits */
#define FP_ENC_STATUS_SEED_SET            (1u << 0)

/* fp_context_action */
#define FP_CONTEXT_ASYNC     0
#define FP_CONTEXT_GET_RESULT 1

/* Fixed seed used by the chrultrabook / rust-fp ecosystem so that enrolled
 * templates are reproducible across sessions. The sensor encrypts templates
 * with this seed; it must be identical between enroll and verify, and once
 * written the FPMCU refuses to change it until the next boot, so this value
 * MUST NOT be changed (doing so makes previously enrolled templates
 * unusable). */
static const guint8 CROS_FP_SEED[FP_CONTEXT_TPM_BYTES] = {
  0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61,
  0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61,
  0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61,
  0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61, 0x61,
};

/* Context user-id (must be non-zero; chosen to match the working rust stack).
 * It is opaque to the firmware and only used as key-derivation material, but
 * must be identical between enroll and verify. */
static const guint8 CROS_FP_USERID[FP_CONTEXT_USERID_BYTES] = {
  0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
  0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
  0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
  0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
};

/* ------------------------------------------------------------------ *
 *  EC request / response structures (mirroring ec_commands.h)
 * ------------------------------------------------------------------ */

struct ec_response_get_protocol_info
{
  guint32 protocol_versions;
  guint16 max_request_packet_size;
  guint16 max_response_packet_size;
  guint32 flags;
};

struct ec_params_fp_mode
{
  guint32 mode;
};

struct ec_response_fp_mode
{
  guint32 mode;
};

struct fp_sensor_info
{
  guint32 vendor_id;
  guint32 product_id;
  guint32 model_id;
  guint32 version;
  guint16 num_capture_types;
  guint16 errors;
};

struct fp_template_info
{
  guint32 template_size;
  guint16 template_max;
  guint16 template_valid;
  guint32 template_dirty;
  guint32 template_version;
};

/* FP_INFO image-frame params layout (ec_commands.h):
 *   v2 slot: frame_size@0, pixel_format@4, width@8, height@10, bpp@12,
 *            fp_capture_type@14, reserved@15  (16 bytes)
 *   v3 slot: frame_size@0, image_data_offset_bytes@4, pixel_format@8,
 *            width@12, height@14, bpp@16, fp_capture_type@18, reserved@19
 *            (20 bytes)
 * The first slot is at response offset 36 in both versions; the parse in
 * cros_fp_get_info() reads it with explicit endian-safe offsets. */

/* The response buffer is sized for the kernel's minimum insize (the firmware
 * replies with the full capture-type table regardless of the requested
 * version); only the first frame-param slot is ever read here. */
#define FP_INFO_RESP_BUFFER_SIZE 256

struct ec_params_fp_frame
{
  guint32 offset;
  guint32 size;
};

struct ec_params_fp_template
{
  guint32 offset;
  guint32 size;
  guint8  data[0];
};

struct ec_params_fp_seed
{
  guint16 struct_version;
  guint16 reserved;
  guint8  seed[FP_CONTEXT_TPM_BYTES];
};

struct ec_response_fp_encryption_status
{
  guint32 valid_flags;
  guint32 status;
};

/* Full 44-byte response; the driver only uses the first field but the kernel
 * refuses to truncate the response (ioctl fails with -EMSGSIZE), so the
 * whole structure must be requested. */
struct ec_response_uptime_info
{
  guint32 time_since_ec_boot_ms;
  guint32 ap_resets_since_ec_boot;
  guint32 ec_reset_flags;
  struct
  {
    guint16 reset_cause;
    guint16 reserved;
    guint32 reset_time_ms;
  } recent_ap_reset[4];
};

struct ec_params_fp_context_v1
{
  guint8  action;
  guint8  reserved[3];
  guint32 userid[FP_CONTEXT_USERID_BYTES / sizeof (guint32)];
};

/* ------------------------------------------------------------------ *
 *  Timing constants
 * ------------------------------------------------------------------ */

/* FPMCU boot grace period: FP_SET_SEED is rejected if issued too soon after
 * the FPMCU powers up. The reference (rust-fp) stack empirically found that
 * waiting until the FPMCU has been up for at least ~1.35s is required
 * (1250ms failed). */
#define CROS_FP_BOOT_WAIT_MS    1350
/* Upper bound for the boot-wait polling, so a broken uptime query can never
 * stall the operation forever. */
#define CROS_FP_BOOT_WAIT_MAX_MS 5000
/* Polling interval while waiting for the FPMCU to come up / finish an async
 * FP_CONTEXT reset. */
#define CROS_FP_POLL_INTERVAL_MS 100

#define CROS_FP_ENROLL_TIMEOUT_US (120 * G_USEC_PER_SEC)
#define CROS_FP_MATCH_TIMEOUT_US  (30 * G_USEC_PER_SEC)
#define CROS_FP_EVENT_POLL_INTERVAL_MS 30

/* Number of tries for the async FP_CONTEXT GET_RESULT poll (20 * 100ms). */
#define CROS_FP_CONTEXT_TRIES 20

/* Bound for the open-flow sensor reset poll (30 * 100ms = 3s, well above
 * the ~175ms the reset takes). */
#define CROS_FP_RESET_POLL_TRIES 30

/* Chunking: the EC protocol v3 header is 8 bytes and the FPMCU packet
 * buffers are 544 bytes (EC_PROTO3_MAX_REQUEST_PACKET_SIZE), so the kernel
 * allows at most 544 - 8 = 536 bytes of payload. On top of that, the FPMCU
 * is known to misbehave when the request packet is too close to the 544
 * byte limit (b/78544921); the ChromeOS stack (biod, libec, crosec) always
 * reserves 4 extra bytes, giving a 524-byte data payload for template
 * uploads. The response side has no such workaround: 536 bytes. */
#define CROS_FP_MAX_PAYLOAD_SIZE  536
#define CROS_FP_UPLOAD_CHUNK_SIZE 524

/* ------------------------------------------------------------------ *
 *  Transport: EC host commands over the cros_ec chardev
 * ------------------------------------------------------------------ */

static gboolean
cros_ec_cmd (FpiDeviceCrosFp *self,
             guint             cmd,
             guint             version,
             const void       *req,
             gsize             req_len,
             void             *resp,
             gsize             resp_len,
             guint32          *ec_result,
             GError          **error)
{
  gsize datalen = MAX (req_len, resp_len);
  gsize buflen = sizeof (struct cros_ec_command) + datalen;
  struct cros_ec_command *ec;
  gboolean ret = FALSE;
  int r;

  if (self->fd < 0)
    {
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_NOT_OPEN,
                   "Device is not open");
      return FALSE;
    }

  ec = g_malloc0 (buflen);
  ec->version = version;
  ec->command = cmd;
  ec->outsize = req_len;
  ec->insize = resp_len;
  ec->result = 0xff;
  if (req_len > 0)
    memcpy (ec->data, req, req_len);

  r = ioctl (self->fd, CROS_EC_DEV_IOCXCMD, ec);
  if (r < 0)
    {
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (errno),
                   "EC command 0x%04x failed: %s", cmd, g_strerror (errno));
      goto out;
    }

  if (ec->result != EC_RES_SUCCESS)
    {
      if (ec_result)
        *ec_result = ec->result;
      g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                   "EC command 0x%04x returned error %u", cmd, ec->result);
      goto out;
    }

  if (resp_len > 0)
    memcpy (resp, ec->data, resp_len);

  ret = TRUE;
out:
  g_free (ec);
  return ret;
}

static gboolean
cros_fp_mode (FpiDeviceCrosFp *self,
              guint32          mode,
              guint32         *ret_mode,
              GError         **error)
{
  struct ec_params_fp_mode p = { .mode = GUINT32_TO_LE (mode) };
  struct ec_response_fp_mode r = { 0 };

  if (!cros_ec_cmd (self, EC_CMD_FP_MODE, 0, &p, sizeof (p), &r, sizeof (r),
                    NULL, error))
    return FALSE;

  if (ret_mode)
    *ret_mode = GUINT32_FROM_LE (r.mode);
  return TRUE;
}

static gboolean
cros_fp_get_enc_status (FpiDeviceCrosFp *self,
                        guint32         *status,
                        GError         **error)
{
  /* The kernel refuses to truncate the response, and some FPMCU builds
   * reply with 16 bytes instead of the 8-byte struct, so request the full
   * 16 bytes and only use the documented fields. */
  guint8 buf[16] = { 0 };
  const struct ec_response_fp_encryption_status *r;

  if (!cros_ec_cmd (self, EC_CMD_FP_ENC_STATUS, 0, NULL, 0,
                    buf, sizeof (buf), NULL, error))
    return FALSE;

  r = (const struct ec_response_fp_encryption_status *) buf;
  *status = GUINT32_FROM_LE (r->status);
  return TRUE;
}

/* Fetch the sensor information, requesting FP_INFO v3 first and falling back
 * to v2 for firmware generations that predate v3 (legacy bloonchipper).
 * Note the frame-param layout differs between the two versions. */
static gboolean
cros_fp_get_info (FpiDeviceCrosFp *self,
                  GError         **error)
{
  guint8 buf[FP_INFO_RESP_BUFFER_SIZE];
  struct ec_response_get_protocol_info proto = { 0 };
  guint32 frame_size;
  guint32 pixel_format;
  guint16 width;
  guint16 height;
  guint16 bpp;
  guint32 ec_result = 0;
  gboolean ok;

  if (!cros_ec_cmd (self, EC_CMD_GET_PROTOCOL_INFO, 0, NULL, 0,
                    &proto, sizeof (proto), NULL, error))
    return FALSE;

  self->max_response_packet_size = GUINT16_FROM_LE (proto.max_response_packet_size);

  ok = cros_ec_cmd (self, EC_CMD_FP_INFO, 3, NULL, 0,
                    buf, sizeof (buf), &ec_result, error);
  if (!ok && ec_result == EC_RES_INVALID_VERSION)
    {
      g_clear_error (error);
      ok = cros_ec_cmd (self, EC_CMD_FP_INFO, 2, NULL, 0,
                        buf, sizeof (buf), NULL, error);
    }
  if (!ok)
    return FALSE;

  {
    const guint8 *p = buf;
    const guint32 *si = (const guint32 *) p;
    const guint32 *ti = (const guint32 *) (p + 20);
    const guint8 *fp;
    gint version = (ec_result == EC_RES_INVALID_VERSION) ? 2 : 3;

    /* fp_sensor_info is at offset 0, fp_template_info at offset 20 in both
     * v2 and v3 (see ec_commands.h). */
    self->vendor_id  = GUINT32_FROM_LE (si[0]);
    self->product_id = GUINT32_FROM_LE (si[1]);
    self->model_id   = GUINT32_FROM_LE (si[2]);
    self->version    = GUINT32_FROM_LE (si[3]);
    self->errors     = GUINT16_FROM_LE (*(const guint16 *) (p + 18));

    self->template_size    = GUINT32_FROM_LE (ti[0]);
    self->template_max     = GUINT16_FROM_LE (*(const guint16 *) (p + 24));
    self->template_valid   = GUINT16_FROM_LE (*(const guint16 *) (p + 26));
    self->template_dirty   = GUINT32_FROM_LE (ti[2]);
    self->template_version = GUINT32_FROM_LE (ti[3]);

    /* first image frame params slot; the layout depends on the version */
    fp = p + 36;
    frame_size = GUINT32_FROM_LE (*(const guint32 *) fp);
    if (version == 3)
      {
        pixel_format = GUINT32_FROM_LE (*(const guint32 *) (fp + 8));
        width  = GUINT16_FROM_LE (*(const guint16 *) (fp + 12));
        height = GUINT16_FROM_LE (*(const guint16 *) (fp + 14));
        bpp    = GUINT16_FROM_LE (*(const guint16 *) (fp + 16));
      }
    else
      {
        pixel_format = GUINT32_FROM_LE (*(const guint32 *) (fp + 4));
        width  = GUINT16_FROM_LE (*(const guint16 *) (fp + 8));
        height = GUINT16_FROM_LE (*(const guint16 *) (fp + 10));
        bpp    = GUINT16_FROM_LE (*(const guint16 *) (fp + 12));
      }

    self->frame_size = frame_size;
    self->pixel_format = pixel_format;
    self->width = width;
    self->height = height;
    self->bpp = bpp;
  }

  fp_dbg ("FP sensor: vendor=%08x product=%08x model=%08x ver=%08x "
          "templates=%u/%u frame=%ux%u bpp=%u",
          self->vendor_id, self->product_id, self->model_id, self->version,
          self->template_valid, self->template_max,
          self->width, self->height, self->bpp);

  return TRUE;
}

/* Poll EC uptime and wait out the remainder of the post-boot grace period
 * (no-op once the machine has been running for a while). The FPMCU on some
 * platforms does not implement EC_CMD_GET_UPTIME_INFO at all; in that case
 * assume the MCU is ready. */
static gboolean
cros_fp_fpmcu_ready (FpiDeviceCrosFp *self,
                     guint32         *uptime_ms,
                     GError         **error)
{
  struct ec_response_uptime_info u = { 0 };

  if (!cros_ec_cmd (self, EC_CMD_GET_UPTIME_INFO, 0, NULL, 0,
                    &u, sizeof (u), NULL, error))
    return FALSE;

  *uptime_ms = GUINT32_FROM_LE (u.time_since_ec_boot_ms);
  return TRUE;
}

/* ------------------------------------------------------------------ *
 *  Print (template) serialization helpers
 * ------------------------------------------------------------------ */

static guint8 *
print_get_template (FpPrint *print, gsize *len)
{
  g_autoptr(GVariant) v = NULL;
  const guint8 *data;
  gsize n = 0;
  guint8 *out;

  g_object_get (print, "fpi-data", &v, NULL);
  if (!v || !g_variant_is_of_type (v, G_VARIANT_TYPE ("ay")))
    return NULL;

  data = g_variant_get_fixed_array (v, &n, 1);
  if (n == 0)
    return NULL;

  out = g_malloc (n);
  memcpy (out, data, n);
  *len = n;
  return out;
}

static void
print_set_template (FpPrint *print, guint8 *tpl, gsize len)
{
  fpi_print_set_type (print, FPI_PRINT_RAW);
  fpi_print_set_device_stored (print, FALSE);
  /* g_object_set sinks the floating variant and takes ownership of it. */
  g_object_set (print, "fpi-data",
                g_variant_new_from_data (G_VARIANT_TYPE ("ay"), tpl, len, TRUE,
                                         g_free, tpl),
                NULL);
}

/* ------------------------------------------------------------------ *
 *  Template download / upload
 * ------------------------------------------------------------------ */

static guint8 *
cros_fp_download (FpiDeviceCrosFp *self,
                  guint32          index,
                  gsize            total,
                  gsize           *out_len,
                  GError         **error)
{
  /* EC protocol v3 header is 8 bytes; the kernel clamps the response to
   * max_response_packet_size - 8 = 536 bytes. */
  guint32 maxout = self->max_response_packet_size
                   ? CLAMP (self->max_response_packet_size - 8,
                            1, CROS_FP_MAX_PAYLOAD_SIZE)
                   : MIN (CROS_FP_MAX_PAYLOAD_SIZE, total);
  guint8 *out;
  gsize offset = 0;

  out = g_malloc0 (total);

  while (offset < total)
    {
      gsize chunk = MIN (maxout, total - offset);
      struct ec_params_fp_frame p;
      guint8 *resp;
      gboolean ok;
      guint retries = 0;

      p.offset = GUINT32_TO_LE (((guint32) index << FP_FRAME_INDEX_SHIFT) |
                                (guint32) offset);
      p.size = GUINT32_TO_LE (chunk);

      resp = g_malloc0 (chunk);

      do
        {
          guint32 ec_result = 0;

          ok = cros_ec_cmd (self, EC_CMD_FP_FRAME, 0, &p, sizeof (p),
                            resp, chunk, &ec_result, error);

          /* The firmware only encrypts one template per second, so a
           * template downloaded right after another one is busy
           * (b/114160734); back off until the guard expires. */
          if (ok || ec_result != EC_RES_BUSY || retries >= 10)
            break;

          g_clear_error (error);
          g_usleep (110000);
          retries++;
        }
      while (TRUE);

      if (ok)
        memcpy (out + offset, resp, chunk);
      g_free (resp);

      if (!ok)
        {
          g_free (out);
          return NULL;
        }

      offset += chunk;
    }

  *out_len = total;
  return out;
}

static guint8 *
cros_fp_download_template (FpiDeviceCrosFp *self,
                           guint             index,
                           gsize            *len,
                           GError          **error)
{
  /* Template slot N lives in frame buffer index N + 1 (index 0 is reserved
   * for the raw image). */
  return cros_fp_download (self, (guint32) (index + 1),
                           self->template_size, len, error);
}

static gboolean
cros_fp_upload_template (FpiDeviceCrosFp *self,
                         const guint8     *data,
                         gsize             total,
                         GError          **error)
{
  /* 8 bytes of ec_params_fp_template header + 4 bytes MCU workaround
   * (b/78544921), mirroring the working rust-fp implementation. */
  gsize chunk = CROS_FP_UPLOAD_CHUNK_SIZE;
  gsize nchunks = (total + chunk - 1) / chunk;
  gsize offset = 0;

  for (gsize i = 0; i < nchunks; i++)
    {
      gsize this = MIN (chunk, total - offset);
      gsize reqlen = sizeof (struct ec_params_fp_template) + this;
      guint8 *req = g_malloc0 (reqlen);
      struct ec_params_fp_template *p = (struct ec_params_fp_template *) req;
      gboolean ok;

      p->offset = GUINT32_TO_LE (offset);
      p->size = GUINT32_TO_LE (this);
      if (i == nchunks - 1)
        p->size |= GUINT32_TO_LE (FP_TEMPLATE_COMMIT);
      memcpy (p->data, data + offset, this);

      ok = cros_ec_cmd (self, EC_CMD_FP_TEMPLATE, 0, req, reqlen,
                        NULL, 0, NULL, error);
      g_free (req);

      if (!ok)
        return FALSE;

      offset += this;
    }

  return TRUE;
}

/* ------------------------------------------------------------------ *
 *  Event handling
 * ------------------------------------------------------------------ */

/* Event mask for the cros_ec chardev: a bitmask of 1 << EC_MKBP_EVENT_*.
 * Note the kernel treats the ioctl argument as the mask value itself (not a
 * pointer), see cros_ec_chardev.c. */
#define CROS_FP_EVENT_MASK (1u << EC_MKBP_EVENT_FINGERPRINT)

/* Non-blocking single-shot read of the next fingerprint MKBP event.
 * Returns TRUE (with *got set to whether a relevant enroll/match event was
 * consumed), or FALSE on a hard error. */
static gboolean
cros_fp_poll_event (FpiDeviceCrosFp *self,
                    guint32         *fp_events,
                    gboolean        *got,
                    GError         **error)
{
  struct pollfd pfd = { .fd = self->fd, .events = POLLIN };
  guint8 buf[16];
  ssize_t n;

  *got = FALSE;

  if (poll (&pfd, 1, 0) < 0)
    {
      if (errno == EINTR)
        return TRUE;
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (errno),
                   "poll on FP device failed: %s", g_strerror (errno));
      return FALSE;
    }

  if (!(pfd.revents & POLLIN))
    return TRUE;

  n = read (self->fd, buf, sizeof (buf));
  if (n < 0)
    {
      if (errno == EINTR || errno == EAGAIN)
        return TRUE;
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (errno),
                   "Failed to read FP event: %s", g_strerror (errno));
      return FALSE;
    }

  /* The chardev delivers one event per read: byte 0 is the event type and
   * the fingerprint payload is the following 4 bytes (LE). */
  if (n < 1 || buf[0] != EC_MKBP_EVENT_FINGERPRINT)
    return TRUE;
  if (n < 5)
    return TRUE;

  memcpy (fp_events, buf + 1, sizeof (*fp_events));
  *fp_events = GUINT32_FROM_LE (*fp_events);

  /* Ignore finger-up/down/image-ready only events; wait for a real
   * enroll or match result. */
  if (!(*fp_events & (EC_MKBP_FP_ENROLL | EC_MKBP_FP_MATCH)))
    return TRUE;

  *got = TRUE;
  return TRUE;
}

/* ------------------------------------------------------------------ *
 *  Error mapping
 * ------------------------------------------------------------------ */

static FpDeviceRetry
enroll_err_to_retry (guint code)
{
  switch (code)
    {
    case EC_MKBP_FP_ERR_ENROLL_LOW_QUALITY:
      return FP_DEVICE_RETRY_GENERAL;
    case EC_MKBP_FP_ERR_ENROLL_LOW_COVERAGE:
      return FP_DEVICE_RETRY_CENTER_FINGER;
    case EC_MKBP_FP_ERR_ENROLL_IMMOBILE:
      /* The finger did not move during capture on a press-type sensor. */
      return FP_DEVICE_RETRY_REMOVE_FINGER;
    default:
      return FP_DEVICE_RETRY_GENERAL;
    }
}

/* Map the FPMCU's 0..100 enrollment progress onto the driver's stage count
 * (the firmware counts images the algorithm accepted, including IMMOBILE
 * ones, so it is the most accurate progress signal). */
static guint
enroll_stage_from_pct (FpDevice *dev, guint pct)
{
  FpDeviceClass *klass = FP_DEVICE_GET_CLASS (dev);
  guint stages = MAX (1, klass->nr_enroll_stages);

  return MIN (stages - 1, (guint) (((guint64) pct * stages) / 100));
}

static GError *
match_no_to_retry (guint code)
{
  switch (code)
    {
    case EC_MKBP_FP_ERR_MATCH_NO_LOW_QUALITY:
      return fpi_device_retry_new (FP_DEVICE_RETRY_GENERAL);
    case EC_MKBP_FP_ERR_MATCH_NO_LOW_COVERAGE:
      return fpi_device_retry_new (FP_DEVICE_RETRY_CENTER_FINGER);
    default:
      return NULL;
    }
}

/* ------------------------------------------------------------------ *
 *  Operation state machine
 * ------------------------------------------------------------------ */

typedef enum
{
  OP_ENSURE_SEED,
  OP_WAIT_FPMCU_BOOT,
  OP_SET_SEED,
  OP_RESET_MODE,
  OP_SET_CONTEXT_ASYNC,
  OP_SET_CONTEXT_POLL,
  OP_ENROLL_MODE,
  OP_WAIT_ENROLL,
  OP_DOWNLOAD_TEMPLATE,
  OP_UPLOAD_TEMPLATES,
  OP_SET_MATCH_MODE,
  OP_WAIT_MATCH,
  OP_DONE,
  NR_OP_STATES,
} OpState;

typedef enum
{
  OPEN_RESET,
  OPEN_RESET_SENSOR,
  OPEN_RESET_SENSOR_POLL,
  OPEN_GET_INFO,
  NR_OPEN_STATES,
} OpenState;

/* One enrolled template blob, in upload order. */
typedef struct
{
  guint8 *data; /* raw template bytes */
  gsize   len;
} CrosFpTemplate;

/* Templates to upload for verify/identify, plus upload progress. */
typedef struct
{
  GPtrArray *templates; /* CrosFpTemplate *, in upload order */
  guint      idx;       /* next template to upload */
} OpData;

G_DEFINE_TYPE (FpiDeviceCrosFp, fpi_device_cros_fp, FP_TYPE_DEVICE);

static gboolean
op_cancelled (FpDevice *dev, GError **error)
{
  if (!g_cancellable_is_cancelled (fpi_device_get_cancellable (dev)))
    return FALSE;

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED,
               "Operation was cancelled");
  return TRUE;
}

static void
op_data_free (OpData *data)
{
  g_clear_pointer (&data->templates, g_ptr_array_unref);
  g_free (data);
}

static void
cros_fp_template_free (gpointer p)
{
  CrosFpTemplate *tpl = p;

  g_free (tpl->data);
  g_free (tpl);
}

/* Complete the current operation with the SSM error (or NULL on success).
 * The enrolled print (if any) is handed over to libfprint here. */
static void
op_completed_cb (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceCrosFp *self = FPI_DEVICE_CROSFP (dev);

  self->ssm = NULL;

  if (error)
    {
      /* Put the sensor back in idle: on error/cancel/timeout the FPMCU may
       * still be armed in the operation mode, which keeps the PM lock and
       * would capture phantom events until the next operation. */
      g_autoptr(GError) cleanup_error = NULL;
      cros_fp_mode (self, FP_MODE_RESET, NULL, &cleanup_error);
    }

  switch (fpi_device_get_current_action (dev))
    {
    case FPI_DEVICE_ACTION_ENROLL:
      fpi_device_enroll_complete (dev, g_steal_pointer (&self->op_print),
                                  error);
      break;
    case FPI_DEVICE_ACTION_VERIFY:
      fpi_device_verify_complete (dev, error);
      break;
    case FPI_DEVICE_ACTION_IDENTIFY:
      fpi_device_identify_complete (dev, error);
      break;
    case FPI_DEVICE_ACTION_NONE:
    case FPI_DEVICE_ACTION_PROBE:
    case FPI_DEVICE_ACTION_OPEN:
    case FPI_DEVICE_ACTION_CLOSE:
    case FPI_DEVICE_ACTION_CAPTURE:
    case FPI_DEVICE_ACTION_LIST:
    case FPI_DEVICE_ACTION_DELETE:
    case FPI_DEVICE_ACTION_CLEAR_STORAGE:
      g_warn_if_reached ();
      break;
    }
}

/* Make the current op fail with @error, freeing the SSM through the normal
 * completion path. */
static void
op_fail (FpiSsm *ssm, GError *error)
{
  fpi_ssm_mark_failed (ssm, error);
}

/* The next shared state after the seed/context preparation is
 * op-specific: enroll continues into enroll mode, verify/identify into
 * template upload. */
static OpState
op_prepare_done_state (FpDevice *dev)
{
  if (fpi_device_get_current_action (dev) == FPI_DEVICE_ACTION_ENROLL)
    return OP_ENROLL_MODE;
  return OP_UPLOAD_TEMPLATES;
}

static void
op_ssm_cb (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceCrosFp *self = FPI_DEVICE_CROSFP (dev);
  GError *error = NULL;
  guint32 status;
  guint32 ec_result = 0;
  gint state = fpi_ssm_get_cur_state (ssm);

  switch (state)
    {
    case OP_ENSURE_SEED:
      if (op_cancelled (dev, &error))
        goto fail;

      if (!cros_fp_get_enc_status (self, &status, &error))
        goto fail;

      if (status & FP_ENC_STATUS_SEED_SET)
        {
          /* Seed is only lost when the FPMCU boots; when it is already set
           * the boot-wait and set-seed steps can be skipped. */
          fpi_ssm_jump_to_state (ssm, OP_RESET_MODE);
          break;
        }

      /* Seed not set yet (it lives in FPMCU RAM, so it is lost on every
       * FPMCU boot). Wait out the post-boot grace period first. */
      fpi_ssm_next_state (ssm);
      break;

    case OP_WAIT_FPMCU_BOOT:
      {
        guint32 uptime_ms = 0;

        if (op_cancelled (dev, &error))
          goto fail;

        if (self->boot_wait_start == 0)
          self->boot_wait_start = g_get_monotonic_time ();

        if (!cros_fp_fpmcu_ready (self, &uptime_ms, &error))
          {
            /* Uptime not available (older firmware); assume the MCU is
             * ready rather than stalling the operation. */
            g_clear_error (&error);
            fpi_ssm_next_state (ssm);
            break;
          }

        if (uptime_ms >= CROS_FP_BOOT_WAIT_MS)
          {
            fpi_ssm_next_state (ssm);
            break;
          }

        /* Bound the total wait even if the uptime clock misbehaves. */
        if (g_get_monotonic_time () - self->boot_wait_start >
            CROS_FP_BOOT_WAIT_MAX_MS * 1000)
          {
            fpi_ssm_next_state (ssm);
            break;
          }

        fpi_ssm_jump_to_state_delayed (ssm, OP_WAIT_FPMCU_BOOT,
                                       CROS_FP_POLL_INTERVAL_MS);
      }
      break;

    case OP_SET_SEED:
      {
        struct ec_params_fp_seed p = { 0 };

        if (op_cancelled (dev, &error))
          goto fail;

        p.struct_version = GUINT16_TO_LE (FP_TEMPLATE_FORMAT_VERSION);
        memcpy (p.seed, CROS_FP_SEED, FP_CONTEXT_TPM_BYTES);

        if (!cros_ec_cmd (self, EC_CMD_FP_SET_SEED, 0,
                          &p, sizeof (p), NULL, 0, &ec_result, &error))
          {
            if (ec_result == EC_RES_ACCESS_DENIED)
              {
                /* Seed already set (e.g. raced with a previous writer);
                 * nothing to do. */
                fp_dbg ("FP seed was already set");
                g_clear_error (&error);
                fpi_ssm_next_state (ssm);
                break;
              }
            goto fail;
          }

        fp_dbg ("Set FP encryption seed");
        fpi_ssm_next_state (ssm);
      }
      break;

    case OP_RESET_MODE:
      if (op_cancelled (dev, &error))
        goto fail;

      if (!cros_fp_mode (self, FP_MODE_RESET, NULL, &error))
        goto fail;

      fpi_ssm_next_state (ssm);
      break;

    case OP_SET_CONTEXT_ASYNC:
      {
        struct ec_params_fp_context_v1 p = { 0 };

        if (op_cancelled (dev, &error))
          goto fail;

        memcpy (p.userid, CROS_FP_USERID, FP_CONTEXT_USERID_BYTES);
        p.action = FP_CONTEXT_ASYNC;
        if (!cros_ec_cmd (self, EC_CMD_FP_CONTEXT, 1, &p, sizeof (p),
                          NULL, 0, NULL, &error))
          goto fail;

        fpi_ssm_next_state (ssm);
      }
      break;

    case OP_SET_CONTEXT_POLL:
      {
        struct ec_params_fp_context_v1 p = { 0 };

        if (op_cancelled (dev, &error))
          goto fail;

        memcpy (p.userid, CROS_FP_USERID, FP_CONTEXT_USERID_BYTES);
        p.action = FP_CONTEXT_GET_RESULT;

        if (cros_ec_cmd (self, EC_CMD_FP_CONTEXT, 1, &p, sizeof (p),
                         NULL, 0, &ec_result, &error))
          {
            fpi_ssm_jump_to_state (ssm, op_prepare_done_state (dev));
            break;
          }

        /* EC_RES_BUSY until the asynchronous sensor reset completes; any
         * other result is a hard error and should not be retried. */
        if (ec_result != EC_RES_BUSY)
          {
            g_clear_error (&error);
            g_set_error (&error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                         "FP context set failed with EC result %u",
                         ec_result);
            goto fail;
          }

        g_clear_error (&error);

        if (--self->context_tries <= 0)
          {
            g_set_error (&error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                         "FP context set timed out");
            goto fail;
          }

        fpi_ssm_jump_to_state_delayed (ssm, OP_SET_CONTEXT_POLL,
                                       CROS_FP_POLL_INTERVAL_MS);
      }
      break;

    case OP_ENROLL_MODE:
      if (op_cancelled (dev, &error))
        goto fail;

      fpi_device_report_finger_status_changes (dev, FP_FINGER_STATUS_NEEDED,
                                               FP_FINGER_STATUS_NONE);

      if (!cros_fp_mode (self, FP_MODE_ENROLL_SESSION | FP_MODE_ENROLL_IMAGE,
                         NULL, &error))
        goto fail;

      fpi_ssm_next_state (ssm);
      break;

    case OP_WAIT_ENROLL:
      {
        guint32 fp_events = 0;
        gboolean got;

        if (op_cancelled (dev, &error))
          goto fail;

        if (g_get_monotonic_time () > self->op_deadline)
          {
            g_set_error (&error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT,
                         "Enrollment timed out");
            goto fail;
          }

        if (!cros_fp_poll_event (self, &fp_events, &got, &error))
          goto fail;

        if (got && (fp_events & EC_MKBP_FP_ENROLL))
          {
            guint errcode = EC_MKBP_FP_ERRCODE (fp_events);
            guint pct = EC_MKBP_FP_ENROLL_PROGRESS (fp_events);

            fpi_device_report_finger_status_changes (dev,
                                                     FP_FINGER_STATUS_NONE,
                                                     FP_FINGER_STATUS_NEEDED);

            if (errcode != EC_MKBP_FP_ERR_ENROLL_OK)
              {
                /* ENROLL_INTERNAL means the enrollment process itself
                 * failed (e.g. maximum template count reached); retrying
                 * cannot help, fail the enrollment. */
                if (errcode == EC_MKBP_FP_ERR_ENROLL_INTERNAL)
                  {
                    g_set_error (&error, FP_DEVICE_ERROR,
                                 FP_DEVICE_ERROR_PROTO,
                                 "Fingerprint enrollment failed "
                                 "(internal error)");
                    goto fail;
                  }

                g_autoptr(GError) retry =
                  fpi_device_retry_new (enroll_err_to_retry (errcode));
                fpi_device_enroll_progress (dev, enroll_stage_from_pct (dev, pct),
                                            NULL, g_steal_pointer (&retry));
                fpi_ssm_jump_to_state (ssm, OP_ENROLL_MODE);
                break;
              }

            if (pct >= 100)
              {
                fpi_ssm_jump_to_state (ssm, OP_DOWNLOAD_TEMPLATE);
                break;
              }

            {
              FpPrint *print = NULL;
              fpi_device_get_enroll_data (dev, &print);
              fpi_device_enroll_progress (dev, enroll_stage_from_pct (dev, pct),
                                          print, NULL);
            }
            fpi_ssm_jump_to_state (ssm, OP_ENROLL_MODE);
            break;
          }

        fpi_ssm_jump_to_state_delayed (ssm, OP_WAIT_ENROLL,
                                       CROS_FP_EVENT_POLL_INTERVAL_MS);
      }
      break;

    case OP_DOWNLOAD_TEMPLATE:
      {
        FpPrint *print = NULL;
        gsize len = 0;
        guint8 *tpl;

        if (op_cancelled (dev, &error))
          goto fail;

        /* The enrolled template lives at sensor slot 0 after set_context. */
        tpl = cros_fp_download_template (self, 0, &len, &error);
        if (!tpl)
          goto fail;

        fpi_device_get_enroll_data (dev, &print);
        print_set_template (print, tpl, len);
        self->op_print = g_object_ref (print);

        /* The upload states are only used by verify/identify; the enrolled
         * print is handed to libfprint via op_completed_cb. */
        fpi_ssm_jump_to_state (ssm, OP_DONE);
      }
      break;

    case OP_UPLOAD_TEMPLATES:
      {
        OpData *data = fpi_ssm_get_data (ssm);
        CrosFpTemplate *ctpl;

        if (op_cancelled (dev, &error))
          goto fail;

        if (data->idx >= data->templates->len)
          {
            fpi_ssm_next_state (ssm);
            break;
          }

        ctpl = g_ptr_array_index (data->templates, data->idx);

        /* The FPMCU only accepts templates of the size it reported in
         * FP_INFO; anything else is a corrupt or foreign print. */
        if (ctpl->len != self->template_size)
          {
            g_set_error (&error, FP_DEVICE_ERROR,
                         FP_DEVICE_ERROR_DATA_INVALID,
                         "Template size %zu does not match the sensor "
                         "expected size %u",
                         ctpl->len, self->template_size);
            goto fail;
          }

        if (!cros_fp_upload_template (self, ctpl->data, ctpl->len, &error))
          goto fail;

        data->idx++;
        fpi_ssm_jump_to_state (ssm, OP_UPLOAD_TEMPLATES);
      }
      break;

    case OP_SET_MATCH_MODE:
      if (op_cancelled (dev, &error))
        goto fail;

      if (!cros_fp_mode (self, FP_MODE_MATCH, NULL, &error))
        goto fail;

      self->op_deadline = g_get_monotonic_time () + CROS_FP_MATCH_TIMEOUT_US;
      fpi_ssm_next_state (ssm);
      break;

    case OP_WAIT_MATCH:
      {
        guint32 fp_events = 0;
        gboolean got;
        guint code;

        if (op_cancelled (dev, &error))
          goto fail;

        if (g_get_monotonic_time () > self->op_deadline)
          {
            g_set_error (&error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT,
                         "Fingerprint match timed out");
            goto fail;
          }

        if (!cros_fp_poll_event (self, &fp_events, &got, &error))
          goto fail;

        if (!got || !(fp_events & EC_MKBP_FP_MATCH))
          {
            fpi_ssm_jump_to_state_delayed (ssm, OP_WAIT_MATCH,
                                           CROS_FP_EVENT_POLL_INTERVAL_MS);
            break;
          }

        code = EC_MKBP_FP_ERRCODE (fp_events);
        switch (code)
          {
          case EC_MKBP_FP_ERR_MATCH_YES:
          case EC_MKBP_FP_ERR_MATCH_YES_UPDATED:
          case EC_MKBP_FP_ERR_MATCH_YES_UPDATE_FAILED:
            if (fpi_device_get_current_action (dev) ==
                FPI_DEVICE_ACTION_VERIFY)
              {
                FpPrint *print = NULL;
                fpi_device_get_verify_data (dev, &print);
                fpi_device_verify_report (dev, FPI_MATCH_SUCCESS,
                                          print, NULL);
              }
            else
              {
                GPtrArray *prints = NULL;
                guint capped;
                gint matched = (gint) EC_MKBP_FP_MATCH_IDX (fp_events);
                FpPrint *mp = NULL;
                FpPrint *report_print = NULL;

                /* Templates are uploaded into sensor slots 0..n-1 in the
                 * same order as the gallery, so the 4-bit match index maps
                 * directly onto the prints array. */
                fpi_device_get_identify_data (dev, &prints);
                capped = MIN (prints->len, (guint) self->template_max);
                if (matched >= 0 && (guint) matched < capped)
                  {
                    mp = g_ptr_array_index (prints, (guint) matched);
                    report_print = g_object_ref (mp);
                  }

                /* The FPMCU never exposes the scanned image to us, so the
                 * "recognized print" reported here is the matched gallery
                 * print (the closest approximation we can provide). */
                fpi_device_identify_report (dev, mp, report_print, NULL);
                g_clear_object (&report_print);
              }
            fpi_ssm_next_state (ssm);
            break;

          case EC_MKBP_FP_ERR_MATCH_NO:
            if (fpi_device_get_current_action (dev) ==
                FPI_DEVICE_ACTION_VERIFY)
              fpi_device_verify_report (dev, FPI_MATCH_FAIL, NULL, NULL);
            else
              fpi_device_identify_report (dev, NULL, NULL, NULL);
            fpi_ssm_next_state (ssm);
            break;

          case EC_MKBP_FP_ERR_MATCH_NO_TEMPLATES:
            g_set_error (&error, FP_DEVICE_ERROR,
                         FP_DEVICE_ERROR_DATA_NOT_FOUND,
                         "No templates available for matching");
            goto fail;

          default:
            {
              g_autoptr(GError) retry = match_no_to_retry (code);
              if (retry)
                {
                  if (fpi_device_get_current_action (dev) ==
                      FPI_DEVICE_ACTION_VERIFY)
                    fpi_device_verify_report (dev, FPI_MATCH_ERROR,
                                              NULL,
                                              g_steal_pointer (&retry));
                  else
                    fpi_device_identify_report (dev, NULL, NULL,
                                                g_steal_pointer (&retry));
                  fpi_ssm_next_state (ssm);
                  break;
                }

              g_set_error (&error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                           "Unexpected fingerprint match error %u", code);
              goto fail;
            }
          }
      }
      break;

    case OP_DONE:
      fpi_ssm_mark_completed (ssm);
      break;

    default:
      g_assert_not_reached ();
      break;
    }

  return;

fail:
  op_fail (ssm, g_steal_pointer (&error));
}

/* Start the SSM for a new operation; @templates (or NULL for enroll) is
 * copied into the SSM data. */
static void
op_start (FpDevice *dev, GPtrArray *templates)
{
  FpiDeviceCrosFp *self = FPI_DEVICE_CROSFP (dev);
  OpData *data = NULL;

  g_assert (self->ssm == NULL);
  g_assert (self->op_print == NULL);

  self->context_tries = CROS_FP_CONTEXT_TRIES;
  self->boot_wait_start = 0;

  self->ssm = fpi_ssm_new_full (dev, op_ssm_cb, NR_OP_STATES,
                                NR_OP_STATES, "cros_fp-op");
  /* The enroll/match waits loop every 30ms, which would flood the debug
   * log; the driver logs its own state transitions. */
  fpi_ssm_silence_debug (self->ssm);

  if (templates)
    {
      data = g_new0 (OpData, 1);
      data->templates = templates;
      fpi_ssm_set_data (self->ssm, data,
                        (GDestroyNotify) op_data_free);
    }

  fpi_ssm_start (self->ssm, op_completed_cb);
}

/* ------------------------------------------------------------------ *
 *  Open / Close / Probe
 * ------------------------------------------------------------------ */

static void
open_ssm_cb (FpiSsm *ssm, FpDevice *dev)
{
  FpiDeviceCrosFp *self = FPI_DEVICE_CROSFP (dev);
  GError *error = NULL;

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case OPEN_RESET:
      /* Reset the sensor and re-initialise it. */
      if (!cros_fp_mode (self, FP_MODE_RESET, NULL, &error))
        break;
      fpi_ssm_next_state (ssm);
      return;

    case OPEN_RESET_SENSOR:
      if (!cros_fp_mode (self, FP_MODE_RESET_SENSOR, NULL, &error))
        break;
      fpi_ssm_next_state (ssm);
      return;

    case OPEN_RESET_SENSOR_POLL:
      /* The reset runs in the FPMCU's FPSENSOR task (~175 ms), which clears
       * the mode bit once the sensor is back up; FP_INFO issued before that
       * races the sensor re-init and can fail. */
      {
        guint32 mode;

        if (!cros_fp_mode (self, FP_MODE_DONT_CHANGE, &mode, &error))
          break;

        if (mode & FP_MODE_RESET_SENSOR)
          {
            if (--self->reset_sensor_polls <= 0)
              {
                g_set_error (&error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO,
                             "Timed out waiting for the sensor reset");
                break;
              }
            fpi_ssm_jump_to_state_delayed (ssm, OPEN_RESET_SENSOR_POLL,
                                           CROS_FP_POLL_INTERVAL_MS);
            return;
          }
      }
      fpi_ssm_next_state (ssm);
      return;

    case OPEN_GET_INFO:
      if (!cros_fp_get_info (self, &error))
        break;
      fpi_ssm_next_state (ssm);
      return;

    default:
      g_assert_not_reached ();
      break;
    }

  fpi_ssm_mark_failed (ssm, g_steal_pointer (&error));
}

static void
open_completed_cb (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpiDeviceCrosFp *self = FPI_DEVICE_CROSFP (dev);

  self->ssm = NULL;
  if (error)
    {
      close (self->fd);
      self->fd = -1;
    }

  fpi_device_open_complete (dev, error);
}

static void
dev_open (FpDevice *dev)
{
  FpiDeviceCrosFp *self = FPI_DEVICE_CROSFP (dev);
  g_autoptr(GError) error = NULL;

  self->fd = open (CROS_FP_PATH, O_RDWR | O_CLOEXEC | O_NONBLOCK);
  if (self->fd < 0)
    {
      g_set_error (&error, G_IO_ERROR, g_io_error_from_errno (errno),
                   "Failed to open %s: %s", CROS_FP_PATH, g_strerror (errno));
      fpi_device_open_complete (dev, g_steal_pointer (&error));
      return;
    }

  /* Route fingerprint MKBP events to the chardev so read() reports them.
   * The kernel interprets the ioctl argument as the mask value itself. */
  if (ioctl (self->fd, CROS_EC_DEV_IOCEVENTMASK, CROS_FP_EVENT_MASK) < 0)
    {
      g_set_error (&error, G_IO_ERROR, g_io_error_from_errno (errno),
                   "Failed to set FP event mask: %s", g_strerror (errno));
      close (self->fd);
      self->fd = -1;
      fpi_device_open_complete (dev, g_steal_pointer (&error));
      return;
    }

  self->ssm = fpi_ssm_new_full (dev, open_ssm_cb, NR_OPEN_STATES,
                                NR_OPEN_STATES, "cros_fp-open");
  self->reset_sensor_polls = CROS_FP_RESET_POLL_TRIES;
  fpi_ssm_start (self->ssm, open_completed_cb);
}

static void
dev_close (FpDevice *dev)
{
  FpiDeviceCrosFp *self = FPI_DEVICE_CROSFP (dev);

  if (self->fd >= 0)
    {
      /* Leave the sensor in idle mode; the next open starts from OP_RESET
       * anyway, but this releases the FPMCU PM lock promptly. */
      g_autoptr(GError) cleanup_error = NULL;
      cros_fp_mode (self, FP_MODE_RESET, NULL, &cleanup_error);

      close (self->fd);
      self->fd = -1;
    }

  fpi_device_close_complete (dev, NULL);
}

static void
dev_probe (FpDevice *dev)
{
  FpiDeviceCrosFp *self = FPI_DEVICE_CROSFP (dev);
  g_autoptr(GError) error = NULL;
  g_autofree gchar *device_id = NULL;
  gint fd;

  fd = open (CROS_FP_PATH, O_RDWR | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0)
    {
      g_set_error (&error, G_IO_ERROR, g_io_error_from_errno (errno),
                   "Failed to open %s: %s", CROS_FP_PATH, g_strerror (errno));
      fpi_device_probe_complete (dev, NULL, NULL, g_steal_pointer (&error));
      return;
    }

  self->fd = fd;

  if (cros_fp_get_info (self, &error))
    {
      device_id = g_strdup_printf ("%08x-%08x-%08x-%08x",
                                   self->vendor_id, self->product_id,
                                   self->model_id, self->version);
      fp_info ("Detected sensor: %08x:%08x %08x %08x",
               self->vendor_id, self->product_id,
               self->model_id, self->version);
    }

  self->fd = -1;
  close (fd);

  fpi_device_probe_complete (dev, device_id, NULL, g_steal_pointer (&error));
}

/* ------------------------------------------------------------------ *
 *  Enroll
 * ------------------------------------------------------------------ */

static void
enroll (FpDevice *dev)
{
  FpiDeviceCrosFp *self = FPI_DEVICE_CROSFP (dev);

  self->op_deadline = g_get_monotonic_time () + CROS_FP_ENROLL_TIMEOUT_US;

  op_start (dev, NULL);
}

/* ------------------------------------------------------------------ *
 *  Verify / Identify
 * ------------------------------------------------------------------ */

static gboolean
match_prepare_templates (FpDevice *dev, GPtrArray **out, GError **error)
{
  FpiDeviceCrosFp *self = FPI_DEVICE_CROSFP (dev);
  g_autoptr(GPtrArray) templates =
    g_ptr_array_new_with_free_func (cros_fp_template_free);

  if (fpi_device_get_current_action (dev) == FPI_DEVICE_ACTION_VERIFY)
    {
      FpPrint *print = NULL;
      gsize len = 0;
      guint8 *tpl;
      CrosFpTemplate *ctpl;

      fpi_device_get_verify_data (dev, &print);
      tpl = print_get_template (print, &len);
      if (!tpl)
        {
          g_set_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_DATA_INVALID,
                       "No enrolled template for this print");
          return FALSE;
        }
      ctpl = g_new (CrosFpTemplate, 1);
      ctpl->data = tpl;
      ctpl->len = len;
      g_ptr_array_add (templates, ctpl);
    }
  else
    {
      GPtrArray *prints = NULL;
      guint count;
      guint i;

      fpi_device_get_identify_data (dev, &prints);
      count = MIN (prints->len, (guint) self->template_max);

      for (i = 0; i < count; i++)
        {
          FpPrint *p = g_ptr_array_index (prints, i);
          gsize len = 0;
          guint8 *tpl = print_get_template (p, &len);
          CrosFpTemplate *ctpl;

          if (!tpl)
            {
              g_set_error (error, FP_DEVICE_ERROR,
                           FP_DEVICE_ERROR_DATA_INVALID,
                           "Invalid enrolled template");
              return FALSE;
            }
          ctpl = g_new (CrosFpTemplate, 1);
          ctpl->data = tpl;
          ctpl->len = len;
          g_ptr_array_add (templates, ctpl);
        }
    }

  *out = g_steal_pointer (&templates);
  return TRUE;
}

static void
verify (FpDevice *dev)
{
  FpiDeviceCrosFp *self = FPI_DEVICE_CROSFP (dev);
  g_autoptr(GPtrArray) templates = NULL;
  g_autoptr(GError) error = NULL;

  if (!match_prepare_templates (dev, &templates, &error))
    {
      fpi_device_verify_complete (dev, g_steal_pointer (&error));
      return;
    }

  self->op_deadline = g_get_monotonic_time () + CROS_FP_MATCH_TIMEOUT_US;

  op_start (dev, g_steal_pointer (&templates));
}

static void
identify (FpDevice *dev)
{
  FpiDeviceCrosFp *self = FPI_DEVICE_CROSFP (dev);
  g_autoptr(GPtrArray) templates = NULL;
  g_autoptr(GError) error = NULL;

  if (!match_prepare_templates (dev, &templates, &error))
    {
      fpi_device_identify_complete (dev, g_steal_pointer (&error));
      return;
    }

  self->op_deadline = g_get_monotonic_time () + CROS_FP_MATCH_TIMEOUT_US;

  op_start (dev, g_steal_pointer (&templates));
}

/* ------------------------------------------------------------------ *
 *  Class init
 * ------------------------------------------------------------------ */

static const FpIdEntry id_table[] = {
  { .virtual_envvar = "FP_CROS_FP" },
  { .virtual_envvar = NULL }
};

static void
fpi_device_cros_fp_class_init (FpiDeviceCrosFpClass *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);

  dev_class->id = "cros_fp";
  dev_class->full_name = "ChromeOS Fingerprint Scanner";
  dev_class->type = FP_DEVICE_TYPE_VIRTUAL;
  dev_class->id_table = id_table;
  dev_class->nr_enroll_stages = 5;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->temp_hot_seconds = -1;

  dev_class->probe = dev_probe;
  dev_class->open = dev_open;
  dev_class->close = dev_close;
  dev_class->enroll = enroll;
  dev_class->verify = verify;
  dev_class->identify = identify;

  fpi_device_class_auto_initialize_features (dev_class);
}

static void
fpi_device_cros_fp_init (FpiDeviceCrosFp *self)
{
  self->fd = -1;
}
