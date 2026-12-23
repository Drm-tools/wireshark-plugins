/* packet-drm-rsci.c
 * Routines for Digital Radio Mondiale Multiplex Distribution Interface Protocol
 * Receiver Status and Control Interface (RSCI)
 * Copyright 2007, British Broadcasting Corporation
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ref:
 *      ETSI DRM RSCI (ETSI TS 102 349 V4.2.1, protocol revision 5.0)
 */

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/unit_strings.h>
#include <string.h>
#include <stdint.h>
#include "packet-drm-di.h"

/* Initialize the subtree pointers */
static int ett_rsci = -1;

static int proto_rsci = -1;

static int hf_di_rpro = -1;
static int hf_di_fmjd = -1;
static int hf_di_rdbv = -1;
static int hf_di_rsta = -1;
static int hf_di_rfre = -1;
static int hf_di_rdmo = -1;
static int hf_di_cfre = -1;
static int hf_di_cdmo = -1;
static int hf_di_cpro = -1;
static int hf_di_time = -1;
static int hf_di_rgps = -1;
static int hf_di_rgps_source = -1;
static int hf_di_rgps_sats = -1;
static int hf_di_rgps_lat = -1;
static int hf_di_rgps_long = -1;
static int hf_di_rgps_altitude = -1;
static int hf_di_rgps_speed = -1;
static int hf_di_rgps_heading = -1;
static int hf_di_rinf = -1;
static int hf_di_ract = -1;
static int hf_di_rbw_ = -1;
static int hf_di_rser = -1;
static int hf_di_rtty = -1;
static int hf_di_rafs = -1;
static int hf_di_reas = -1;
static int hf_di_rpil = -1;
static int hf_di_rpil_sn = -1;
static int hf_di_rpil_sr = -1;
static int hf_di_rwmf = -1;
static int hf_di_rwmm = -1;
static int hf_di_rmer = -1;
static int hf_di_rdop = -1;
static int hf_di_rdel = -1;
static int hf_di_rpsd = -1;
static int hf_di_rbp_errors = -1;
static int hf_di_rbp_bits = -1;
static int hf_di_cact = -1;
static int hf_di_cbws = -1;
static int hf_di_cbwg = -1;
static int hf_di_cser = -1;
static int hf_di_crec = -1;

static expert_field ei_rsci_bad_length = EI_INIT;

static const value_string gps_source_vals[] = {
	{ 0x0,	"Invalid" },
	{ 0x1,	"GPS Receiver" },
	{ 0x2,	"Differential GPS Receiver" },
	{ 0x3,	"Manual Entry" },
	{ 0xff,	"Not available" },
	{ 0,	NULL }
};

static const value_string rtty_vals[] = {
	{ 0,	"not available" },
	{ 1,	"no test content" },
	{ 2,	"synchronous PRBS" },
	{ 3,	"asynchronous PRBS" },
	{ 0,	NULL }
};

/* 16-bit fixed point: Byte1 integer part, Byte2 fraction in 1/256.
 * TS 102 349 makes Byte1 signed for dB values (rdbv, rmer, rwmf, rwmm,
 * cbws, cbwg) and unsigned for others (rbw_, rdop, rdel). */
static float
di_tvb_get_fixed(tvbuff_t *tvb, unsigned offset, bool is_signed)
{
  uint8_t hi = tvb_get_uint8(tvb, offset);
  uint8_t lo = tvb_get_uint8(tvb, offset + 1);
  float i = is_signed ? (float)(int8_t)hi : (float)hi;
  return i + ((float)lo) / 256.0f;
}

/* 24-bit fixed point: signed 16-bit integer part, 8-bit fraction */
static float
di_tvb_get_fixed24(tvbuff_t *tvb, unsigned offset)
{
  int16_t i = (int16_t)tvb_get_ntohs(tvb, offset);
  uint8_t lo = tvb_get_uint8(tvb, offset + 2);
  return ((float)i) + ((float)lo) / 256.0f;
}

static bool
check_length(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, unsigned want, const char *tag)
{
  unsigned bytes = tvb_captured_length(tvb);
  if (bytes == want)
    return true;
  proto_tree_add_expert_format(tree, pinfo, &ei_rsci_bad_length, tvb, 0, bytes,
      "%s is %u bytes long, expected %u", tag, bytes, want);
  return false;
}

/* A fixed point value of 2 bytes, or an empty "not available" item. */
static int
dissect_fixed_item(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int hf,
    const char *tag, bool is_signed)
{
  unsigned bytes = tvb_captured_length(tvb);

  if (bytes == 0) {
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "%s (not available)", tag);
  } else if (check_length(tvb, pinfo, tree, 2, tag)) {
    float v = di_tvb_get_fixed(tvb, 0, is_signed);
    proto_tree_add_float_format_value(tree, hf, tvb, 0, 2, v, "%f", v);
  }
  return tvb_captured_length(tvb);
}

static int
dissect_rpro(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  if (tvb_captured_length(tvb) > 0)
    proto_tree_add_item(tree, hf_di_rpro, tvb, 0, 1, ENC_ASCII);
  return tvb_captured_length(tvb);
}

/* MJD 32 bits (17 used), fraction of the day in 1/10 ms since UTC midnight */
static int
dissect_fmjd(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  unsigned bytes = tvb_captured_length(tvb);

  if (bytes == 0) {
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "fmjd (not available)");
  } else if (check_length(tvb, pinfo, tree, 8, "fmjd")) {
    uint32_t mjd = tvb_get_ntohl(tvb, 0);
    uint32_t frac_day = tvb_get_ntohl(tvb, 4);
    uint32_t y, m, d;
    uint32_t secs = frac_day / 10000;
    proto_item *ti;
    MjdToDate(mjd, &y, &m, &d);
    ti = proto_tree_add_item(tree, hf_di_fmjd, tvb, 0, 8, ENC_NA);
    proto_item_set_text(ti, "Date & Time (fmjd) %04u-%02u-%02u %02u:%02u:%02u.%04u UTC",
        y, m, d, secs / 3600, (secs / 60) % 60, secs % 60, frac_day % 10000);
  }
  return tvb_captured_length(tvb);
}

static int
dissect_time(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  proto_tree_add_item(tree, hf_di_time, tvb, 0, tvb_captured_length(tvb), ENC_ASCII);
  return tvb_captured_length(tvb);
}

/* Latitude or longitude: degrees int16, minutes uint8, 1/65536 minutes uint16.
 * TS 102 349 rgps: the value is DD + (M + mm/65536)/60 whatever the sign;
 * only DD is signed, so the minutes always add (its example: FFD1_04_3F92
 * is -47 deg + 4.24832' = 46 deg 55.75168' S). */
static double
rgps_degrees(tvbuff_t *tvb, unsigned offset, bool *available)
{
  int16_t deg = (int16_t)tvb_get_ntohs(tvb, offset);
  uint8_t min = tvb_get_uint8(tvb, offset + 2);
  uint16_t frac = tvb_get_ntohs(tvb, offset + 3);
  double minutes = ((double)min + ((double)frac) / 65536.0) / 60.0;

  *available = !(tvb_get_ntohs(tvb, offset) == 0xffff && min == 0xff && frac == 0xffff);
  return (double)deg + minutes;
}

/*
 * Position (15 bytes): source 1, satellites 1, latitude 5, longitude 5,
 *   altitude 3 (int16 metres + 1/256 m)
 * Time (3 bytes): hours, minutes, seconds (UTC)
 * Date (4 bytes): year 16 bits, month, day
 * Movement (4 bytes): speed 16 bits (1/10 m/s), heading 16 bits (degrees)
 * All-ones fields mean "not available".
 */
static int
dissect_rgps(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  unsigned offset = 0;
  unsigned bytes = tvb_captured_length(tvb);
  proto_tree *gps_tree;
  proto_item *ti;
  uint8_t nsats;
  uint16_t speed, heading;
  bool lat_ok, long_ok;
  double latitude, longitude;

  if (bytes == 0) {
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "rgps (not available)");
    return 0;
  }
  if (!check_length(tvb, pinfo, tree, 26, "rgps"))
    return bytes;

  ti = proto_tree_add_item(tree, hf_di_rgps, tvb, offset, bytes, ENC_NA);
  gps_tree = proto_item_add_subtree(ti, ett_rsci);

  proto_tree_add_item(gps_tree, hf_di_rgps_source, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;

  nsats = tvb_get_uint8(tvb, offset);
  if (nsats == 0xff)
    proto_tree_add_protocol_format(gps_tree, proto_rsci, tvb, offset, 1, "satellites: not available");
  else
    proto_tree_add_item(gps_tree, hf_di_rgps_sats, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;

  /* each is FFFF_FF_FFFF when not available, independently of the other */
  latitude = rgps_degrees(tvb, offset, &lat_ok);
  longitude = rgps_degrees(tvb, offset + 5, &long_ok);
  if (lat_ok)
    proto_tree_add_double_format_value(gps_tree, hf_di_rgps_lat, tvb, offset, 5, latitude,
        "%f", latitude);
  else
    proto_tree_add_protocol_format(gps_tree, proto_rsci, tvb, offset, 5, "latitude not available");
  if (long_ok)
    proto_tree_add_double_format_value(gps_tree, hf_di_rgps_long, tvb, offset + 5, 5, longitude,
        "%f", longitude);
  else
    proto_tree_add_protocol_format(gps_tree, proto_rsci, tvb, offset + 5, 5, "longitude not available");
  offset += 10;

  if (tvb_get_ntoh24(tvb, offset) == 0xffffff) {
    proto_tree_add_protocol_format(gps_tree, proto_rsci, tvb, offset, 3, "altitude not available");
  } else {
    float altitude = di_tvb_get_fixed24(tvb, offset);
    proto_tree_add_float_format_value(gps_tree, hf_di_rgps_altitude, tvb, offset, 3, altitude,
        "%.3f m", altitude);
  }
  offset += 3;

  if (tvb_get_ntoh24(tvb, offset) == 0xffffff) {
    proto_tree_add_protocol_format(gps_tree, proto_rsci, tvb, offset, 3, "time not available");
  } else {
    proto_tree_add_protocol_format(gps_tree, proto_rsci, tvb, offset, 3,
        "Time %02u:%02u:%02u UTC", tvb_get_uint8(tvb, offset),
        tvb_get_uint8(tvb, offset + 1), tvb_get_uint8(tvb, offset + 2));
  }
  offset += 3;

  if (tvb_get_ntohl(tvb, offset) == 0xffffffff) {
    proto_tree_add_protocol_format(gps_tree, proto_rsci, tvb, offset, 4, "date not available");
  } else {
    proto_tree_add_protocol_format(gps_tree, proto_rsci, tvb, offset, 4,
        "Date %04u-%02u-%02u", tvb_get_ntohs(tvb, offset),
        tvb_get_uint8(tvb, offset + 2), tvb_get_uint8(tvb, offset + 3));
  }
  offset += 4;

  speed = tvb_get_ntohs(tvb, offset);
  if (speed == 0xffff) {
    proto_tree_add_protocol_format(gps_tree, proto_rsci, tvb, offset, 2, "speed not available");
  } else {
    float s = ((float)speed) / 10.0f;
    proto_tree_add_float_format_value(gps_tree, hf_di_rgps_speed, tvb, offset, 2, s, "%.1f m/s", s);
  }
  offset += 2;

  heading = tvb_get_ntohs(tvb, offset);
  if (heading == 0xffff)
    proto_tree_add_protocol_format(gps_tree, proto_rsci, tvb, offset, 2, "heading not available");
  else
    proto_tree_add_item(gps_tree, hf_di_rgps_heading, tvb, offset, 2, ENC_BIG_ENDIAN);
  return tvb_captured_length(tvb);
}

static int
dissect_rdmo(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  unsigned bytes = tvb_captured_length(tvb);

  if (bytes > 0)
    proto_tree_add_item(tree, hf_di_rdmo, tvb, 0, bytes, ENC_ASCII);
  else
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "rdmo (not available)");
  return tvb_captured_length(tvb);
}

static int
dissect_rfre(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  if (tvb_captured_length(tvb) == 0)
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "rfre (not available)");
  else if (check_length(tvb, pinfo, tree, 4, "rfre"))
    proto_tree_add_item(tree, hf_di_rfre, tvb, 0, 4, ENC_BIG_ENDIAN);
  return tvb_captured_length(tvb);
}

/* n signal strength values of 2 bytes each (16n bits) */
static int
dissect_rdbv(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  unsigned bytes = tvb_captured_length(tvb);

  if (bytes > 0) {
    unsigned off;
    for (off = 0; off + 2 <= bytes; off += 2) {
      float db = di_tvb_get_fixed(tvb, off, true);
      proto_tree_add_float_format_value(tree, hf_di_rdbv, tvb, off, 2, db, "%f dBuV", db);
    }
    if (bytes % 2 != 0)
      proto_tree_add_expert_format(tree, pinfo, &ei_rsci_bad_length, tvb, bytes - 1, 1,
          "rdbv is %u bytes long, expected a multiple of 2", bytes);
  } else {
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "rdbv (not available)");
  }
  return tvb_captured_length(tvb);
}

static int
dissect_rinf(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  proto_tree_add_item(tree, hf_di_rinf, tvb, 0, tvb_captured_length(tvb), ENC_ASCII);
  return tvb_captured_length(tvb);
}

static int
dissect_ract(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  if (tvb_captured_length(tvb) > 0)
    proto_tree_add_item(tree, hf_di_ract, tvb, 0, 1, ENC_ASCII);
  else
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "ract (not available)");
  return tvb_captured_length(tvb);
}

static int
dissect_rsta(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  if (tvb_captured_length(tvb) == 0) {
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "rsta (not available)");
  } else if (check_length(tvb, pinfo, tree, 4, "rsta")) {
    proto_item *ti = proto_tree_add_item(tree, hf_di_rsta, tvb, 0, 4, ENC_NA);
    proto_item_set_text(ti, "status (0 = ok) sync:%u FAC:%u SDC:%u Audio:%u",
        tvb_get_uint8(tvb, 0), tvb_get_uint8(tvb, 1), tvb_get_uint8(tvb, 2),
        tvb_get_uint8(tvb, 3));
  }
  return tvb_captured_length(tvb);
}

static int
dissect_rbw_(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return dissect_fixed_item(tvb, pinfo, tree, hf_di_rbw_, "rbw_", false);
}

static int
dissect_rser(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  if (tvb_captured_length(tvb) > 0) {
    proto_item *ti = proto_tree_add_item(tree, hf_di_rser, tvb, 0, 1, ENC_BIG_ENDIAN);
    if ((int8_t)tvb_get_uint8(tvb, 0) < 0)
      proto_item_append_text(ti, " (none)");
  } else {
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "rser (not available)");
  }
  return tvb_captured_length(tvb);
}

static int
dissect_rtty(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  if (tvb_captured_length(tvb) == 0) {
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "rtty (not available)");
  } else if (check_length(tvb, pinfo, tree, 4, "rtty")) {
    proto_item *ti = proto_tree_add_item(tree, hf_di_rtty, tvb, 0, 4, ENC_NA);
    proto_item_set_text(ti, "test type: str0:%s str1:%s str2:%s str3:%s",
        val_to_str_const(tvb_get_uint8(tvb, 0), rtty_vals, "reserved"),
        val_to_str_const(tvb_get_uint8(tvb, 1), rtty_vals, "reserved"),
        val_to_str_const(tvb_get_uint8(tvb, 2), rtty_vals, "reserved"),
        val_to_str_const(tvb_get_uint8(tvb, 3), rtty_vals, "reserved"));
  }
  return tvb_captured_length(tvb);
}

/* number of audio units (plus 17 when the number is partly unknown),
 * then 40 error flags, MSb first, 1 = corrupted */
static int
dissect_rafs(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  if (tvb_captured_length(tvb) == 0) {
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "rafs (not available)");
  } else if (check_length(tvb, pinfo, tree, 6, "rafs")) {
    unsigned i, units = tvb_get_uint8(tvb, 0);
    bool partly_unknown = units >= 17;
    uint64_t flags = ((uint64_t)tvb_get_ntohl(tvb, 1) << 8) | tvb_get_uint8(tvb, 5);
    proto_item *ti = proto_tree_add_item(tree, hf_di_rafs, tvb, 0, 6, ENC_NA);

    if (partly_unknown)
      units -= 17;
    if (units > 40)
      units = 40;
    proto_item_set_text(ti, "audio units%s: ", partly_unknown ? " (number partly unknown)" : "");
    for (i = 0; i < units; i++)
      proto_item_append_text(ti, "%c", (flags & (UINT64_C(1) << (39 - i))) ? '1' : '0');
  }
  return tvb_captured_length(tvb);
}

static int
dissect_reas(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  if (tvb_captured_length(tvb) > 0)
    proto_tree_add_item(tree, hf_di_reas, tvb, 0, -1, ENC_NA);
  else
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "reas (not available)");
  return tvb_captured_length(tvb);
}

/*
 * Header: SN (symbols per frame) 8 bits, SR (pilot pattern repeat) 8 bits,
 *         rfu 16 bits.
 * Then per symbol: PN (pilots) 8 bits, PO (offset) 8 bits,
 *         BE (block exponent, signed) 16 bits,
 *         PN pairs of I and Q, signed 16 bits each.
 * Pilot = (I + jQ) / 32768 * 2^BE
 */
static int
dissect_rpil(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  unsigned offset = 0;
  unsigned bytes = tvb_captured_length(tvb);

  if (bytes > 0) {
    proto_tree *pil_tree;
    proto_item *ti;
    ti = proto_tree_add_item(tree, hf_di_rpil, tvb, offset, bytes, ENC_NA);
    proto_item_set_text(ti, "Gain Reference Pilots");
    pil_tree = proto_item_add_subtree(ti, ett_rsci);
    proto_tree_add_item(pil_tree, hf_di_rpil_sn, tvb, offset, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(pil_tree, hf_di_rpil_sr, tvb, offset + 1, 1, ENC_BIG_ENDIAN);
    offset += 4;
    while (offset < bytes) {
      unsigned j;
      uint8_t pn = tvb_get_uint8(tvb, offset);
      uint8_t po = tvb_get_uint8(tvb, offset + 1);
      int16_t be = (int16_t)tvb_get_ntohs(tvb, offset + 2);
      proto_tree *p_tree = proto_tree_add_subtree_format(pil_tree, tvb, offset, 4 + 4 * pn,
          ett_rsci, NULL, "Pilots %u offset %u block exponent %d", pn, po, be);
      offset += 4;
      for (j = 0; j < pn; j++) {
        int16_t i = (int16_t)tvb_get_ntohs(tvb, offset);
        int16_t q = (int16_t)tvb_get_ntohs(tvb, offset + 2);
        proto_tree_add_protocol_format(p_tree, proto_rsci, tvb, offset, 4,
            "I %d Q %d", i, q);
        offset += 4;
      }
    }
  } else {
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, offset, bytes, "rpil (not available)");
  }
  return tvb_captured_length(tvb);
}

static int
dissect_rwmf(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return dissect_fixed_item(tvb, pinfo, tree, hf_di_rwmf, "rwmf", true);
}

static int
dissect_rwmm(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return dissect_fixed_item(tvb, pinfo, tree, hf_di_rwmm, "rwmm", true);
}

static int
dissect_rmer(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return dissect_fixed_item(tvb, pinfo, tree, hf_di_rmer, "rmer", true);
}

/* No. errors 16 bits, no. bits 16 bits */
static void
dissect_rbp(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, char stream)
{
  char tag[5] = { 'r', 'b', 'p', stream, '\0' };

  if (tvb_captured_length(tvb) == 0) {
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "%s (not available)", tag);
  } else if (check_length(tvb, pinfo, tree, 4, tag)) {
    uint16_t errs = tvb_get_ntohs(tvb, 0);
    uint16_t bits = tvb_get_ntohs(tvb, 2);
    proto_tree *t = proto_tree_add_subtree_format(tree, tvb, 0, 4, ett_rsci, NULL,
        "str%c BER %f (%u/%u)", stream, bits ? ((double)errs) / ((double)bits) : 0.0,
        errs, bits);
    proto_tree_add_item(t, hf_di_rbp_errors, tvb, 0, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(t, hf_di_rbp_bits, tvb, 2, 2, ENC_BIG_ENDIAN);
  }
}

static int
dissect_rbp0(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  dissect_rbp(tvb, pinfo, tree, '0');
  return tvb_captured_length(tvb);
}

static int
dissect_rbp1(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  dissect_rbp(tvb, pinfo, tree, '1');
  return tvb_captured_length(tvb);
}

static int
dissect_rbp2(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  dissect_rbp(tvb, pinfo, tree, '2');
  return tvb_captured_length(tvb);
}

static int
dissect_rbp3(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  dissect_rbp(tvb, pinfo, tree, '3');
  return tvb_captured_length(tvb);
}

/* n groups of: percentage 8 bits, window length 16 bits unsigned fixed point
 * (ms for modes A-D, us for mode E) */
static int
dissect_rdel(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  unsigned bytes = tvb_captured_length(tvb);

  if (bytes > 0) {
    unsigned i;
    proto_item *ti = proto_tree_add_item(tree, hf_di_rdel, tvb, 0, bytes, ENC_NA);
    proto_item_set_text(ti, "Delay: ");
    for (i = 0; i + 3 <= bytes; i += 3) {
      uint8_t percent = tvb_get_uint8(tvb, i);
      float dw = di_tvb_get_fixed(tvb, i + 1, false);
      proto_item_append_text(ti, "%u%% %f ", percent, dw);
    }
  } else {
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "rdel (not available)");
  }
  return tvb_captured_length(tvb);
}

static int
dissect_rdop(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return dissect_fixed_item(tvb, pinfo, tree, hf_di_rdop, "rdop", false);
}

/* one byte per value: -(value / 2) dB, 0xff = not calculated */
static int
dissect_rpsd(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  unsigned bytes = tvb_captured_length(tvb);

  if (bytes > 0) {
    proto_item *ti = proto_tree_add_item(tree, hf_di_rpsd, tvb, 0, bytes, ENC_NA);
    proto_tree *p_tree = proto_item_add_subtree(ti, ett_rsci);
    unsigned i;
    proto_item_set_text(ti, "Power Spectral Density");
    for (i = 0; i < bytes; i++) {
      uint8_t n = tvb_get_uint8(tvb, i);
      if (n == 0xff)
        proto_tree_add_protocol_format(p_tree, proto_rsci, tvb, i, 1, "not calculated");
      else
        proto_tree_add_protocol_format(p_tree, proto_rsci, tvb, i, 1,
            "%5.1f dB", 0.0 - ((double)n) / 2.0);
    }
  } else {
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "rpsd (not available)");
  }
  return tvb_captured_length(tvb);
}

static int
dissect_cact(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  proto_tree_add_item(tree, hf_di_cact, tvb, 0, tvb_captured_length(tvb), ENC_ASCII);
  return tvb_captured_length(tvb);
}

static int
dissect_cfre(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  if (check_length(tvb, pinfo, tree, 4, "cfre"))
    proto_tree_add_item(tree, hf_di_cfre, tvb, 0, 4, ENC_BIG_ENDIAN);
  return tvb_captured_length(tvb);
}

static int
dissect_cdmo(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  unsigned bytes = tvb_captured_length(tvb);

  if (bytes > 0)
    proto_tree_add_item(tree, hf_di_cdmo, tvb, 0, bytes, ENC_ASCII);
  else
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "cdmo");
  return tvb_captured_length(tvb);
}

/* only the first character counts */
static int
dissect_cpro(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  if (tvb_captured_length(tvb) > 0)
    proto_tree_add_item(tree, hf_di_cpro, tvb, 0, 1, ENC_ASCII);
  return tvb_captured_length(tvb);
}

static int
dissect_cbws(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return dissect_fixed_item(tvb, pinfo, tree, hf_di_cbws, "cbws", true);
}

static int
dissect_cbwg(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  return dissect_fixed_item(tvb, pinfo, tree, hf_di_cbwg, "cbwg", true);
}

static int
dissect_cser(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  if (check_length(tvb, pinfo, tree, 1, "cser"))
    proto_tree_add_item(tree, hf_di_cser, tvb, 0, 1, ENC_BIG_ENDIAN);
  return tvb_captured_length(tvb);
}

static int
dissect_crec(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  unsigned bytes = tvb_captured_length(tvb);

  if (bytes > 0)
    proto_tree_add_item(tree, hf_di_crec, tvb, 0, bytes, ENC_ASCII);
  else
    proto_tree_add_protocol_format(tree, proto_rsci, tvb, 0, 0, "crec");
  return tvb_captured_length(tvb);
}

void
register_rsci_dissectors(int proto)
{
  dissector_add_string("drm-di.tag", "rpro", create_dissector_handle(dissect_rpro, proto));
  dissector_add_string("drm-di.tag", "fmjd", create_dissector_handle(dissect_fmjd, proto));
  dissector_add_string("drm-di.tag", "time", create_dissector_handle(dissect_time, proto));
  dissector_add_string("drm-di.tag", "rgps", create_dissector_handle(dissect_rgps, proto));
  dissector_add_string("drm-di.tag", "rdmo", create_dissector_handle(dissect_rdmo, proto));
  dissector_add_string("drm-di.tag", "rfre", create_dissector_handle(dissect_rfre, proto));
  dissector_add_string("drm-di.tag", "rdbv", create_dissector_handle(dissect_rdbv, proto));
  dissector_add_string("drm-di.tag", "rinf", create_dissector_handle(dissect_rinf, proto));
  dissector_add_string("drm-di.tag", "ract", create_dissector_handle(dissect_ract, proto));
  dissector_add_string("drm-di.tag", "rsta", create_dissector_handle(dissect_rsta, proto));
  dissector_add_string("drm-di.tag", "rbw_", create_dissector_handle(dissect_rbw_, proto));
  dissector_add_string("drm-di.tag", "rser", create_dissector_handle(dissect_rser, proto));
  dissector_add_string("drm-di.tag", "rtty", create_dissector_handle(dissect_rtty, proto));
  dissector_add_string("drm-di.tag", "rafs", create_dissector_handle(dissect_rafs, proto));
  dissector_add_string("drm-di.tag", "reas", create_dissector_handle(dissect_reas, proto));
  dissector_add_string("drm-di.tag", "rpil", create_dissector_handle(dissect_rpil, proto));
  dissector_add_string("drm-di.tag", "rwmf", create_dissector_handle(dissect_rwmf, proto));
  dissector_add_string("drm-di.tag", "rwmm", create_dissector_handle(dissect_rwmm, proto));
  dissector_add_string("drm-di.tag", "rmer", create_dissector_handle(dissect_rmer, proto));
  dissector_add_string("drm-di.tag", "rbp0", create_dissector_handle(dissect_rbp0, proto));
  dissector_add_string("drm-di.tag", "rbp1", create_dissector_handle(dissect_rbp1, proto));
  dissector_add_string("drm-di.tag", "rbp2", create_dissector_handle(dissect_rbp2, proto));
  dissector_add_string("drm-di.tag", "rbp3", create_dissector_handle(dissect_rbp3, proto));
  dissector_add_string("drm-di.tag", "rdel", create_dissector_handle(dissect_rdel, proto));
  dissector_add_string("drm-di.tag", "rdop", create_dissector_handle(dissect_rdop, proto));
  dissector_add_string("drm-di.tag", "rpsd", create_dissector_handle(dissect_rpsd, proto));
  dissector_add_string("drm-di.tag", "cact", create_dissector_handle(dissect_cact, proto));
  dissector_add_string("drm-di.tag", "cfre", create_dissector_handle(dissect_cfre, proto));
  dissector_add_string("drm-di.tag", "cdmo", create_dissector_handle(dissect_cdmo, proto));
  dissector_add_string("drm-di.tag", "cpro", create_dissector_handle(dissect_cpro, proto));
  dissector_add_string("drm-di.tag", "cbws", create_dissector_handle(dissect_cbws, proto));
  dissector_add_string("drm-di.tag", "cbwg", create_dissector_handle(dissect_cbwg, proto));
  dissector_add_string("drm-di.tag", "cser", create_dissector_handle(dissect_cser, proto));
  dissector_add_string("drm-di.tag", "crec", create_dissector_handle(dissect_crec, proto));
}

void
proto_register_drm_rsci(int proto)
{
  static hf_register_info hf[] = {
    {&hf_di_rpro,
     {"RSCI profile", "drm-di.rpro",
      FT_STRING, BASE_NONE, NULL, 0,
      "profile", HFILL}
     },
    {&hf_di_fmjd,
     {"Frac MJD", "drm-di.fmjd",
      FT_BYTES, BASE_NONE, NULL, 0,
      "Fractional MJD", HFILL}
     },
    {&hf_di_time,
     {"time", "drm-di.time",
      FT_STRING, BASE_NONE, NULL, 0,
      "time", HFILL}
     },
    {&hf_di_rgps,
     {"GPS data", "drm-di.rgps",
      FT_BYTES, BASE_NONE, NULL, 0,
      "GPS Data", HFILL}
     },
    {&hf_di_rgps_source,
     {"GPS Source", "drm-di.rgps.source",
      FT_UINT8, BASE_DEC, VALS(gps_source_vals), 0,
      "GPS Source", HFILL}
     },
    {&hf_di_rgps_sats,
     {"Satellites", "drm-di.rgps.sats",
      FT_UINT8, BASE_DEC, NULL, 0,
      "Satellites visible", HFILL}
     },
    {&hf_di_rgps_lat,
     {"Latitude", "drm-di.rgps.lat",
      FT_DOUBLE, BASE_NONE, NULL, 0,
      "Latitude (degrees)", HFILL}
     },
    {&hf_di_rgps_long,
     {"Longitude", "drm-di.rgps.long",
      FT_DOUBLE, BASE_NONE, NULL, 0,
      "Longitude (degrees)", HFILL}
     },
    {&hf_di_rgps_altitude,
     {"altitude", "drm-di.rgps.altitude",
      FT_FLOAT, BASE_NONE, NULL, 0,
      "altitude (m)", HFILL}
     },
    {&hf_di_rgps_speed,
     {"speed", "drm-di.rgps.speed",
      FT_FLOAT, BASE_NONE, NULL, 0,
      "speed (m/s)", HFILL}
     },
    {&hf_di_rgps_heading,
     {"heading", "drm-di.rgps.heading",
      FT_UINT16, BASE_DEC, NULL, 0,
      "heading (deg)", HFILL}
     },
    {&hf_di_rdbv,
     {"signal strength", "drm-di.rdbv",
      FT_FLOAT, BASE_NONE, NULL, 0,
      "signal strength (dBuV)", HFILL}
     },
    {&hf_di_rinf,
     {"info", "drm-di.rinf",
      FT_STRING, BASE_NONE, NULL, 0,
      "Rx info", HFILL}
     },
    {&hf_di_ract,
     {"Rx Active Status", "drm-di.ract",
      FT_STRING, BASE_NONE, NULL, 0,
      "on/off status", HFILL}
     },
    {&hf_di_rsta,
     {"Rx Sync Status", "drm-di.rsta",
      FT_BYTES, BASE_NONE, NULL, 0,
      "Rx sync status", HFILL}
     },
    {&hf_di_rbw_,
     {"B/W", "drm-di.rbw_",
      FT_FLOAT, BASE_NONE, NULL, 0,
      "IF bandwidth (kHz)", HFILL}
     },
    {&hf_di_rser,
     {"selected service", "drm-di.rser",
      FT_INT8, BASE_DEC, NULL, 0,
      "selected service (short id, -1 = none)", HFILL}
     },
    {&hf_di_rtty,
     {"received test type", "drm-di.rtty",
      FT_BYTES, BASE_NONE, NULL, 0,
      "received test type", HFILL}
     },
    {&hf_di_rafs,
     {"audio status", "drm-di.rafs",
      FT_BYTES, BASE_NONE, NULL, 0,
      "audio status", HFILL}
     },
    {&hf_di_reas,
     {"extended audio status", "drm-di.reas",
      FT_BYTES, BASE_NONE, NULL, 0,
      "extended audio status", HFILL}
     },
    {&hf_di_rpil,
     {"pilots", "drm-di.rpil",
      FT_BYTES, BASE_NONE, NULL, 0,
      "pilots", HFILL}
     },
    {&hf_di_rpil_sn,
     {"symbols per frame", "drm-di.rpil.sn",
      FT_UINT8, BASE_DEC, NULL, 0,
      "symbols per frame", HFILL}
     },
    {&hf_di_rpil_sr,
     {"pilot pattern symbol repeat", "drm-di.rpil.sr",
      FT_UINT8, BASE_DEC, NULL, 0,
      "amount of symbols until the pilot pattern repeats", HFILL}
     },
    {&hf_di_rdmo,
     {"mode", "drm-di.rdmo",
      FT_STRING, BASE_NONE, NULL, 0,
      "current mode", HFILL}
     },
    {&hf_di_rfre,
     {"tuned frequency", "drm-di.rfre",
      FT_UINT32, BASE_DEC|BASE_UNIT_STRING, UNS(&units_hz), 0,
      "current frequency in Hz", HFILL}
     },
    {&hf_di_rmer,
     {"MER", "drm-di.rmer",
      FT_FLOAT, BASE_NONE, NULL, 0,
      "Modulation Error Ratio (dB)", HFILL}
     },
    {&hf_di_rwmm,
     {"Weighted MER (MSC)", "drm-di.rwmm",
      FT_FLOAT, BASE_NONE, NULL, 0,
      "Weighted MER based on MSC (dB)", HFILL}
     },
    {&hf_di_rwmf,
     {"Weighted MER (FAC)", "drm-di.rwmf",
      FT_FLOAT, BASE_NONE, NULL, 0,
      "Weighted MER based on FAC (dB)", HFILL}
     },
    {&hf_di_rdop,
     {"doppler", "drm-di.rdop",
      FT_FLOAT, BASE_NONE, NULL, 0,
      "Doppler (Hz)", HFILL}
     },
    {&hf_di_rdel,
     {"delay", "drm-di.rdel",
      FT_BYTES, BASE_NONE, NULL, 0,
      "Delay windows", HFILL}
     },
    {&hf_di_rpsd,
     {"PSD", "drm-di.rpsd",
      FT_BYTES, BASE_NONE, NULL, 0,
      "Power Spectral Density", HFILL}
     },
    {&hf_di_rbp_errors,
     {"bit errors", "drm-di.rbp.errors",
      FT_UINT16, BASE_DEC, NULL, 0,
      "number of erroneous bits", HFILL}
     },
    {&hf_di_rbp_bits,
     {"bits", "drm-di.rbp.bits",
      FT_UINT16, BASE_DEC, NULL, 0,
      "number of bits received", HFILL}
     },
    {&hf_di_cfre,
     {"set frequency to", "drm-di.cfre",
      FT_UINT32, BASE_DEC|BASE_UNIT_STRING, UNS(&units_hz), 0,
      "required frequency in Hz", HFILL}
     },
    {&hf_di_cdmo,
     {"mode command", "drm-di.cdmo",
      FT_STRING, BASE_NONE, NULL, 0,
      "required mode", HFILL}
     },
    {&hf_di_cpro,
     {"profile command", "drm-di.cpro",
      FT_STRING, BASE_NONE, NULL, 0,
      "required RSCI profile", HFILL}
     },
    {&hf_di_cact,
     {"on/off command", "drm-di.cact",
      FT_STRING, BASE_NONE, NULL, 0,
      "required on/off state", HFILL}
     },
    {&hf_di_cbws,
     {"bandwidth command (smaller or equal)", "drm-di.cbws",
      FT_FLOAT, BASE_NONE, NULL, 0,
      "IF filter bandwidth (kHz): the widest available that is not wider", HFILL}
     },
    {&hf_di_cbwg,
     {"bandwidth command (greater or equal)", "drm-di.cbwg",
      FT_FLOAT, BASE_NONE, NULL, 0,
      "IF filter bandwidth (kHz): the narrowest available that is not narrower", HFILL}
     },
    {&hf_di_cser,
     {"required service", "drm-di.cser",
      FT_INT8, BASE_DEC, NULL, 0,
      "service command (short id)", HFILL}
     },
    {&hf_di_crec,
     {"RSCI record command", "drm-di.crec",
      FT_STRING, BASE_NONE, NULL, 0,
      "required recording state", HFILL}
     }
  };

  static ei_register_info ei[] = {
    { &ei_rsci_bad_length,
      { "drm-di.rsci.bad_length", PI_MALFORMED, PI_ERROR,
        "RSCI tag item has the wrong length", EXPFILL }}
  };

  /* Setup protocol subtree array */
  static int *ett[] = {
    &ett_rsci
  };
  expert_module_t *expert_rsci;

  proto_rsci = proto;

  proto_register_field_array(proto, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));
  expert_rsci = expert_register_protocol(proto);
  expert_register_field_array(expert_rsci, ei, array_length(ei));
}
