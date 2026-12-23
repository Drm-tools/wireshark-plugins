/* packet-drm-sdc.c
 * Routines for Digital Radio Mondiale Multiplex Distribution Interface Protocol
 * Service Data Channel (SDC) Elements
 * Copyright 2007, British Broadcasting Corporation
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ref: ETSI ES 201 980 clause 6.4 (SDC)
 *
 * Every data entity dissector below is handed a tvb that starts at the byte
 * holding the 4-bit entity type: its low nibble is the first 4 bits of the
 * entity body, followed by "length" whole bytes. The version flag of the
 * entity header, and whether the entity may change the multiplex state,
 * come in as data (a const sdc_entity_ctx_t *, or NULL).
 */

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/tfs.h>
#include <epan/exceptions.h>
#include <epan/show_exception.h>
#include <string.h>
#include "packet-drm-di.h"
#include "drm-data.h"
#include "crcdrm.h"

static dissector_table_t sdc_dissector_table;

int proto_drm_sdc = -1;
static dissector_handle_t sdc_handle;
static dissector_handle_t sdci_handle;
static int hf_sdc_afs_index = -1;
static int hf_sdc_type = -1;
static int hf_sdc_crc = -1;
static int hf_sdc_crc_ok = -1;
static int hf_sdc_padding = -1;
static int hf_sdc_short_id = -1;
static int hf_sdc_stream_id = -1;
static int hf_sdc_audio_coding = -1;
static int hf_sdc_sbr_flag = -1;
static int hf_sdc_audio_mode = -1;
static int hf_sdc_audio_sample_rate = -1;
static int hf_sdc_text_flag = -1;
static int hf_sdc_enhancement_flag = -1;
static int hf_sdc_coder_field = -1;
static int hf_sdc_codec_config = -1;
static int hf_sdc_mps_mode = -1;
static int hf_sdc_label = -1;
static int hf_sdc_prot_a = -1;
static int hf_sdc_prot_b = -1;
static int hf_sdc_data_len_a = -1;
static int hf_sdc_data_len_b = -1;
static int hf_sdc_packet_flag = -1;
static int hf_sdc_app_data = -1;
static int hf_sdc_data_unit_indicator = -1;
static int hf_sdc_packet_id = -1;
static int hf_sdc_data_enhancement_flag = -1;
static int hf_sdc_application_domain = -1;
static int hf_sdc_packet_length = -1;
static int hf_sdc_audio_ca_flag = -1;
static int hf_sdc_data_ca_flag = -1;
static int hf_sdc_ca_data = -1;
static int hf_sdc_region_id = -1;
static int hf_sdc_latitude = -1;
static int hf_sdc_longitude = -1;
static int hf_sdc_latx = -1;
static int hf_sdc_longx = -1;
static int hf_sdc_zone = -1;
static int hf_sdc_ann_sup = -1;
static int hf_sdc_ann_sw = -1;
static int hf_sdc_mjd = -1;
static int hf_sdc_hour = -1;
static int hf_sdc_minute = -1;
static int hf_sdc_lto_sense = -1;
static int hf_sdc_lto = -1;
static int hf_sdc_next_layer = -1;
static int hf_sdc_next_robm = -1;
static int hf_sdc_next_rm_flag = -1;
static int hf_sdc_next_so = -1;
static int hf_sdc_next_depth = -1;
static int hf_sdc_next_msc_mode = -1;
static int hf_sdc_next_sdc_mode = -1;
static int hf_sdc_next_nservices = -1;
static int hf_sdc_fec_r = -1;
static int hf_sdc_fec_c = -1;

static expert_field ei_sdc_bad_crc = EI_INIT;
static expert_field ei_sdc_bad_entity = EI_INIT;
static expert_field ei_sdc_too_short = EI_INIT;

/* Initialize the subtree pointers */
static int ett_sdc = -1;
static int ett_sdci = -1;
static int ett_type0 = -1;
static int ett_type2 = -1;
static int ett_type3 = -1;
static int ett_type5 = -1;
static int ett_type6 = -1;
static int ett_type7 = -1;
static int ett_type8 = -1;
static int ett_type9 = -1;
static int ett_type10 = -1;
static int ett_type11 = -1;
static int ett_type14 = -1;

static const value_string audio_coding_vals[] = {
	{ 0,	"AAC" },
	{ 1,	"CELP (no longer defined)" },
	{ 2,	"HVXC (no longer defined)" },
	{ 3,	"xHE-AAC" },
	{ 0,	NULL }
};

/* AAC (ES 201 980 V4; 000 and 010 were for CELP/HVXC and are reserved) */
static const value_string sample_rate_vals[] = {
	{ 1,	"12 kHz" },
	{ 3,	"24 kHz" },
	{ 5,	"48 kHz" },
	{ 0,	NULL }
};

static const value_string xhe_sample_rate_vals[] = {
	{ 0,	"9.6 kHz" },
	{ 1,	"12 kHz" },
	{ 2,	"16 kHz" },
	{ 3,	"19.2 kHz" },
	{ 4,	"24 kHz" },
	{ 5,	"32 kHz" },
	{ 6,	"38.4 kHz" },
	{ 7,	"48 kHz" },
	{ 0,	NULL }
};

static const value_string audio_mode_vals[] = {
	{ 0,	"mono" },
	{ 1,	"parametric stereo" },
	{ 2,	"stereo" },
	{ 0,	NULL }
};

/* xHE-AAC has no parametric stereo mode */
static const value_string xhe_audio_mode_vals[] = {
	{ 0,	"mono" },
	{ 2,	"stereo" },
	{ 0,	NULL }
};

/* MPEG Surround mode, the first 3 bits of the coder field */
static const value_string mps_mode_vals[] = {
	{ 0,	"no MPS information" },
	{ 2,	"MPS with 5.1 output channels" },
	{ 3,	"MPS with 7.1 output channels" },
	{ 7,	"other (from the MPS data stream)" },
	{ 0,	NULL }
};

/* Overall MSC code rate per protection level (ES 201 980 clause 7), by
 * RM flag and MSC mode; NULL where the level is not defined. */
static const char *
msc_code_rate(const drm_data_t *d, unsigned level)
{
  static const char *qam64[4]   = { "0.5", "0.6", "0.71", "0.78" };
  static const char *qam16[4]   = { "0.5", "0.62", NULL, NULL };
  static const char *e_qam16[4] = { "0.33", "0.41", "0.5", "0.62" };
  static const char *e_qam4[4]  = { "0.25", "0.33", "0.4", "0.5" };

  if (d == NULL || !d->fac_seen || level > 3)
    return NULL;
  switch (d->msc_mode) {
    case 0:
      return d->rm_flag ? e_qam16[level] : qam64[level];
    case 3:
      return d->rm_flag ? e_qam4[level] : qam16[level];
    default:
      return NULL;
  }
}

static const value_string robm_vals[] = {
	{ 0,	"Mode A" },
	{ 1,	"Mode B" },
	{ 2,	"Mode C" },
	{ 3,	"Mode D" },
	{ 0,	NULL }
};

static const value_string system_id_vals[] = {
	{ 0,	"DRM" },
	{ 1,	"AM" },
	{ 2,	"AM" },
	{ 3,	"FM RDS" },
	{ 4,	"FM RDS" },
	{ 5,	"FM" },
	{ 6,	"FM RDS" },
	{ 7,	"FM RDS" },
	{ 8,	"FM" },
	{ 9,	"DAB" },
	{10,	"DAB" },
	{11,	"DAB" },
	{ 0,	NULL }
};

static const value_string app_domain_vals[] = {
	{ 0,	"DRM" },
	{ 1,	"DAB" },
	{ 2,	"reserved for future definition" },
	{ 3,	"reserved for future definition" },
	{ 4,	"reserved for future definition" },
	{ 5,	"reserved for future definition" },
	{ 6,	"reserved for future definition" },
	{ 7,	"reserved for future definition" },
	{ 0,	NULL }
};

static const true_false_string tfs_lto_sense = { "negative", "positive" };

void MjdToDate(uint32_t Mjd, uint32_t *Year, uint32_t *Month, uint32_t *Day)
{
    uint32_t J, C, Y, M;

    J = Mjd + 2400001 + 68569;
    C = 4 * J / 146097;
    J = J - (146097 * C + 3) / 4;
    Y = 4000 * (J + 1) / 1461001;
    J = J - 1461 * Y / 4 + 31;
    M = 80 * J / 2447;
    *Day = J - 2447 * M / 80;
    J = M / 11;
    *Month = M + 2 - (12 * J);
    *Year = 100 * (C - 49) + Y + J;
}

typedef struct {
  uint8_t version;     /* entity header version flag: 1 = next configuration */
  bool update_state;   /* the SDC block's CRC is good */
} sdc_entity_ctx_t;

static unsigned
entity_version(void *data)
{
  return data ? ((const sdc_entity_ctx_t *)data)->version : 0;
}

/* The multiplex state an entity describing this configuration may write
 * to, or NULL: entities for the next configuration, entities from an SDC
 * block with a bad CRC, and the RSCI sdci item leave the state alone. */
static drm_data_t *
entity_state(packet_info *pinfo, void *data)
{
  const sdc_entity_ctx_t *ctx = (const sdc_entity_ctx_t *)data;

  if (ctx == NULL || !ctx->update_state || ctx->version != 0)
    return NULL;
  return get_drm_data(pinfo);
}

static const char *
config_text(void *data)
{
  return entity_version(data) ? "the next" : "this";
}

void
proto_register_drm_sdc(int proto _U_)
{
  /* Fields given a whole byte or word with a bitmask are added with the raw
   * value: proto_tree_add_uint() and friends apply the mask themselves. */
  static hf_register_info hf[] = {
    {&hf_sdc_afs_index,
     {"AFS Index", "drm-sdc.afs_index",
      FT_UINT8, BASE_DEC, NULL, 0x0f,
      "Pointer to the next identical SDC block", HFILL}
     },
    {&hf_sdc_type,
     {"Type", "drm-sdc.type",
      FT_UINT8, BASE_DEC, NULL, 0xf0,
      "Element Type", HFILL}
     },
    {&hf_sdc_crc,
     {"CRC", "drm-sdc.crc",
      FT_UINT16, BASE_HEX, NULL, 0,
      "CRC", HFILL}
     },
    {&hf_sdc_crc_ok,
     {"CRC OK", "drm-sdc.crc_ok",
      FT_BOOLEAN, BASE_NONE, NULL, 0,
      "CRC OK", HFILL}
     },
    {&hf_sdc_padding,
     {"Padding", "drm-sdc.padding",
      FT_BYTES, BASE_NONE, NULL, 0,
      "Padding", HFILL}
     },
    {&hf_sdc_short_id,
     {"short id", "drm-sdc.short_id",
      FT_UINT8, BASE_DEC, NULL, 0x0c,
      "short id", HFILL}
     },
    {&hf_sdc_stream_id,
     {"stream id", "drm-sdc.stream_id",
      FT_UINT8, BASE_DEC, NULL, 0x03,
      "stream id", HFILL}
     },
    {&hf_sdc_audio_coding,
     {"audio coding", "drm-sdc.audio_coding",
      FT_UINT8, BASE_DEC, VALS(audio_coding_vals), 0xc0,
      "audio coding", HFILL}
     },
    {&hf_sdc_sbr_flag,
     {"SBR", "drm-sdc.sbr_flag",
      FT_BOOLEAN, 8, NULL, 0x20,
      "SBR", HFILL}
     },
    {&hf_sdc_audio_mode,
     {"audio mode", "drm-sdc.audio_mode",
      FT_UINT8, BASE_DEC, NULL, 0x18,
      "audio mode", HFILL}
     },
    {&hf_sdc_audio_sample_rate,
     {"audio sample rate", "drm-sdc.audio_sample_rate",
      FT_UINT8, BASE_DEC, NULL, 0x07,
      "audio sample rate", HFILL}
     },
    {&hf_sdc_text_flag,
     {"Text Messages", "drm-sdc.text_flag",
      FT_BOOLEAN, 8, NULL, 0x80,
      "Text Messages", HFILL}
     },
    {&hf_sdc_enhancement_flag,
     {"enhancement flag", "drm-sdc.enhancement_flag",
      FT_BOOLEAN, 8, NULL, 0x40,
      "enhancement flag", HFILL}
     },
    {&hf_sdc_coder_field,
     {"coder field", "drm-sdc.coder_field",
      FT_UINT8, BASE_HEX, NULL, 0x3e,
      "coder field", HFILL}
     },
    {&hf_sdc_mps_mode,
     {"MPEG Surround mode", "drm-sdc.mps_mode",
      FT_UINT8, BASE_DEC, VALS(mps_mode_vals), 0x38,
      "MPEG Surround mode (first 3 bits of the coder field)", HFILL}
     },
    {&hf_sdc_codec_config,
     {"codec specific config", "drm-sdc.codec_config",
      FT_BYTES, BASE_NONE, NULL, 0,
      "codec specific configuration", HFILL}
     },
    {&hf_sdc_label,
     {"Type 1: Label", "drm-sdc.label",
      FT_STRING, BASE_NONE, NULL, 0,
      "Label", HFILL}
     },
    {&hf_sdc_prot_a,
     {"Protection (part A)", "drm-sdc.prot_a",
      FT_UINT8, BASE_DEC, NULL, 0x0c,
      "protection level for part A", HFILL}
     },
    {&hf_sdc_prot_b,
     {"Protection (part B)", "drm-sdc.prot_b",
      FT_UINT8, BASE_DEC, NULL, 0x03,
      "protection level for part B", HFILL}
     },
    {&hf_sdc_data_len_a,
     {"data length for part A", "drm-sdc.data_len_a",
      FT_UINT24, BASE_DEC, NULL, 0xfff000,
      "data length for part A", HFILL}
     },
    {&hf_sdc_data_len_b,
     {"data length for part B", "drm-sdc.data_len_b",
      FT_UINT24, BASE_DEC, NULL, 0xfff,
      "data length for part B", HFILL}
     },
    {&hf_sdc_packet_flag,
     {"Packet mode indicator", "drm-sdc.packet_flag",
      FT_BOOLEAN, 8, NULL, 0x80,
      "Packet mode indicator", HFILL}
     },
    {&hf_sdc_app_data,
     {"application data", "drm-sdc.app_data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "application data", HFILL}
     },
    {&hf_sdc_data_unit_indicator,
     {"Data unit indicator", "drm-sdc.data_unit_indicator",
      FT_BOOLEAN, 8, NULL, 0x40,
      "Data unit indicator", HFILL}
     },
    {&hf_sdc_packet_id,
     {"packet id", "drm-sdc.packet_id",
      FT_UINT8, BASE_DEC, NULL, 0x30,
      "packet id", HFILL}
     },
    {&hf_sdc_data_enhancement_flag,
     {"enhancement flag", "drm-sdc.data_enhancement_flag",
      FT_BOOLEAN, 8, NULL, 0x08,
      "enhancement flag", HFILL}
     },
    {&hf_sdc_application_domain,
     {"application domain", "drm-sdc.application_domain",
      FT_UINT8, BASE_DEC, VALS(app_domain_vals), 0x07,
      "application domain", HFILL}
     },
    {&hf_sdc_packet_length,
     {"packet length", "drm-sdc.packet_length",
      FT_UINT8, BASE_DEC, NULL, 0,
      "packet length", HFILL}
     },
    {&hf_sdc_ca_data,
     {"CA system specific information", "drm-sdc.ca_data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "CA system specific information", HFILL}
     },
    {&hf_sdc_audio_ca_flag,
     {"Audio CA", "drm-sdc.audio_ca",
      FT_BOOLEAN, 8, NULL, 0x02,
      "The CA parameters refer to an audio stream", HFILL}
     },
    {&hf_sdc_data_ca_flag,
     {"Data CA", "drm-sdc.data_ca",
      FT_BOOLEAN, 8, NULL, 0x01,
      "The CA parameters refer to a data stream or sub-stream", HFILL}
     },
    {&hf_sdc_region_id,
     {"region id", "drm-sdc.region_id",
      FT_UINT8, BASE_DEC, NULL, 0x0f,
      "region id", HFILL}
     },
    {&hf_sdc_latitude,
     {"Latitude", "drm-sdc.latitude",
      FT_INT8, BASE_DEC, NULL, 0,
      "Latitude of south corner", HFILL}
     },
    {&hf_sdc_longitude,
     {"Longitude", "drm-sdc.longitude",
      FT_INT16, BASE_DEC, NULL, 0,
      "Longitude of west corner", HFILL}
     },
    {&hf_sdc_latx,
     {"Latitude extent", "drm-sdc.latx",
      FT_UINT16, BASE_DEC, NULL, 0x7f,
      "Latitude extent", HFILL}
     },
    {&hf_sdc_longx,
     {"Longitude extent", "drm-sdc.longx",
      FT_UINT8, BASE_DEC, NULL, 0,
      "Longitude extent", HFILL}
     },
    {&hf_sdc_zone,
     {"CIRAF Zone", "drm-sdc.zone",
      FT_UINT8, BASE_DEC, NULL, 0,
      "CIRAF Zone", HFILL}
     },
    {&hf_sdc_ann_sup,
     {"Possible announcements", "drm-sdc.ann_sup",
      FT_UINT24, BASE_HEX, NULL, 0xffc00,
      "Announcement support flags", HFILL}
     },
    {&hf_sdc_ann_sw,
     {"Active announcements", "drm-sdc.ann_sw",
      FT_UINT24, BASE_HEX, NULL, 0x3ff,
      "Announcement switching flags", HFILL}
     },
    /* type 8: the 32 bits from the type byte are type 4, MJD 17, hour 5, minute 6 */
    {&hf_sdc_mjd,
     {"MJD", "drm-sdc.mjd",
      FT_UINT32, BASE_DEC, NULL, 0x0ffff800,
      "Modified Julian Day", HFILL}
     },
    {&hf_sdc_hour,
     {"hour", "drm-sdc.hour",
      FT_UINT32, BASE_DEC, NULL, 0x000007c0,
      "UTC hour", HFILL}
     },
    {&hf_sdc_minute,
     {"minute", "drm-sdc.minute",
      FT_UINT32, BASE_DEC, NULL, 0x0000003f,
      "UTC minute", HFILL}
     },
    {&hf_sdc_lto_sense,
     {"Local time offset sense", "drm-sdc.lto_sense",
      FT_BOOLEAN, 8, TFS(&tfs_lto_sense), 0x20,
      "Local time offset sense", HFILL}
     },
    {&hf_sdc_lto,
     {"Local time offset (half hours)", "drm-sdc.lto",
      FT_UINT8, BASE_DEC, NULL, 0x1f,
      "Local time offset in half hours", HFILL}
     },
    {&hf_sdc_next_layer,
     {"Base/Enhancement flag", "drm-sdc.next.layer",
      FT_BOOLEAN, BASE_NONE, NULL, 0,
      "Enhancement layer", HFILL}
     },
    {&hf_sdc_next_robm,
     {"Robustness mode", "drm-sdc.next.robm",
      FT_UINT8, BASE_DEC, VALS(robm_vals), 0,
      "Robustness mode of the next configuration", HFILL}
     },
    {&hf_sdc_next_rm_flag,
     {"RM flag", "drm-sdc.next.rm_flag",
      FT_BOOLEAN, BASE_NONE, NULL, 0,
      "Robustness mode E", HFILL}
     },
    {&hf_sdc_next_so,
     {"Spectrum occupancy", "drm-sdc.next.spectrum_occupancy",
      FT_UINT8, BASE_DEC, NULL, 0,
      "Spectrum occupancy of the next configuration", HFILL}
     },
    {&hf_sdc_next_depth,
     {"Interleaver depth flag", "drm-sdc.next.interleaver_depth",
      FT_UINT8, BASE_DEC, NULL, 0,
      "Interleaver depth of the next configuration", HFILL}
     },
    {&hf_sdc_next_msc_mode,
     {"MSC mode", "drm-sdc.next.msc_mode",
      FT_UINT8, BASE_DEC, NULL, 0,
      "MSC mode of the next configuration", HFILL}
     },
    {&hf_sdc_next_sdc_mode,
     {"SDC mode", "drm-sdc.next.sdc_mode",
      FT_UINT8, BASE_DEC, NULL, 0,
      "SDC mode of the next configuration", HFILL}
     },
    {&hf_sdc_next_nservices,
     {"Number of services", "drm-sdc.next.nservices",
      FT_UINT8, BASE_DEC, NULL, 0,
      "Number of services of the next configuration", HFILL}
     },
    {&hf_sdc_fec_r,
     {"FEC R", "drm-sdc.fec.r",
      FT_UINT8, BASE_DEC, NULL, 0,
      "Packet stream FEC parameter R", HFILL}
     },
    {&hf_sdc_fec_c,
     {"FEC C", "drm-sdc.fec.c",
      FT_UINT8, BASE_DEC, NULL, 0,
      "Packet stream FEC parameter C", HFILL}
     }
  };

  static ei_register_info ei[] = {
    { &ei_sdc_bad_crc,
      { "drm-sdc.bad_crc", PI_CHECKSUM, PI_WARN, "Bad SDC CRC", EXPFILL }},
    { &ei_sdc_bad_entity,
      { "drm-sdc.bad_entity", PI_MALFORMED, PI_ERROR,
        "Data entity runs past the end of the SDC", EXPFILL }},
    { &ei_sdc_too_short,
      { "drm-sdc.too_short", PI_MALFORMED, PI_ERROR,
        "SDC too short", EXPFILL }}
  };

  /* Setup protocol subtree array */
  static int *ett[] = {
    &ett_sdc,
    &ett_sdci,
    &ett_type0,
    &ett_type2,
    &ett_type3,
    &ett_type5,
    &ett_type6,
    &ett_type7,
    &ett_type8,
    &ett_type9,
    &ett_type10,
    &ett_type11,
    &ett_type14
  };
  expert_module_t *expert_sdc;

  proto_drm_sdc = proto_register_protocol("DRM Service Description Channel",
      "DRM-SDC", "drm-sdc");

  proto_register_field_array(proto_drm_sdc, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));
  expert_sdc = expert_register_protocol(proto_drm_sdc);
  expert_register_field_array(expert_sdc, ei, array_length(ei));
  /* subdissector code */
  sdc_dissector_table = register_dissector_table("drm-sdc.type",
      "SDC Element Type", proto_drm_sdc, FT_UINT8, BASE_DEC);
}

/* Before any entity of a good SDC block is dissected: if its type 0 entity
 * for this configuration differs from the last one seen, the streams have
 * changed, so drop what earlier type 5, 9 and 14 entities said about them.
 * Doing this first keeps the result independent of the entity order. */
static void
sdc_check_mux_desc(tvbuff_t *tvb, packet_info *pinfo, unsigned crcp)
{
  drm_data_t *state = get_drm_data(pinfo);
  unsigned offset = 1;

  if (state == NULL)
    return;
  while (offset + 1 < crcp) {
    uint8_t hdr = tvb_get_uint8(tvb, offset);
    unsigned body = hdr >> 1;
    uint8_t type = tvb_get_uint8(tvb, offset + 1) >> 4;

    if ((hdr == 0 && type == 0) || offset + 2 + body > crcp)
      return;
    if (type == 0 && (hdr & 1) == 0) {
      /* the type 0 entity proper: type byte (with protection levels)
       * and body, as dissect_type0() sees it */
      unsigned len = body + 1;
      if (len > DRM_MUX_DESC_MAX)
        return;
      if (state->mux_desc_len != len ||
          tvb_memeql(tvb, offset + 1, state->mux_desc, len) != 0) {
        drm_forget_streams(state);
        tvb_memcpy(tvb, state->mux_desc, offset + 1, len);
        state->mux_desc_len = (uint8_t)len;
      }
      return;
    }
    offset += body + 2;
  }
}

/* sdc_ tag: rfu 4 bits, AFS index 4 bits, data field, CRC 16 bits.
 * Each data entity: length 7 bits (whole bytes after the first 4 body
 * bits), version flag 1 bit, type 4 bits, body 4 bits + length bytes.
 * Padding is 0x00 bytes. */
static int
dissect_sdc(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  proto_tree *sdc_tree;
  tvbuff_t *next_tvb;
  proto_item *ti, *ci;
  unsigned offset = 0;
  unsigned len = tvb_captured_length(tvb);
  const uint8_t *crc_buf;
  bool crc_ok;
  unsigned crcp;

  if (len == 0) { /* in the RSCI, sdc_ can be empty when rx not synced */
    proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, 0,
        "DRM Service Data Channel (SDC) (not synced)");
    return 0;
  }

  col_set_str(pinfo->cinfo, COL_INFO, "SDC");

  ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, -1,
      "DRM Service Data Channel (SDC)");
  sdc_tree = proto_item_add_subtree(ti, ett_sdc);
  if (len < 3) {
    expert_add_info(pinfo, ti, &ei_sdc_too_short);
    return len;
  }
  crcp = len - 2;

  /* Check the CRC first: a corrupt SDC block is still shown, but must not
   * change how the rest of the capture decodes. */
  crc_buf = tvb_memdup(pinfo->pool, tvb, 0, len);
  crc_ok = crc_drm((const char *)crc_buf, len, 16, 0x11021, 1) == 0xe2f0;
  if (crc_ok)
    sdc_check_mux_desc(tvb, pinfo, crcp);

  proto_tree_add_item(sdc_tree, hf_sdc_afs_index, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset += 1;
  while (offset < crcp) {
    uint8_t hdr = tvb_get_uint8(tvb, offset);
    unsigned body = hdr >> 1;
    uint8_t type;
    sdc_entity_ctx_t ctx;

    ctx.version = hdr & 1;
    ctx.update_state = crc_ok;

    if (offset + 1 >= crcp) {
      /* a single byte before the CRC can only be padding */
      proto_tree_add_item(sdc_tree, hf_sdc_padding, tvb, offset, crcp - offset, ENC_NA);
      break;
    }
    type = tvb_get_uint8(tvb, offset + 1) >> 4;
    if (hdr == 0 && type == 0) {
      proto_tree_add_item(sdc_tree, hf_sdc_padding, tvb, offset, crcp - offset, ENC_NA);
      break;
    }
    if (offset + 2 + body > crcp) {
      proto_tree_add_expert_format(sdc_tree, pinfo, &ei_sdc_bad_entity, tvb, offset,
          crcp - offset, "Type %u entity of %u bytes runs past the end of the SDC",
          type, body + 2);
      break;
    }
    ci = proto_tree_add_item(sdc_tree, hf_sdc_type, tvb, offset + 1, 1, ENC_BIG_ENDIAN);
    proto_item_set_hidden(ci);
    offset++;
    next_tvb = tvb_new_subset_length(tvb, offset, body + 1);
    /* Each entity has its own length: one too short for its dissector must
     * not hide the entities after it, nor the CRC. */
    TRY {
      if (!dissector_try_uint_with_data(sdc_dissector_table, type, next_tvb, pinfo, sdc_tree, true, &ctx)) {
        proto_tree_add_protocol_format(sdc_tree, proto_drm_sdc, tvb, offset, body + 1,
            "Type %u", type);
      }
    }
    CATCH_NONFATAL_ERRORS {
      show_exception(next_tvb, pinfo, sdc_tree, EXCEPT_CODE, GET_MESSAGE);
    }
    ENDTRY;
    offset += body + 1;
  }

  ci = proto_tree_add_item(sdc_tree, hf_sdc_crc, tvb, crcp, 2, ENC_BIG_ENDIAN);
  proto_item_append_text(ci, " (%s)", crc_ok ? "Ok" : "bad");
  if (!crc_ok)
    expert_add_info(pinfo, ci, &ei_sdc_bad_crc);
  ci = proto_tree_add_boolean(sdc_tree, hf_sdc_crc_ok, tvb, crcp, 2, crc_ok);
  proto_item_set_hidden(ci);

  return tvb_captured_length(tvb);
}

/*
- protection level for part A 2 bits.
- protection level for part B 2 bits.
- stream description for stream 0 24 bits.
and optionally, dependent upon the number of streams in the multiplex:
- stream description for stream 1 24 bits.
- stream description for stream 2 24 bits.
- stream description for stream 3 24 bits.
Each stream description is:
- data length for part A 12 bits.
- data length for part B 12 bits.
(ES 201 980 V4 no longer has hierarchical modulation, so stream 0 has no
special layout.)
*/

/* A protection level, with its code rate when the FAC of this
 * configuration has said which constellation the MSC uses. */
static void
add_protection(proto_tree *tree, int hf, tvbuff_t *tvb, uint8_t level,
    const drm_data_t *d, void *data)
{
  const char *rate = entity_version(data) ? NULL : msc_code_rate(d, level);

  if (rate != NULL)
    proto_tree_add_uint_format_value(tree, hf, tvb, 0, 1, tvb_get_uint8(tvb, 0),
        "%u (code rate %s)", level, rate);
  else
    proto_tree_add_item(tree, hf, tvb, 0, 1, ENC_BIG_ENDIAN);
}

static int
dissect_type0(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
  proto_tree *sub_tree;
  proto_item *ti;
  unsigned offset = 0;
  unsigned len = tvb_captured_length(tvb);
  unsigned i, streams;
  uint8_t prot;
  drm_data_t *drm_data = get_drm_data(pinfo);

  if (len == 0)
    return 0;
  streams = (len - 1) / 3;
  ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, len,
      "Type 0: multiplex description for %s configuration with %u streams",
      config_text(data), streams);
  sub_tree = proto_item_add_subtree(ti, ett_type0);
  prot = tvb_get_uint8(tvb, offset);
  add_protection(sub_tree, hf_sdc_prot_a, tvb, (prot >> 2) & 0x03, drm_data, data);
  add_protection(sub_tree, hf_sdc_prot_b, tvb, prot & 0x03, drm_data, data);
  offset += 1;
  for (i = 0; i < streams; i++) {
    uint32_t n = tvb_get_ntoh24(tvb, offset);
    proto_tree_add_uint_format(sub_tree, hf_sdc_data_len_a, tvb, offset, 3,
        n, "part a length for stream %u: %u", i, n >> 12);
    proto_tree_add_uint_format(sub_tree, hf_sdc_data_len_b, tvb, offset, 3,
        n, "part b length for stream %u: %u", i, n & 0xfff);
    offset += 3;
  }
  return tvb_captured_length(tvb);
}

/* Short Id 2 bits, rfu 2 bits, label n bytes (UTF-8) */
static int
dissect_type1(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  uint8_t id = tvb_get_uint8(tvb, 0) & 0x0f;
  unsigned len = tvb_captured_length(tvb) - 1;
  char *label = (char *)tvb_get_string_enc(pinfo->pool, tvb, 1, len, ENC_UTF_8);
  proto_tree_add_string_format(tree, hf_sdc_label, tvb, 1, len, label,
      "Type 1: label for service %u: %s", id >> 2, label);
  return tvb_captured_length(tvb);
}

/* Short Id 2 bits, Audio CA flag 1 bit, Data CA flag 1 bit,
 * CA system specific information n bytes */
static int
dissect_type2(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data)
{
  proto_tree *sub_tree;
  proto_item *ti;

  ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, tvb_captured_length(tvb),
      "Type 2: conditional access parameters for %s configuration", config_text(data));
  sub_tree = proto_item_add_subtree(ti, ett_type2);
  proto_tree_add_item(sub_tree, hf_sdc_short_id, tvb, 0, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_audio_ca_flag, tvb, 0, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_data_ca_flag, tvb, 0, 1, ENC_BIG_ENDIAN);
  if (tvb_captured_length(tvb) > 1)
    proto_tree_add_item(sub_tree, hf_sdc_ca_data, tvb, 1, -1, ENC_NA);
  return tvb_captured_length(tvb);
}

/*
Synchronous Multiplex flag 1 bit.
- Layer flag 1 bit.
- Service Restriction flag 1 bit.
- Region/Schedule flag 1 bit.
- Service Restriction field 0 or 8 bits (Short Id flags 4 bits, rfa 4 bits).
- Region/Schedule field 0 or 8 bits.
- n frequencies n x 16 bits: multiplier 1 bit (0: 1 kHz, 1: 10 kHz), value 15 bits.
*/

static int
dissect_type3(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  proto_tree *sub_tree;
  proto_item *ti;
  unsigned offset = 0;
  uint8_t id = tvb_get_uint8(tvb, offset) & 0x0f;

  offset++;
  ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, -1,
      "Type 3: %s MFN with %s layer carrying %s services",
      (id & 0x8) ? "synchronous" : "async",
      (id & 0x4) ? "enhancement" : "base",
      (id & 0x2) ? "some" : "all");
  sub_tree = proto_item_add_subtree(ti, ett_type3);
  if (id & 0x2) {
    uint8_t s = tvb_get_uint8(tvb, offset);
    if (s & 0x10)
      proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, 1, "service 0 carried");
    if (s & 0x20)
      proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, 1, "service 1 carried");
    if (s & 0x40)
      proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, 1, "service 2 carried");
    if (s & 0x80)
      proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, 1, "service 3 carried");
    offset++;
  }
  if (id & 0x1) {
    uint8_t s = tvb_get_uint8(tvb, offset);
    proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, 1,
        "using region id %u and schedule id %u", s >> 4, s & 0xf);
    offset++;
  }
  while (offset + 2 <= tvb_captured_length(tvb)) {
    uint16_t f = tvb_get_ntohs(tvb, offset);
    proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, 2,
        "%u kHz", (f & 0x7fff) * ((f & 0x8000) ? 10u : 1u));
    offset += 2;
  }
  return tvb_captured_length(tvb);
}

/*
- Schedule Id 4 bits
- Day Code 7 bits
- Start Time 11 bits
- Duration 14 bits
*/

static int
dissect_type4(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  uint8_t id = tvb_get_uint8(tvb, 0) & 0x0f;
  uint8_t d = tvb_get_uint8(tvb, 1) >> 1;
  uint32_t n = tvb_get_ntohl(tvb, 1);
  unsigned start = (n >> 14) & 0x7ff;
  unsigned duration = n & 0x3fff;
  int i;
  char days[8] = "MTWTFSS";

  for (i = 0; i < 7; i++)
    if ((d & (1 << (6 - i))) == 0)
      days[i] = '_';
  proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, -1,
      "Type 4: schedule %u includes %3u mins from %2u:%02u UTC on days %s",
      id, duration, start / 60, start % 60, days);
  return tvb_captured_length(tvb);
}

/*
- Short Id 2 bits, Stream Id 2 bits
- Packet mode indicator 1 bit
- packet mode 0: rfa 3 bits, enhancement flag 1 bit, application domain 3 bits
- packet mode 1: data unit indicator 1 bit, packet Id 2 bits,
                 enhancement flag 1 bit, application domain 3 bits,
                 packet length 8 bits
- application data n bytes
*/
static int
dissect_type5(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
  proto_tree *sub_tree;
  proto_item *ti;
  unsigned offset = 0;
  uint8_t n = tvb_get_uint8(tvb, 1);
  bool packet_mode = (n & 0x80) != 0;
  drm_data_t *state = entity_state(pinfo, data);

  if (get_drm_data(pinfo) == NULL)
    return 0;
  /* Only an entity long enough for every field it sets changes the state;
   * a truncated one (which throws below) leaves the state as it was. */
  if (state != NULL && tvb_captured_length(tvb) >= (packet_mode ? 3u : 2u)) {
    uint8_t s = tvb_get_uint8(tvb, 0) & 0x03;
    stream_t *sd = &state->stream_data[s];
    /* a stream that changes between audio and data, or between packet
     * and synchronous mode, starts afresh (except for a type 14 entity
     * that may have come earlier in the same block) */
    if (!sd->valid || sd->audio_not_data || sd->packet_mode_indicator != packet_mode) {
      bool fec = sd->packet_fec;
      memset(sd, 0, sizeof(*sd));
      sd->packet_fec = fec;
    }
    sd->valid = true;
    sd->packet_mode_indicator = packet_mode;
    sd->enhancement_flag = (n & 0x08) != 0;
    if (packet_mode) {
      uint8_t packet_id = (n & 0x30) >> 4;
      sd->data_services[packet_id].data_unit_indicator = (n & 0x40) != 0;
      sd->data_services[packet_id].application_domain = n & 0x07;
      sd->packet_length = tvb_get_uint8(tvb, 2);
    } else {
      sd->data_services[0].data_unit_indicator = false;
      sd->data_services[0].application_domain = n & 0x07;
    }
  }

  ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, -1,
      "Type 5: application information for %s configuration", config_text(data));
  sub_tree = proto_item_add_subtree(ti, ett_type5);
  proto_tree_add_item(sub_tree, hf_sdc_short_id, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_stream_id, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;
  proto_tree_add_item(sub_tree, hf_sdc_packet_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  if (packet_mode) {
    proto_tree_add_item(sub_tree, hf_sdc_data_unit_indicator, tvb, offset, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(sub_tree, hf_sdc_packet_id, tvb, offset, 1, ENC_BIG_ENDIAN);
  }
  proto_tree_add_item(sub_tree, hf_sdc_data_enhancement_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_application_domain, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;
  if (packet_mode) {
    proto_tree_add_item(sub_tree, hf_sdc_packet_length, tvb, offset, 1, ENC_BIG_ENDIAN);
    offset++;
  }
  if (offset < tvb_captured_length(tvb))
    proto_tree_add_item(sub_tree, hf_sdc_app_data, tvb, offset, -1, ENC_NA);
  return tvb_captured_length(tvb);
}

/*
- Short Id flags 4 bits.
- Same Multiplex/Other Service flag 1 bit.
- Short Id/Announcement Id 2 bits.
- rfa 1 bit.
- Announcement support flags 10 bits.
- Announcement switching flags 10 bits.
*/

static int
dissect_type6(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  proto_tree *sub_tree;
  proto_item *ti;
  uint8_t s = tvb_get_uint8(tvb, 0) & 0x0f;
  uint8_t n = tvb_get_uint8(tvb, 1);

  ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, -1,
      "Type 6: Announcement definition for services %c%c%c%c",
      (s & 1) ? '0' : '_',
      (s & 2) ? '1' : '_',
      (s & 4) ? '2' : '_',
      (s & 8) ? '3' : '_');
  sub_tree = proto_item_add_subtree(ti, ett_type6);
  if (n & 0x80)
    proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, 1, 1,
        "announcements are carried as defined in Type 11 entity with id %u",
        (n & 0x60) >> 5);
  else
    proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, 1, 1,
        "announcements are carried in service %u", (n & 0x60) >> 5);
  proto_tree_add_item(sub_tree, hf_sdc_ann_sup, tvb, 1, 3, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_ann_sw, tvb, 1, 3, ENC_BIG_ENDIAN);
  return tvb_captured_length(tvb);
}

/*
- Region Id 4 bits.
- Latitude 8 bits.
- Longitude 9 bits.
- Latitude Extent 7 bits.
- Longitude Extent 8 bits.
- n CIRAF Zones n x 8 bits.
*/

static int
dissect_type7(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  proto_tree *sub_tree;
  proto_item *ti;
  unsigned offset;
  uint8_t id = tvb_get_uint8(tvb, 0) & 0x0f;
  uint16_t n = tvb_get_ntohs(tvb, 2) >> 7;
  int16_t longitude;

  /* 9-bit two's complement */
  longitude = (n & 0x100) ? (int16_t)(n - 0x200) : (int16_t)n;
  ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, -1,
      "Type 7: region %2u", id);
  sub_tree = proto_item_add_subtree(ti, ett_type7);
  proto_tree_add_item(sub_tree, hf_sdc_region_id, tvb, 0, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_latitude, tvb, 1, 1, ENC_BIG_ENDIAN);
  proto_tree_add_int(sub_tree, hf_sdc_longitude, tvb, 2, 2, longitude);
  proto_tree_add_item(sub_tree, hf_sdc_latx, tvb, 2, 2, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_longx, tvb, 4, 1, ENC_BIG_ENDIAN);
  for (offset = 5; offset < tvb_captured_length(tvb); offset++)
    proto_tree_add_item(sub_tree, hf_sdc_zone, tvb, offset, 1, ENC_BIG_ENDIAN);
  return tvb_captured_length(tvb);
}

/*
 Modified Julian Date 17 bits.
 UTC (hours and minutes) 11 bits.
  UTC: this field specifies the current UTC time expressed in
  hours (5 bits) and
  minutes (6 bits).
 Optional: rfu 2 bits, Local Time Offset sense 1 bit,
  Local Time Offset value 5 bits (half hours).
*/

static int
dissect_type8(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  proto_item *ti;
  proto_tree *sub_tree;
  uint32_t dnt = tvb_get_ntohl(tvb, 0);
  uint32_t mjd = (dnt >> 11) & 0x1ffff;
  unsigned hour = (dnt >> 6) & 0x1f;
  unsigned min = dnt & 0x3f;
  uint32_t d, m, y;

  MjdToDate(mjd, &y, &m, &d);
  ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, -1,
      "Type 8: Date & Time %u/%u/%u (%u) %2u:%02u",
      d, m, y, mjd, hour, min);
  sub_tree = proto_item_add_subtree(ti, ett_type8);
  proto_tree_add_item(sub_tree, hf_sdc_mjd, tvb, 0, 4, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_hour, tvb, 0, 4, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_minute, tvb, 0, 4, ENC_BIG_ENDIAN);
  if (tvb_captured_length(tvb) >= 5) {
    uint8_t lto = tvb_get_uint8(tvb, 4);
    proto_tree_add_item(sub_tree, hf_sdc_lto_sense, tvb, 4, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(sub_tree, hf_sdc_lto, tvb, 4, 1, ENC_BIG_ENDIAN);
    proto_item_append_text(ti, " (local time offset %c%u.%u h)",
        (lto & 0x20) ? '-' : '+', (lto & 0x1fu) / 2, (lto & 1) ? 5u : 0u);
  }
  return tvb_captured_length(tvb);
}

/*
 - Short Id 2 bits.
 - Stream Id 2 bits.

 - audio coding 2 bits.
 - SBR flag 1 bit.
 - audio mode 2 bits.
 - audio sampling rate 3 bits.

 - text flag 1 bit.
 - enhancement flag 1 bit.
 - coder field 5 bits.
 - rfa 1 bit.

 - codec specific config n bytes (xHE-AAC).
*/

static int
dissect_type9(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
  proto_tree *sub_tree;
  proto_item *ti;
  drm_data_t *state = entity_state(pinfo, data);
  uint8_t n = tvb_get_uint8(tvb, 1);
  uint8_t coding = (n & 0xc0) >> 6;
  uint8_t rate = n & 0x07;
  const char *rate_str, *mode_str;
  proto_item *ci;

  if (get_drm_data(pinfo) == NULL)
    return 0;
  if (state != NULL && tvb_captured_length(tvb) >= 3) {
    uint8_t s = tvb_get_uint8(tvb, 0) & 0x03;
    uint8_t n2 = tvb_get_uint8(tvb, 2);
    stream_t *sd = &state->stream_data[s];
    /* nothing a data stream description said applies to an audio stream
     * (packet_fec is only cleared on reconfiguration, see type 14) */
    bool fec = sd->packet_fec;
    memset(sd, 0, sizeof(*sd));
    sd->packet_fec = fec;
    sd->valid = true;
    sd->audio_not_data = true;
    sd->audio_coding = coding;
    sd->sbr = (n & 0x20) != 0;
    sd->audio_mode = (n & 0x18) >> 3;
    sd->sampling_rate_index = rate;
    sd->text_active = (n2 & 0x80) != 0;
    sd->enhancement_flag = (n2 & 0x40) != 0;
    sd->coder_field = (n2 & 0x3e) >> 1;
  }
  ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, tvb_captured_length(tvb),
      "Type 9: audio info for %s configuration", config_text(data));
  sub_tree = proto_item_add_subtree(ti, ett_type9);
  proto_tree_add_item(sub_tree, hf_sdc_short_id, tvb, 0, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_stream_id, tvb, 0, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_audio_coding, tvb, 1, 1, ENC_BIG_ENDIAN);
  ci = proto_tree_add_item(sub_tree, hf_sdc_sbr_flag, tvb, 1, 1, ENC_BIG_ENDIAN);
  if (coding == 3)
    proto_item_append_text(ci, " (rfa for xHE-AAC)");
  /* the audio mode and sampling rate tables depend on the audio coding */
  mode_str = try_val_to_str((n & 0x18) >> 3, coding == 3 ? xhe_audio_mode_vals : audio_mode_vals);
  proto_tree_add_uint_format_value(sub_tree, hf_sdc_audio_mode, tvb, 1, 1, n,
      "%s (%u)", mode_str ? mode_str : "reserved", (n & 0x18) >> 3);
  rate_str = try_val_to_str(rate, coding == 3 ? xhe_sample_rate_vals : sample_rate_vals);
  proto_tree_add_uint_format_value(sub_tree, hf_sdc_audio_sample_rate, tvb, 1, 1, n,
      "%s (%u)", rate_str ? rate_str : "reserved", rate);
  proto_tree_add_item(sub_tree, hf_sdc_text_flag, tvb, 2, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_enhancement_flag, tvb, 2, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_coder_field, tvb, 2, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_mps_mode, tvb, 2, 1, ENC_BIG_ENDIAN);
  if (tvb_captured_length(tvb) > 3)
    proto_tree_add_item(sub_tree, hf_sdc_codec_config, tvb, 3, -1, ENC_NA);
  return tvb_captured_length(tvb);
}

/*
 FAC channel parameters for the next configuration (type 10), 20 bits:
 - Base/Enhancement flag 1 bit
 - Robustness mode 2 bits
 - RM flag 1 bit
 - Spectrum occupancy 3 bits
 - Interleaver depth flag 1 bit
 - MSC mode 2 bits
 - SDC mode 1 bit
 - Number of services 4 bits
 - rfa 4 bits
 - rfu 1 bit
 This is not a FAC block (no identity, no service parameters, no CRC), so
 it is decoded here, and it does not change the current multiplex state.
 When the transmission is discontinued at a reconfiguration, the entity is
 sent with length 0 and the first 4 body bits 0 (ES 201 980 clause 6.4.3.11).
*/
static int
dissect_type10(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data)
{
  proto_tree *sub_tree;
  proto_item *ti;
  uint64_t rm;

  if (tvb_captured_length(tvb) == 1 && (tvb_get_uint8(tvb, 0) & 0x0f) == 0) {
    proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, 1,
        "Type 10: transmission is discontinued at the reconfiguration");
    return 1;
  }
  ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, tvb_captured_length(tvb),
      "Type 10: FAC channel parameters for %s configuration", config_text(data));
  sub_tree = proto_item_add_subtree(ti, ett_type10);
  proto_tree_add_bits_item(sub_tree, hf_sdc_next_layer, tvb, 4, 1, ENC_BIG_ENDIAN);
  proto_tree_add_bits_ret_val(sub_tree, hf_sdc_next_rm_flag, tvb, 7, 1, &rm, ENC_BIG_ENDIAN);
  if (rm)
    proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, 0, 1, "Robustness mode: Mode E");
  else
    proto_tree_add_bits_item(sub_tree, hf_sdc_next_robm, tvb, 5, 2, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(sub_tree, hf_sdc_next_so, tvb, 8, 3, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(sub_tree, hf_sdc_next_depth, tvb, 11, 1, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(sub_tree, hf_sdc_next_msc_mode, tvb, 12, 2, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(sub_tree, hf_sdc_next_sdc_mode, tvb, 14, 1, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(sub_tree, hf_sdc_next_nservices, tvb, 15, 4, ENC_BIG_ENDIAN);
  return tvb_captured_length(tvb);
}

/*
- Short Id/Announcement Id flag 1 bit.
- Short Id/Announcement Id field 2 bits.
- Region/Schedule flag 1 bit.
- Same Service flag 1 bit.
- rfa 2 bits.
- System Id 5 bits.
- Region/Schedule field 0 bits or 8 bits.
- Other Service Id 0 bits or 16 bits or 24 bits or 32 bits.
- n frequencies n x (8 or 16) bits.

DRM frequency:
- multiplier 1 bit (0: 1 kHz steps, 1: 10 kHz steps).
- frequency value 15 bits.
AM frequency:
- rfu 1 bit.
- frequency value 15 bits, in kHz.
FM1 (87,5 MHz to 107,9 MHz) frequency:
code meaning
0 to 204: FM frequencies 87,5 MHz to 107,9 MHz (100 kHz step)
FM2 (76,0 MHz to 90,0 MHz) frequency:
code meaning
0 to 140: FM frequencies 76,0 MHz to 90,0 MHz (100 kHz step)
DAB frequency (ES 201 980 V4.2.1 table 22a):
code meaning
64 to 95: DAB channels 5A to 12D (Band III)
96 to 101: DAB channels 13A to 13F (Band III +)
Earlier versions also defined Band I (0 to 11) and L-Band codes (128 to
140, 160 to 182); V4 does not, so those are shown as reserved.
*/

static int
dissect_type11(tvbuff_t *tvb, packet_info *pinfo _U_, proto_tree *tree, void *data _U_)
{
  proto_tree *sub_tree;
  proto_item *ti;
  uint8_t n = tvb_get_uint8(tvb, 0) & 0x0f;
  uint8_t sid = tvb_get_uint8(tvb, 1);
  unsigned flen = 2;
  unsigned idlen = 0;
  unsigned short_id = (n >> 1) & 0x3;
  uint32_t system_id = sid & 0x1f;
  uint32_t id = 0;
  unsigned offset = 1;
  const char *sys = try_val_to_str(system_id, system_id_vals);

  if (n & 0x8)
    ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, -1,
        "Type 11: Location of announcements with id %2u", short_id);
  else
    ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, -1,
        "Type 11: Alternative frequencies for service %2u", short_id);
  sub_tree = proto_item_add_subtree(ti, ett_type11);
  proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, 1,
      "%s network carrying %s service",
      sys ? sys : "unknown",
      (sid & 0x80) ? "the same" : "an alternative");
  offset += 1;
  if (n & 1) {
    uint8_t rs = tvb_get_uint8(tvb, offset);
    proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, 1,
        "restricted to region %u and schedule %u", rs >> 4, rs & 0x0f);
    offset += 1;
  }
  switch (system_id) {
    case 0:
    case 1:
      flen = 2;
      id = tvb_get_ntoh24(tvb, offset);
      idlen = 3;
      break;
    case 2:
      flen = 2;
      break;
    case 3:
    case 6:
    case 9:
      flen = 1;
      id = tvb_get_ntoh24(tvb, offset);
      idlen = 3;
      break;
    case 4:
    case 7:
    case 10:
      flen = 1;
      id = tvb_get_ntohs(tvb, offset);
      idlen = 2;
      break;
    case 5:
    case 8:
      flen = 1;
      break;
    case 11:
      flen = 1;
      id = tvb_get_ntohl(tvb, offset);
      idlen = 4;
      break;
    default:
      break;
  }
  if (idlen > 0) {
    proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, idlen,
        "with id %0*X", (int)(idlen * 2), id);
    offset += idlen;
  }
  while (offset + flen <= tvb_captured_length(tvb)) {
    unsigned f;
    if (flen == 1)
      f = tvb_get_uint8(tvb, offset);
    else
      f = tvb_get_ntohs(tvb, offset);
    switch (system_id) {
      case 0:
        proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, flen,
            "%u kHz", (f & 0x7fff) * ((f & 0x8000) ? 10u : 1u));
        break;
      case 3:
      case 4:
      case 5:
        {
          double m = 87.5 + ((double)f) / 10.0; /* FM1 grid */
          proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, flen,
              "%.1f MHz", m);
        }
        break;
      case 6:
      case 7:
      case 8:
        {
          double m = 76.0 + ((double)f) / 10.0; /* FM2 grid */
          proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, flen,
              "%.1f MHz", m);
        }
        break;
      case 9:
      case 10:
      case 11:
        if (f <= 11) {
          unsigned channel = (f / 4) + 2;
          unsigned sub_channel = (f % 4) + 'A';
          proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, flen,
              "reserved (former Band I channel %u%c)", channel, sub_channel);
        } else if (64 <= f && f <= 95) {
          unsigned channel = (f / 4) - 11;
          unsigned sub_channel = (f % 4) + 'A';
          proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, flen,
              "Band III channel %u%c", channel, sub_channel);
        } else if (96 <= f && f <= 101) {
          unsigned channel = (f / 6) - 3;
          unsigned sub_channel = (f % 6) + 'A';
          proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, flen,
              "Band III+ channel %u%c", channel, sub_channel);
        } else if (128 <= f && f <= 140) {
          unsigned channel = f - 128;
          double m = 1452.96 + 1.712 * ((double)channel);
          proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, flen,
              "reserved (former European L-Band channel L%c, %.3f MHz)", channel + 'A', m);
        } else if (160 <= f && f <= 182) {
          unsigned channel = f - 159;
          double m = 1451.072 + 1.744 * ((double)channel);
          proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, flen,
              "reserved (former Canadian L-Band channel %u, %.3f MHz)", channel, m);
        } else {
          proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, flen,
              "reserved channel code %u", f);
        }
        break;
      default:
        /* AM: rfu 1 bit, kHz 15 bits */
        proto_tree_add_protocol_format(sub_tree, proto_drm_sdc, tvb, offset, flen,
            "%u kHz", f & 0x7fff);
    }
    offset += flen;
  }
  return tvb_captured_length(tvb);
}

/*
- Short Id 2 bits.
- rfu 2 bits.
- language code 24 bits.
- country code 16 bits.
*/

static int
dissect_type12(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  uint8_t id = tvb_get_uint8(tvb, 0) & 0x0f;
  char *lang = (char *)tvb_get_string_enc(pinfo->pool, tvb, 1, 3, ENC_ASCII);
  char *cc = (char *)tvb_get_string_enc(pinfo->pool, tvb, 4, 2, ENC_ASCII);

  proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, -1,
      "Type 12: service %u %s, %s", id >> 2, lang, cc);
  return tvb_captured_length(tvb);
}

/*
 Packet stream FEC parameters (type 14):
 - Stream Id 2 bits, rfu 2 bits
 - R 8 bits, C 8 bits, packet length 8 bits
 Such a stream carries FEC frames rather than bare packets. The packet
 mode dissector does not decode those, and leaves the stream alone.
*/
static int
dissect_type14(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
  proto_tree *sub_tree;
  proto_item *ti;
  drm_data_t *state = entity_state(pinfo, data);
  uint8_t s = (tvb_get_uint8(tvb, 0) >> 2) & 0x03;

  /* cleared again when the multiplex is reconfigured or its description
   * changes (drm_forget_streams) */
  if (state != NULL)
    state->stream_data[s].packet_fec = true;
  ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, -1,
      "Type 14: packet stream FEC for stream %u, %s configuration", s, config_text(data));
  sub_tree = proto_item_add_subtree(ti, ett_type14);
  proto_tree_add_item(sub_tree, hf_sdc_fec_r, tvb, 1, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_fec_c, tvb, 2, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(sub_tree, hf_sdc_packet_length, tvb, 3, 1, ENC_BIG_ENDIAN);
  return tvb_captured_length(tvb);
}

static int
dissect_sdci(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  unsigned len = tvb_captured_length(tvb);

  if (len == 0) { /* in the RSCI, sdci can be empty when rx not synced */
    proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, 0, "sdci (not synced)");
  } else {
    proto_tree *sdci_tree;
    proto_item *ti;

    ti = proto_tree_add_protocol_format(tree, proto_drm_sdc, tvb, 0, -1, "sdci");
    sdci_tree = proto_item_add_subtree(ti, ett_sdci);
    /* Same layout as an SDC type 0 body, always for this configuration.
     * It has no CRC of its own, so it does not change the state. */
    sdc_entity_ctx_t ctx = { 0, false };
    dissect_type0(tvb, pinfo, sdci_tree, &ctx);
  }
  return tvb_captured_length(tvb);
}

DRM_DISSECTOR_ADAPTER(dissect_sdc)
DRM_DISSECTOR_ADAPTER(dissect_sdci)
DRM_DISSECTOR_ADAPTER(dissect_type0)
DRM_DISSECTOR_ADAPTER(dissect_type1)
DRM_DISSECTOR_ADAPTER(dissect_type2)
DRM_DISSECTOR_ADAPTER(dissect_type3)
DRM_DISSECTOR_ADAPTER(dissect_type4)
DRM_DISSECTOR_ADAPTER(dissect_type5)
DRM_DISSECTOR_ADAPTER(dissect_type6)
DRM_DISSECTOR_ADAPTER(dissect_type7)
DRM_DISSECTOR_ADAPTER(dissect_type8)
DRM_DISSECTOR_ADAPTER(dissect_type9)
DRM_DISSECTOR_ADAPTER(dissect_type10)
DRM_DISSECTOR_ADAPTER(dissect_type11)
DRM_DISSECTOR_ADAPTER(dissect_type12)

void
register_sdc_dissectors(int proto _U_)
{
  sdc_handle = create_dissector_handle(dissect_sdc, proto_drm_sdc);
  dissector_add_string("drm-di.tag", "sdc_", sdc_handle);

  sdci_handle = create_dissector_handle(dissect_sdci, proto_drm_sdc);
  dissector_add_string("drm-di.tag", "sdci", sdci_handle);

  dissector_add_uint("drm-sdc.type", 0, create_dissector_handle(dissect_type0, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 1, create_dissector_handle(dissect_type1, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 2, create_dissector_handle(dissect_type2, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 3, create_dissector_handle(dissect_type3, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 4, create_dissector_handle(dissect_type4, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 5, create_dissector_handle(dissect_type5, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 6, create_dissector_handle(dissect_type6, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 7, create_dissector_handle(dissect_type7, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 8, create_dissector_handle(dissect_type8, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 9, create_dissector_handle(dissect_type9, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 10, create_dissector_handle(dissect_type10, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 11, create_dissector_handle(dissect_type11, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 12, create_dissector_handle(dissect_type12, proto_drm_sdc));
  dissector_add_uint("drm-sdc.type", 14, create_dissector_handle(dissect_type14, proto_drm_sdc));
}
