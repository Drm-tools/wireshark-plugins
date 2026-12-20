/* packet-drm-fac.c
 * Routines for Digital Radio Mondiale Multiplex Distribution Interface Protocol
 * Fast Access Channel (FAC) elements
 * Copyright 2007, British Broadcasting Corporation
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ref: ETSI ES 201 980 clause 6.3 (FAC), ETSI TS 102 820 (fac_ tag)
 */

#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/tfs.h>
#include <string.h>
#include "packet-drm-di.h"
#include "drm-data.h"
#include "crcdrm.h"

static int hf_fac_layer = -1;
static int hf_fac_identity = -1;
static int hf_fac_rm_flag = -1;
static int hf_fac_spectrum_occupancy = -1;
static int hf_fac_spectrum_occupancy_e = -1;
static int hf_fac_depth = -1;
static int hf_fac_depth_e = -1;
static int hf_fac_msc_mode = -1;
static int hf_fac_msc_mode_e = -1;
static int hf_fac_sdc_mode = -1;
static int hf_fac_sdc_mode_e = -1;
static int hf_fac_nservices = -1;
static int hf_fac_recon_index = -1;
static int hf_fac_toggle = -1;
static int hf_fac_service_identifier = -1;
static int hf_fac_short_id = -1;
static int hf_fac_audio_ca = -1;
static int hf_fac_language = -1;
static int hf_fac_audio_data = -1;
static int hf_fac_prog_type = -1;
static int hf_fac_app_id = -1;
static int hf_fac_data_ca = -1;
static int hf_fac_frame_number = -1;
static int hf_fac_afs_index_valid = -1;
static int hf_fac_crc = -1;
static int hf_fac_crc_ok = -1;
static int hf_fac_alignment = -1;

static expert_field ei_fac_bad_crc = EI_INIT;
static expert_field ei_fac_bad_length = EI_INIT;
static expert_field ei_fac_alignment = EI_INIT;

/* Initialize the subtree pointers */
static int ett_fac = -1;
static int ett_fac_service = -1;

/* RM flag 0 (robustness modes A-D) */
static const value_string so_vals[] = {
	{ 0,	"4.5 kHz" },
	{ 1,	"5 kHz" },
	{ 2,	"9 kHz" },
	{ 3,	"10 kHz" },
	{ 4,	"18 kHz" },
	{ 5,	"20 kHz" },
	{ 0,	NULL }
};

/* RM flag 1 (robustness mode E) */
static const value_string so_e_vals[] = {
	{ 0,	"100 kHz" },
	{ 0,	NULL }
};

static const value_string depth_vals[] = {
	{ 0,	"long (2 s)" },
	{ 1,	"short (400 ms)" },
	{ 0,	NULL }
};

/* robustness mode E */
static const value_string depth_e_vals[] = {
	{ 0,	"600 ms" },
	{ 0,	NULL }
};

/* ES 201 980 V4: hierarchical modulation (01, 10 in V3) is no longer defined */
static const value_string msc_mode_vals[] = {
	{ 0,	"64-QAM" },
	{ 1,	"reserved (V3: 64-QAM, hierarchical on I)" },
	{ 2,	"reserved (V3: 64-QAM, hierarchical on I&Q)" },
	{ 3,	"16-QAM" },
	{ 0,	NULL }
};

/* robustness mode E */
static const value_string msc_mode_e_vals[] = {
	{ 0,	"16-QAM" },
	{ 3,	"4-QAM" },
	{ 0,	NULL }
};

static const value_string sdc_mode_vals[] = {
	{ 0,	"16-QAM" },
	{ 1,	"4-QAM" },
	{ 0,	NULL }
};

/* robustness mode E */
static const value_string sdc_mode_e_vals[] = {
	{ 0,	"4-QAM, code rate 0.5" },
	{ 1,	"4-QAM, code rate 0.25" },
	{ 0,	NULL }
};

static const value_string layer_vals[] = {
	{ 0,	"base" },
	{ 1,	"enhancement" },
	{ 0,	NULL }
};

static const value_string identity_vals[] = {
	{ 0,	"first FAC block, AFS index valid" },
	{ 1,	"intermediate FAC block" },
	{ 2,	"last FAC block" },
	{ 3,	"first FAC block, AFS index not valid" },
	{ 0,	NULL }
};

static const value_string nservices_vals[] = {
	{ 0, "4 audio services" },
	{ 1, "1 data service" },
	{ 2, "2 data services" },
	{ 3, "3 data services" },
	{ 4, "1 audio service" },
	{ 5, "1 audio service and 1 data service" },
	{ 6, "1 audio service and 2 data services" },
	{ 7, "1 audio service and 3 data services" },
	{ 8, "2 audio services" },
	{ 9, "2 audio services and 1 data service" },
	{10, "2 audio services and 2 data services" },
	{11, "reserved" },
	{12, "3 audio services" },
	{13, "3 audio services and 1 data service" },
	{14, "reserved" },
	{15, "4 data services" },
	{ 0,	NULL }
};

static const value_string language_vals[] = {
	{ 0, "No language specified" },
	{ 1, "Arabic" },
	{ 2, "Bengali" },
	{ 3, "Chinese (Mandarin)" },
	{ 4, "Dutch" },
	{ 5, "English" },
	{ 6, "French" },
	{ 7, "German" },
	{ 8, "Hindi" },
	{ 9, "Japanese" },
	{ 10, "Javanese" },
	{ 11, "Korean" },
	{ 12, "Portuguese" },
	{ 13, "Russian" },
	{ 14, "Spanish" },
	{ 15, "Other language" },
	{ 0,	NULL }
};

static const value_string prog_type_vals[] = {
	{ 0, "No programme type" },
	{ 1, "News" },
	{ 2, "Current Affairs" },
	{ 3, "Information" },
	{ 4, "Sport" },
	{ 5, "Education" },
	{ 6, "Drama" },
	{ 7, "Culture" },
	{ 8, "Science" },
	{ 9, "Varied" },
	{ 10, "Pop Music" },
	{ 11, "Rock Music" },
	{ 12, "Easy Listening Music" },
	{ 13, "Light Classical" },
	{ 14, "Serious Classical" },
	{ 15, "Other Music" },
	{ 16, "Weather/meteorology" },
	{ 17, "Finance/Business" },
	{ 18, "Children's programmes" },
	{ 19, "Social Affairs" },
	{ 20, "Religion" },
	{ 21, "Phone In" },
	{ 22, "Travel" },
	{ 23, "Leisure" },
	{ 24, "Jazz Music" },
	{ 25, "Country Music" },
	{ 26, "National Music" },
	{ 27, "Oldies Music" },
	{ 28, "Folk Music" },
	{ 29, "Documentary" },
	{ 30, "Warning/Alarm announcement active" },
	{ 31, "Not used - skip indicator" },
	{ 0,	NULL }
};

/* ETSI TS 101 968 V1.4.1 table 1 */
static const range_string app_id_rvals[] = {
	{ 0, 0, "Application only signalled in SDC" },
	{ 1, 1, "Electronic Programme Guide" },
	{ 2, 2, "Journaline" },
	{ 3, 3, "TMC" },
	{ 4, 4, "SlideShow" },
	{ 5, 29, "reserved for future definition" },
	{ 30, 30, "Warning/Alarm indicator (application only signalled in SDC)" },
	{ 31, 31, "Not used - skip indicator" },
	{ 0, 0, NULL }
};

/*
6.3.5 CRC
The 8-bit Cyclic Redundancy Check shall be calculated on the channel and service parameters. It shall use the generator
polynomial G8(x) = x8 + x4 + x3 + x2 + 1. See annex D.

   channel parameters (20 bits)
   - Base/Enhancement flag 1 bit
   - Identity 2 bits
   - RM flag 1 bit (0: robustness modes A-D, 1: mode E)
   - Spectrum occupancy 3 bits
   - Interleaver depth flag 1 bit
   - MSC mode 2 bits
   - SDC mode 1 bit
   - Number of services 4 bits
   - Reconfiguration index 3 bits
   - Toggle flag 1 bit
   - Rfu 1 bit
   service parameters (44 bits; one set for modes A-D, two for mode E)
   - Service identifier 24 bits
   - Short identifier 2 bits
   - Audio CA indication 1 bit
   - Language 4 bits
   - Audio/Data flag 1 bit
   - Service descriptor 5 bits
   - Data CA indication 1 bit
   - Rfa 6 bits
   CRC 8 bits
   mode E only: alignment 4 bits, set to 0

The fac_ tag is therefore 9 bytes for modes A-D and 15 bytes for mode E
(TS 102 820 clause 5.1.3, TS 102 349 fac_). In mode E the CRC sits in bits
108-115, before the alignment, and is calculated over the 108 parameter bits
followed by 4 zero bits that are not transmitted (ES 201 980 clause 6.3.5).
Before the RM flag was defined, spectrum occupancy was 4 bits wide; for
modes A-D its top bit was always 0, so both readings agree.
*/
#define FAC_LEN_A_TO_D 9
#define FAC_LEN_E      15

int proto_drm_fac = -1;

void
proto_register_drm_fac(int proto _U_)
{
  static hf_register_info hf[] = {
    {&hf_fac_layer,
     {"Layer", "drm-fac.layer",
      FT_UINT8, BASE_DEC, VALS(layer_vals), 0,
      "Base or Enhancement Layer", HFILL}
     },
    {&hf_fac_identity,
     {"Identity", "drm-fac.identity",
      FT_UINT8, BASE_DEC, VALS(identity_vals), 0,
      "FAC frame identity", HFILL}
     },
    {&hf_fac_rm_flag,
     {"RM flag", "drm-fac.rm_flag",
      FT_BOOLEAN, BASE_NONE, TFS(&tfs_yes_no), 0,
      "Robustness mode E", HFILL}
     },
    {&hf_fac_spectrum_occupancy,
     {"Spectrum Occupancy", "drm-fac.spectrum_occupancy",
      FT_UINT8, BASE_DEC, VALS(so_vals), 0,
      "Spectrum Occupancy", HFILL}
     },
    {&hf_fac_spectrum_occupancy_e,
     {"Spectrum Occupancy", "drm-fac.spectrum_occupancy",
      FT_UINT8, BASE_DEC, VALS(so_e_vals), 0,
      "Spectrum Occupancy", HFILL}
     },
    {&hf_fac_depth,
     {"Interleaver Depth", "drm-fac.interleaver_depth",
      FT_UINT8, BASE_DEC, VALS(depth_vals), 0,
      "Interleaver Depth", HFILL}
     },
    {&hf_fac_depth_e,
     {"Interleaver Depth", "drm-fac.interleaver_depth",
      FT_UINT8, BASE_DEC, VALS(depth_e_vals), 0,
      "Interleaver Depth (robustness mode E)", HFILL}
     },
    {&hf_fac_msc_mode,
     {"MSC Mode", "drm-fac.msc_mode",
      FT_UINT8, BASE_DEC, VALS(msc_mode_vals), 0,
      "MSC Mode", HFILL}
     },
    {&hf_fac_msc_mode_e,
     {"MSC Mode", "drm-fac.msc_mode",
      FT_UINT8, BASE_DEC, VALS(msc_mode_e_vals), 0,
      "MSC Mode (robustness mode E coding)", HFILL}
     },
    {&hf_fac_sdc_mode,
     {"SDC Mode", "drm-fac.sdc_mode",
      FT_UINT8, BASE_DEC, VALS(sdc_mode_vals), 0,
      "SDC Mode", HFILL}
     },
    {&hf_fac_sdc_mode_e,
     {"SDC Mode", "drm-fac.sdc_mode",
      FT_UINT8, BASE_DEC, VALS(sdc_mode_e_vals), 0,
      "SDC Mode (robustness mode E coding)", HFILL}
     },
    {&hf_fac_nservices,
     {"Number of Services", "drm-fac.nservices",
      FT_UINT8, BASE_DEC, VALS(nservices_vals), 0,
      "Number of Services", HFILL}
     },
    {&hf_fac_recon_index,
     {"Reconfiguration index", "drm-fac.recon_index",
      FT_UINT8, BASE_DEC, NULL, 0,
      "Reconfiguration index", HFILL}
     },
    {&hf_fac_toggle,
     {"Toggle flag", "drm-fac.toggle",
      FT_BOOLEAN, BASE_NONE, NULL, 0,
      "Alternates between FAC blocks in robustness mode E", HFILL}
     },
    {&hf_fac_service_identifier,
     {"Service identifier", "drm-fac.service_identifier",
      FT_UINT32, BASE_HEX, NULL, 0,
      "Service identifier", HFILL}
     },
    {&hf_fac_short_id,
     {"Short identifier", "drm-fac.short_id",
      FT_UINT8, BASE_DEC, NULL, 0,
      "Short identifier", HFILL}
     },
    {&hf_fac_audio_ca,
     {"Audio CA", "drm-fac.audio_ca",
      FT_BOOLEAN, BASE_NONE, NULL, 0,
      "Audio CA", HFILL}
     },
    {&hf_fac_language,
     {"Language", "drm-fac.language",
      FT_UINT8, BASE_DEC, VALS(language_vals), 0,
      "Language", HFILL}
     },
    {&hf_fac_audio_data,
     {"Data only", "drm-fac.is_data",
      FT_BOOLEAN, BASE_NONE, NULL, 0,
      "Audio or Data", HFILL}
     },
    {&hf_fac_prog_type,
     {"Service Descriptor", "drm-fac.service_descriptor",
      FT_UINT8, BASE_DEC, VALS(prog_type_vals), 0,
      "Service Descriptor", HFILL}
     },
    {&hf_fac_app_id,
     {"Application id", "drm-fac.app_id",
      FT_UINT8, BASE_DEC | BASE_RANGE_STRING, RVALS(app_id_rvals), 0,
      "Application id for data services", HFILL}
     },
    {&hf_fac_data_ca,
     {"Data CA", "drm-fac.data_ca",
      FT_BOOLEAN, BASE_NONE, NULL, 0,
      "Data CA", HFILL}
     },
    {&hf_fac_frame_number,
     {"Frame Number", "drm-fac.frame_number",
      FT_UINT8, BASE_DEC, NULL, 0,
      "Logical frame number in the super frame (SDC only in Frame 0)", HFILL}
     },
    {&hf_fac_afs_index_valid,
     {"AFS Index Valid", "drm-fac.afs_index_valid",
      FT_BOOLEAN, BASE_NONE, NULL, 0,
      "Whether the AFS Index in the SDC in this frame can be used", HFILL}
     },
    {&hf_fac_crc,
     {"CRC", "drm-fac.crc",
      FT_UINT8, BASE_HEX, NULL, 0,
      "CRC", HFILL}
     },
    {&hf_fac_crc_ok,
     {"CRC OK", "drm-fac.crc_ok",
      FT_BOOLEAN, BASE_NONE, NULL, 0,
      "CRC OK", HFILL}
     },
    {&hf_fac_alignment,
     {"Alignment", "drm-fac.alignment",
      FT_UINT8, BASE_HEX, NULL, 0,
      "Alignment bits after the CRC (robustness mode E), set to 0", HFILL}
     }
  };

  static ei_register_info ei[] = {
    { &ei_fac_bad_crc,
      { "drm-fac.bad_crc", PI_CHECKSUM, PI_WARN, "Bad FAC CRC", EXPFILL }},
    { &ei_fac_bad_length,
      { "drm-fac.bad_length", PI_MALFORMED, PI_ERROR,
        "FAC has the wrong length for its RM flag", EXPFILL }},
    { &ei_fac_alignment,
      { "drm-fac.alignment.nonzero", PI_PROTOCOL, PI_WARN,
        "Alignment bits are not 0", EXPFILL }}
  };

  /* Setup protocol subtree array */
  static int *ett[] = {
    &ett_fac,
    &ett_fac_service
  };
  expert_module_t *expert_fac;

  proto_drm_fac = proto_register_protocol("DRM Fast Access Channel",
      "DRM-FAC", "drm-fac");
  proto_register_field_array(proto_drm_fac, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));
  expert_fac = expert_register_protocol(proto_drm_fac);
  expert_register_field_array(expert_fac, ei, array_length(ei));
}

static void
dissect_fac_service(tvbuff_t *tvb, proto_tree *tree, unsigned bit, int n)
{
  proto_item *ti;
  proto_tree *t;
  uint64_t is_data;

  t = proto_tree_add_subtree_format(tree, tvb, bit / 8, 6, ett_fac_service, &ti,
      "Service parameters %d", n);
  proto_tree_add_bits_item(t, hf_fac_service_identifier, tvb, bit, 24, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(t, hf_fac_short_id, tvb, bit + 24, 2, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(t, hf_fac_audio_ca, tvb, bit + 26, 1, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(t, hf_fac_language, tvb, bit + 27, 4, ENC_BIG_ENDIAN);
  proto_tree_add_bits_ret_val(t, hf_fac_audio_data, tvb, bit + 31, 1, &is_data, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(t, is_data ? hf_fac_app_id : hf_fac_prog_type, tvb, bit + 32, 5, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(t, hf_fac_data_ca, tvb, bit + 37, 1, ENC_BIG_ENDIAN);
}

int
dissect_fac(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  proto_item *ti, *ci;
  proto_tree *fac_tree;
  unsigned len = tvb_captured_length(tvb);
  const uint8_t *crc_buf;
  bool crc_ok;
  uint8_t crc_rx;
  unsigned crc_bit;
  bool rm, toggle;
  unsigned expected, frame_no;
  uint8_t b0, b1, b2, identity;
  drm_data_t *drm_data = get_drm_data(pinfo);

  if (len == 0) { /* in the RSCI, fac_ can be empty when rx not synced */
    proto_tree_add_protocol_format(tree, proto_drm_fac, tvb, 0, 0,
        "DRM Fast Access Channel (FAC) (not synced)");
    return 0;
  }

  ti = proto_tree_add_protocol_format(tree, proto_drm_fac, tvb, 0, -1,
      "DRM Fast Access Channel (FAC)");
  fac_tree = proto_item_add_subtree(ti, ett_fac);

  b0 = tvb_get_uint8(tvb, 0);
  rm = (b0 & 0x10) != 0;
  expected = rm ? FAC_LEN_E : FAC_LEN_A_TO_D;
  if (len != expected) {
    expert_add_info_format(pinfo, ti, &ei_fac_bad_length,
        "FAC is %u bytes long; %u expected for robustness mode%s", len, expected,
        rm ? " E" : "s A-D");
    if (len < 3)
      return len;
  }

  b1 = tvb_get_uint8(tvb, 1);
  b2 = tvb_get_uint8(tvb, 2);
  toggle = (b2 & 0x20) != 0;

  /* A corrupt FAC must not change how the rest of the capture decodes. */
  if (rm && len == FAC_LEN_E) {
    /* The CRC covers the 108 parameter bits plus 4 zero bits that are
     * not transmitted; the transmitted CRC follows the parameters in bits
     * 108-115, and the alignment bits 116-119 come after it. */
    uint8_t *buf = (uint8_t *)tvb_memdup(pinfo->pool, tvb, 0, 14);
    buf[13] &= 0xf0;
    crc_rx = (uint8_t)(((tvb_get_uint8(tvb, 13) & 0x0f) << 4) | (tvb_get_uint8(tvb, 14) >> 4));
    crc_ok = crc_drm((const char *)buf, 14, 8, 0x11d, 1) == crc_rx;
    crc_bit = 108;
  } else {
    crc_buf = tvb_memdup(pinfo->pool, tvb, 0, len);
    crc_ok = crc_drm((const char *)crc_buf, len, 8, 0x11d, 1) == 0x3b;
    crc_bit = (len - 1) * 8;
  }

  if (drm_data != NULL && crc_ok && len == expected) {
    drm_data->fac_seen = true;
    uint8_t recon = (uint8_t)(((b1 & 0x01) << 2) | (b2 >> 6));
    /* A reconfiguration index counting down to 0 means the next
     * configuration is now in force: what the SDC said about the old
     * streams no longer holds. */
    if (drm_data->recon_index != 0 && recon == 0)
      drm_forget_streams(drm_data);
    drm_data->recon_index = recon;
    drm_data->rm_flag = rm;
    drm_data->spectral_occupancy = (b0 >> 1) & 0x07;
    drm_data->interleaver_depth = b0 & 1;
    drm_data->msc_mode = b1 >> 6;
    drm_data->sdc_mode = (b1 >> 5) & 1;
  }

  proto_tree_add_bits_item(fac_tree, hf_fac_layer, tvb, 0, 1, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(fac_tree, hf_fac_identity, tvb, 1, 2, ENC_BIG_ENDIAN);
  identity = (b0 >> 5) & 0x3;
  /* Modes A-D have 3 logical frames per super frame, mode E has 4. In
   * mode E both intermediate frames have identity 1, and the toggle flag
   * (0 in the first and third frame, 1 in the second and fourth) tells
   * them apart. */
  switch (identity) {
    case 1:
      frame_no = (rm && !toggle) ? 2 : 1;
      break;
    case 2:
      frame_no = rm ? 3 : 2;
      break;
    default:
      frame_no = 0;
      break;
  }
  ci = proto_tree_add_uint(fac_tree, hf_fac_frame_number, tvb, 0, 1, frame_no);
  proto_item_set_generated(ci);
  if (identity == 0 || identity == 3) {
    ci = proto_tree_add_boolean(fac_tree, hf_fac_afs_index_valid, tvb, 0, 1, identity == 0);
    proto_item_set_generated(ci);
  }
  proto_tree_add_bits_item(fac_tree, hf_fac_rm_flag, tvb, 3, 1, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(fac_tree, rm ? hf_fac_spectrum_occupancy_e : hf_fac_spectrum_occupancy,
      tvb, 4, 3, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(fac_tree, rm ? hf_fac_depth_e : hf_fac_depth, tvb, 7, 1, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(fac_tree, rm ? hf_fac_msc_mode_e : hf_fac_msc_mode, tvb, 8, 2, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(fac_tree, rm ? hf_fac_sdc_mode_e : hf_fac_sdc_mode, tvb, 10, 1, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(fac_tree, hf_fac_nservices, tvb, 11, 4, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(fac_tree, hf_fac_recon_index, tvb, 15, 3, ENC_BIG_ENDIAN);
  proto_tree_add_bits_item(fac_tree, hf_fac_toggle, tvb, 18, 1, ENC_BIG_ENDIAN);

  if (len >= FAC_LEN_A_TO_D)
    dissect_fac_service(tvb, fac_tree, 20, 1);
  if (rm && len >= FAC_LEN_E)
    dissect_fac_service(tvb, fac_tree, 64, 2);

  ci = proto_tree_add_bits_item(fac_tree, hf_fac_crc, tvb, crc_bit, 8, ENC_BIG_ENDIAN);
  proto_item_append_text(ci, crc_ok ? " (Ok)" : " (bad)");
  if (!crc_ok)
    expert_add_info(pinfo, ci, &ei_fac_bad_crc);
  ci = proto_tree_add_boolean(fac_tree, hf_fac_crc_ok, tvb, crc_bit / 8, 1, crc_ok);
  proto_item_set_generated(ci);
  if (rm && len == FAC_LEN_E) {
    uint64_t align;
    ci = proto_tree_add_bits_ret_val(fac_tree, hf_fac_alignment, tvb, 116, 4, &align, ENC_BIG_ENDIAN);
    if (align != 0)
      expert_add_info(pinfo, ci, &ei_fac_alignment);
  }

  return tvb_captured_length(tvb);
}
