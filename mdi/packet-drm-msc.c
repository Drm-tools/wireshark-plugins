/* packet-drm-msc.c
 * Routines for Digital Radio Mondiale Multiplex Distribution Interface Protocol
 * Main Service Channel (MSC) streams
 * Copyright 2007, British Broadcasting Corporation
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <epan/packet.h>
#include <string.h>
#include "packet-drm-di.h"
#include "drm-data.h"

int proto_drm_msc = -1;

/* Heuristic sub-dissector lists. Each entry is called with a
 * drm_msc_ctx_t * as its data argument, which says which stream (0-3)
 * the buffer came from and what the SDC said about it.
 *   "drm-msc"       every stream, before anything else
 *   "drm-msc.audio" the audio part of an audio stream
 *   "drm-msc.text"  the 4-byte text message part of an audio stream
 *   "drm-msc.data"  a data stream (DRM packet mode registers here) */
static heur_dissector_list_t msc_heur_list;
static heur_dissector_list_t msc_audio_heur_list;
static heur_dissector_list_t msc_text_heur_list;
static heur_dissector_list_t msc_data_heur_list;

static int hf_audio[4] = {-1,-1,-1,-1};
static int hf_text[4] = {-1,-1,-1,-1};
static int hf_data[4] = {-1,-1,-1,-1};

static int ett_msc = -1;

void
proto_register_drm_msc(int proto _U_)
{
  static hf_register_info hf[] = {
    {&hf_audio[0],
     {"audio in stream 0", "drm-msc.str0.audio",
      FT_BYTES, BASE_NONE, NULL, 0,
      "audio in stream 0", HFILL}
     },
    {&hf_audio[1],
     {"audio in stream 1", "drm-msc.str1.audio",
      FT_BYTES, BASE_NONE, NULL, 0,
      "audio in stream 1", HFILL}
     },
    {&hf_audio[2],
     {"audio in stream 2", "drm-msc.str2.audio",
      FT_BYTES, BASE_NONE, NULL, 0,
      "audio in stream 2", HFILL}
     },
    {&hf_audio[3],
     {"audio in stream 3", "drm-msc.str3.audio",
      FT_BYTES, BASE_NONE, NULL, 0,
      "audio in stream 3", HFILL}
     },
    {&hf_text[0],
     {"text in stream 0", "drm-msc.str0.text",
      FT_BYTES, BASE_NONE, NULL, 0,
      "text in stream 0", HFILL}
     },
    {&hf_text[1],
     {"text in stream 1", "drm-msc.str1.text",
      FT_BYTES, BASE_NONE, NULL, 0,
      "text in stream 1", HFILL}
     },
    {&hf_text[2],
     {"text in stream 2", "drm-msc.str2.text",
      FT_BYTES, BASE_NONE, NULL, 0,
      "text in stream 2", HFILL}
     },
    {&hf_text[3],
     {"text in stream 3", "drm-msc.str3.text",
      FT_BYTES, BASE_NONE, NULL, 0,
      "text in stream 3", HFILL}
     },
    {&hf_data[0],
     {"data in stream 0", "drm-msc.str0.data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "data in stream 0", HFILL}
     },
    {&hf_data[1],
     {"data in stream 1", "drm-msc.str1.data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "data in stream 1", HFILL}
     },
    {&hf_data[2],
     {"data in stream 2", "drm-msc.str2.data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "data in stream 2", HFILL}
     },
    {&hf_data[3],
     {"data in stream 3", "drm-msc.str3.data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "data in stream 3", HFILL}
     }
  };
  static int *ett[] = { &ett_msc };

  proto_drm_msc = proto_register_protocol("DRM Main Service Channel",
      "DRM-MSC", "drm-msc");

  proto_register_field_array(proto_drm_msc, hf, array_length(hf));
  proto_register_subtree_array(ett, array_length(ett));

  /* subdissector code */
  msc_heur_list = register_heur_dissector_list("drm-msc", proto_drm_msc);
  msc_audio_heur_list = register_heur_dissector_list("drm-msc.audio", proto_drm_msc);
  msc_text_heur_list = register_heur_dissector_list("drm-msc.text", proto_drm_msc);
  msc_data_heur_list = register_heur_dissector_list("drm-msc.data", proto_drm_msc);
}

static void
dissect_msc_part(heur_dissector_list_t list, int hf, tvbuff_t *tvb, packet_info *pinfo,
    proto_tree *tree, drm_msc_ctx_t *ctx)
{
  heur_dtbl_entry_t *hdtbl_entry = NULL;

  if (tvb_reported_length(tvb) == 0)
    return;
  if (!dissector_try_heuristic(list, tvb, pinfo, tree, &hdtbl_entry, ctx))
    proto_tree_add_item(tree, hf, tvb, 0, -1, ENC_NA);
}

static void
dissect_msc(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int s)
{
  /* Always add an MSC item, so "drm-msc" can be used as a display filter
   * and streams not (yet) described by the SDC are still visible. */
  proto_item *ti = proto_tree_add_protocol_format(tree, proto_drm_msc, tvb, 0, -1,
      "DRM Main Service Channel (MSC) stream %d", s);
  proto_tree *msc_tree = proto_item_add_subtree(ti, ett_msc);
  heur_dtbl_entry_t *hdtbl_entry = NULL;
  drm_msc_ctx_t *ctx = wmem_new0(pinfo->pool, drm_msc_ctx_t);
  stream_t *sd;

  /* In RSCI with long interleaving, the FAC/SDC of an earlier frame
   * describe this MSC data (TS 102 349 clause 5.3). */
  ctx->drm = get_drm_msc_data(pinfo);
  ctx->stream = s;
  ctx->packet_id = -1;

  /* this allows external sub-dissectors for the msc */
  if (dissector_try_heuristic(msc_heur_list, tvb, pinfo, msc_tree, &hdtbl_entry, ctx))
    return;

  sd = ctx->drm ? &ctx->drm->stream_data[s] : NULL;
  if (sd == NULL || !sd->valid) {
    proto_item_append_text(ti, " (not described by SDC)");
    proto_tree_add_item(msc_tree, hf_data[s], tvb, 0, -1, ENC_NA);
    return;
  }

  if (sd->audio_not_data) {
    unsigned bytes = tvb_captured_length(tvb);
    if (sd->text_active) {
      /* The text message is the last four bytes of the (lower protected
       * part of the) stream. */
      if (bytes < 4) {
        proto_item_append_text(ti, ": audio+text but stream too small");
        proto_tree_add_item(msc_tree, hf_data[s], tvb, 0, -1, ENC_NA);
        return;
      }
      dissect_msc_part(msc_audio_heur_list, hf_audio[s],
          tvb_new_subset_length(tvb, 0, bytes - 4), pinfo, msc_tree, ctx);
      dissect_msc_part(msc_text_heur_list, hf_text[s],
          tvb_new_subset_length(tvb, bytes - 4, 4), pinfo, msc_tree, ctx);
    } else {
      dissect_msc_part(msc_audio_heur_list, hf_audio[s], tvb, pinfo, msc_tree, ctx);
    }
  } else {
    dissect_msc_part(msc_data_heur_list, hf_data[s], tvb, pinfo, msc_tree, ctx);
  }
}

static int
dissect_msc0(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  dissect_msc(tvb, pinfo, tree, 0);
  return tvb_captured_length(tvb);
}

static int
dissect_msc1(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  dissect_msc(tvb, pinfo, tree, 1);
  return tvb_captured_length(tvb);
}

static int
dissect_msc2(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  dissect_msc(tvb, pinfo, tree, 2);
  return tvb_captured_length(tvb);
}

static int
dissect_msc3(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  dissect_msc(tvb, pinfo, tree, 3);
  return tvb_captured_length(tvb);
}

void
register_msc_dissectors(int proto _U_)
{
  dissector_add_string("drm-di.tag", "str0", create_dissector_handle(dissect_msc0, proto_drm_msc));
  dissector_add_string("drm-di.tag", "str1", create_dissector_handle(dissect_msc1, proto_drm_msc));
  dissector_add_string("drm-di.tag", "str2", create_dissector_handle(dissect_msc2, proto_drm_msc));
  dissector_add_string("drm-di.tag", "str3", create_dissector_handle(dissect_msc3, proto_drm_msc));
}
